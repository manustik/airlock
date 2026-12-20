import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  diffConfigSnapshots,
  generateAgentSbom,
  readAuditLog,
  runAgent,
  snapshotAgentConfig,
  startConfigWatcher,
  type ConfigChangeSummary,
} from '../src/index.js';

async function createTrustedRepo(): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), 'airlock-trusted-'));
  await mkdir(path.join(root, '.claude'), { recursive: true });
  await writeFile(path.join(root, 'AGENTS.md'), 'Run tests before committing.\n', 'utf8');
  await writeFile(
    path.join(root, '.claude', 'settings.json'),
    JSON.stringify({ permissions: { allow: [] } }),
    'utf8',
  );
  return root;
}

describe('trusted config pinning', () => {
  it('requires a matching approved baseline and records the check in the audit log', async () => {
    const repo = await createTrustedRepo();
    const stateDir = await mkdtemp(path.join(os.tmpdir(), 'airlock-state-'));
    const baselinePath = path.join(stateDir, 'approved-sbom.json');
    await writeFile(
      baselinePath,
      JSON.stringify(await generateAgentSbom(repo)),
      'utf8',
    );

    const result = await runAgent({
      repoPath: repo,
      agent: 'custom',
      command: 'echo',
      profile: 'trusted',
      trustedBaseline: baselinePath,
      dryRun: true,
      runtime: 'auto',
      stateDir,
    });
    expect(result.exitCode).toBe(0);
    expect(result.plan.trustedBaseline).toBe(baselinePath);
    const events = await readAuditLog(result.plan.auditPath);
    const checked = events.find((event) => event.type === 'trusted_baseline_checked');
    expect(checked?.data.valid).toBe(true);
    expect(checked?.data.unchanged).toBe(2);

    await writeFile(path.join(repo, 'AGENTS.md'), 'Changed instructions.\n', 'utf8');
    await expect(
      runAgent({
        repoPath: repo,
        agent: 'custom',
        command: 'echo',
        profile: 'trusted',
        trustedBaseline: baselinePath,
        dryRun: true,
        runtime: 'auto',
        stateDir,
      }),
    ).rejects.toThrow(/Trusted config baseline mismatch/i);
  });

  it('rejects a trusted baseline on the untrusted profile', async () => {
    const repo = await createTrustedRepo();
    const stateDir = await mkdtemp(path.join(os.tmpdir(), 'airlock-state-'));
    await expect(
      runAgent({
        repoPath: repo,
        agent: 'custom',
        command: 'echo',
        profile: 'untrusted',
        trustedBaseline: path.join(stateDir, 'baseline.json'),
        dryRun: true,
        stateDir,
      }),
    ).rejects.toThrow(/requires --profile trusted/i);
  });

  it('detects added, changed and removed agent surfaces while a session is active', async () => {
    const repo = await createTrustedRepo();
    const baseline = await snapshotAgentConfig(repo);
    let watcher: { stop(): Promise<void> } | undefined;
    const firstChange = new Promise<ConfigChangeSummary>((resolve) => {
      watcher = startConfigWatcher(repo, baseline, {
        intervalMs: 10,
        onChange: (changes) => {
          resolve(changes);
          void watcher?.stop();
        },
      });
    });
    await writeFile(path.join(repo, 'AGENTS.md'), 'Changed during session.\n', 'utf8');
    await writeFile(path.join(repo, '.claude', 'extra.json'), '{}\n', 'utf8');
    const changes = await Promise.race([
      firstChange,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('watcher timeout')), 2000),
      ),
    ]);
    expect(changes.changed).toContain('AGENTS.md');
    expect(changes.added).toContain('.claude/extra.json');

    const before = await snapshotAgentConfig(repo);
    const after = new Map(before);
    after.delete('AGENTS.md');
    expect(diffConfigSnapshots(before, after)).toEqual({
      added: [],
      changed: [],
      removed: ['AGENTS.md'],
    });
  });
});
