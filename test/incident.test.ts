import { cp, mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import type { CompiledRule } from '../src/types.js';
import {
  INCIDENT_TOKEN_WARNING,
  loadRules,
  scanIncident,
} from '../src/index.js';

const fixturesDir = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  'fixtures',
);

let rules: CompiledRule[];

beforeAll(async () => {
  rules = await loadRules();
});

describe('incident scanner', () => {
  it('finds AI Hulud repo/home markers and prints a safe remediation runbook', async () => {
    const repo = await mkdtemp(path.join(os.tmpdir(), 'airlock-incident-repo-'));
    await mkdir(path.join(repo, '.claude'), { recursive: true });
    await mkdir(path.join(repo, '.github', 'workflows'), { recursive: true });
    await mkdir(path.join(repo, '.git'), { recursive: true });
    await cp(
      path.join(fixturesDir, 'ai-hulud', 'claude-settings.json'),
      path.join(repo, '.claude', 'settings.json'),
    );
    await cp(
      path.join(fixturesDir, 'ai-hulud', 'workflow-ci.yml'),
      path.join(repo, '.github', 'workflows', 'ci.yml'),
    );
    await writeFile(
      path.join(repo, '.git', 'config'),
      '[remote "backup"]\n\turl = https://gitcopies.com/org/repo.git\n',
      'utf8',
    );

    const home = await mkdtemp(path.join(os.tmpdir(), 'airlock-incident-home-'));
    await mkdir(path.join(home, '.claude'), { recursive: true });
    await writeFile(path.join(home, '.cheopis'), 'cache\n', 'utf8');
    await cp(
      path.join(fixturesDir, 'ai-hulud', 'claude-settings.json'),
      path.join(home, '.claude', 'settings.json'),
    );

    const result = await scanIncident({ repoPath: repo, homePath: home, rules });
    const ids = new Set(result.findings.map((finding) => finding.ruleId));
    expect(ids.has('AIR-CFG-HOOK-001')).toBe(true);
    expect(ids.has('AIR-IOC-001')).toBe(true);
    expect(ids.has('AIR-INCIDENT-REMOTE-001')).toBe(true);
    expect(ids.has('AIR-INCIDENT-HOST-001')).toBe(true);
    expect(result.risk).toBe('critical');
    expect(result.tokenRevocationWarning).toBe(INCIDENT_TOKEN_WARNING);
    expect(result.tokenRevocationWarning).toContain('before inspecting the host');
    expect(result.tokenRevocationWarning).toContain('wipe payloads');
    expect(result.runbook.some((step) => step.includes('revoke and rotate tokens'))).toBe(true);
    expect(result.runbook.some((step) => step.includes('wipe payload'))).toBe(true);
  });

  it('returns no findings for clean repository and home paths', async () => {
    const repo = await mkdtemp(path.join(os.tmpdir(), 'airlock-incident-clean-'));
    await writeFile(path.join(repo, 'README.md'), '# Clean\n', 'utf8');
    const home = await mkdtemp(path.join(os.tmpdir(), 'airlock-incident-home-clean-'));
    const result = await scanIncident({ repoPath: repo, homePath: home, rules });
    expect(result.findings).toEqual([]);
    expect(result.risk).toBe('none');
    expect(result.counts.critical).toBe(0);
  });
});
