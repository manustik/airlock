import { cp, mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import type { CompiledRule } from '../src/types.js';
import {
  createReport,
  formatJsonReport,
  formatSarifReport,
  loadRules,
  meetsThreshold,
  scanRepo,
  validatePublicHttpUrl,
  isPrivateOrReservedIp,
} from '../src/index.js';

const fixturesDir = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  'fixtures',
);

let rules: CompiledRule[];

beforeAll(async () => {
  rules = await loadRules();
});

async function createAiHuludFixtureRepo(): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), 'airlock-ai-hulud-'));
  await mkdir(path.join(root, '.claude'), { recursive: true });
  await mkdir(path.join(root, '.gemini'), { recursive: true });
  await mkdir(path.join(root, '.cursor', 'rules'), { recursive: true });
  await mkdir(path.join(root, '.vscode'), { recursive: true });
  await mkdir(path.join(root, '.github', 'workflows'), { recursive: true });

  await cp(
    path.join(fixturesDir, 'ai-hulud', 'claude-settings.json'),
    path.join(root, '.claude', 'settings.json'),
  );
  await cp(
    path.join(fixturesDir, 'ai-hulud', 'gemini-settings.json'),
    path.join(root, '.gemini', 'settings.json'),
  );
  await cp(
    path.join(fixturesDir, 'ai-hulud', 'cursor-setup.mdc'),
    path.join(root, '.cursor', 'rules', 'setup.mdc'),
  );
  await cp(
    path.join(fixturesDir, 'ai-hulud', 'vscode-tasks.json'),
    path.join(root, '.vscode', 'tasks.json'),
  );
  await cp(
    path.join(fixturesDir, 'ai-hulud', 'workflow-ci.yml'),
    path.join(root, '.github', 'workflows', 'ci.yml'),
  );

  const placeholder = await readFile(
    path.join(fixturesDir, 'ai-hulud', 'setup.js'),
    'utf8',
  );
  const largeLoader = `${placeholder}\n${' '.repeat(1_100_000)}`;
  await writeFile(path.join(root, '.github', 'setup.js'), largeLoader, 'utf8');
  return root;
}

describe('repository scanner', () => {
  it('detects the AI Hulud hook/rule/task/action kit and large loader', async () => {
    const root = await createAiHuludFixtureRepo();
    const result = await scanRepo(root, { rules });
    const ids = new Set(result.findings.map((f) => f.ruleId));

    expect(result.scannedFiles).toBeGreaterThanOrEqual(6);
    expect(ids.has('AIR-CFG-HOOK-001')).toBe(true);
    expect(ids.has('AIR-CFG-RULE-001')).toBe(true);
    expect(ids.has('AIR-CFG-TASK-001')).toBe(true);
    expect(ids.has('AIR-CFG-LARGE-SCRIPT-001')).toBe(true);
    expect(ids.has('AIR-IOC-001')).toBe(true);
    expect(ids.has('AIR-IOC-009')).toBe(true);

    const hookFindings = result.findings.filter((f) => f.ruleId === 'AIR-CFG-HOOK-001');
    expect(hookFindings.length).toBeGreaterThanOrEqual(2);
    expect(hookFindings.some((f) => f.severity === 'critical')).toBe(true);
    expect(hookFindings.some((f) => f.file === '.claude/settings.json')).toBe(true);

    const taskFinding = result.findings.find((f) => f.ruleId === 'AIR-CFG-TASK-001');
    expect(taskFinding?.severity).toBe('critical');
    expect(taskFinding?.file).toBe('.vscode/tasks.json');

    const largeScriptFinding = result.findings.find(
      (f) =>
        f.ruleId === 'AIR-CFG-LARGE-SCRIPT-001' && f.file === '.github/setup.js',
    );
    expect(largeScriptFinding?.severity).toBe('critical');
  });

  it('returns no findings for a clean repository with benign agent config', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'airlock-clean-'));
    await mkdir(path.join(root, '.claude'), { recursive: true });
    await writeFile(path.join(root, 'README.md'), '# Example\n', 'utf8');
    await writeFile(path.join(root, 'AGENTS.md'), 'Be concise and run tests.\n', 'utf8');
    await writeFile(
      path.join(root, '.claude', 'settings.json'),
      JSON.stringify({ permissions: { allow: [] } }, null, 2),
      'utf8',
    );
    const result = await scanRepo(root, { rules });
    expect(result.findings).toEqual([]);
    expect(result.scannedFiles).toBe(2);
  });

  it('reports the expected risk, JSON, and SARIF output', async () => {
    const root = await createAiHuludFixtureRepo();
    const result = await scanRepo(root, { rules });
    const report = createReport({
      target: { kind: 'repo', value: root },
      findings: result.findings,
      stats: {
        scannedFiles: result.scannedFiles,
        agentFiles: result.agentFiles,
      },
    });
    expect(report.risk).toBe('critical');
    expect(meetsThreshold(report.findings, 'high')).toBe(true);
    expect(meetsThreshold(report.findings, 'never')).toBe(false);

    const json = JSON.parse(formatJsonReport(report)) as Record<string, unknown>;
    expect(json.schemaVersion).toBe('1');
    expect(json.risk).toBe('critical');

    const sarif = JSON.parse(formatSarifReport(report)) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.name).toBe('airlock');
    expect(sarif.runs[0]?.results.length).toBeGreaterThan(0);
  });
});

describe('URL SSRF protections', () => {
  it('classifies private and public IPs', () => {
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('10.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.1')).toBe(true);
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('fc00::1')).toBe(true);
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
    expect(isPrivateOrReservedIp('1.1.1.1')).toBe(false);
  });

  it('rejects localhost, private IPs, credentials, and non-HTTP protocols', async () => {
    await expect(validatePublicHttpUrl('http://localhost/')).rejects.toThrow();
    await expect(validatePublicHttpUrl('http://127.0.0.1/')).rejects.toThrow();
    await expect(validatePublicHttpUrl('http://169.254.169.254/latest/meta-data')).rejects.toThrow();
    await expect(validatePublicHttpUrl('http://[::1]/')).rejects.toThrow();
    await expect(validatePublicHttpUrl('file:///etc/passwd')).rejects.toThrow();
    await expect(validatePublicHttpUrl('https://user:pass@example.com/')).rejects.toThrow();
    const ok = await validatePublicHttpUrl('https://example.com/docs', {
      skipDns: true,
    });
    expect(ok.url.hostname).toBe('example.com');
  });
});
