import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { describe, expect, it } from 'vitest';
import { scanRepo, loadRules } from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const actionPath = path.join(repoRoot, 'action.yml');
const scriptPath = path.join(repoRoot, 'scripts', 'github-action.sh');

interface ActionDefinition {
  name: string;
  inputs: Record<string, { default?: string; required?: boolean }>;
  outputs: Record<string, { value?: string }>;
  runs: { using: string; steps: Array<{ shell?: string; run?: string; uses?: string }> };
}

describe('GitHub Action wrapper', () => {
  it('is a self-contained composite action with documented inputs and outputs', async () => {
    const action = parseYaml(await readFile(actionPath, 'utf8')) as ActionDefinition;
    expect(action.name).toBe('Airlock Scan');
    expect(action.runs.using).toBe('composite');
    expect(action.runs.steps).toHaveLength(1);
    expect(action.runs.steps[0]?.uses).toBeUndefined();
    expect(action.runs.steps[0]?.shell).toBe('bash');
    expect(action.runs.steps[0]?.run).toContain('scripts/github-action.sh');
    expect(action.inputs.path?.default).toBe('.');
    expect(action.inputs['sarif-file']?.default).toBe('airlock.sarif');
    expect(action.inputs['fail-on']?.default).toBe('high');
    expect(action.outputs['sarif-file']?.value).toContain('steps.scan.outputs.sarif-file');
    expect(action.outputs['exit-code']?.value).toContain('steps.scan.outputs.exit-code');
  });

  it('runs the scan against a workspace and returns the SARIF path and exit code', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'airlock-action-'));
    const actionDir = path.join(root, 'action');
    const workspace = path.join(root, 'workspace');
    await mkdir(path.join(actionDir, 'dist'), { recursive: true });
    await mkdir(workspace, { recursive: true });
    await writeFile(
      path.join(actionDir, 'dist', 'cli.js'),
      `#!/usr/bin/env node
process.stdout.write(JSON.stringify({ version: '2.1.0', runs: [] }) + '\\n');
process.exit(1);
`,
      'utf8',
    );
    const output = path.join(root, 'github-output.txt');
    const summary = path.join(root, 'summary.md');
    const result = spawnSync('bash', [scriptPath], {
      cwd: workspace,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH ?? '/usr/bin:/bin',
        GITHUB_ACTION_PATH: actionDir,
        GITHUB_WORKSPACE: workspace,
        GITHUB_OUTPUT: output,
        GITHUB_STEP_SUMMARY: summary,
        INPUT_PATH: '.',
        INPUT_SARIF_FILE: 'out/scan.sarif',
        INPUT_FAIL_ON: 'high',
        INPUT_SKIP_BUILD: 'true',
      },
    });
    expect(result.status).toBe(1);
    expect(await readFile(path.join(workspace, 'out', 'scan.sarif'), 'utf8')).toContain('2.1.0');
    expect(await readFile(output, 'utf8')).toContain('exit-code=1');
    expect(await readFile(output, 'utf8')).toContain(path.join(workspace, 'out', 'scan.sarif'));
    expect(await readFile(summary, 'utf8')).toContain('Airlock scan');
  });

  it('keeps its own action metadata clean for repository self-scan', async () => {
    const rules = await loadRules();
    const result = await scanRepo(repoRoot, { rules, onlyFiles: ['action.yml'] });
    expect(result.findings).toEqual([]);
  });
});
