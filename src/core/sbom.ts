import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type { Finding } from '../types.js';
import { collectAgentFiles } from './scan-repo.js';
import { TOOL_NAME, TOOL_VERSION } from '../version.js';

const execFileAsync = promisify(execFile);

export interface AgentSbomEntry {
  path: string;
  kinds: string[];
  size: number;
  sha256: string;
}

export interface AgentSbom {
  schemaVersion: '1';
  tool: { name: string; version: string };
  generatedAt: string;
  entries: AgentSbomEntry[];
  warnings?: string[];
}

export interface BaselineChange {
  path: string;
  previous: AgentSbomEntry;
  current: AgentSbomEntry;
}

export interface BaselineDiff {
  added: AgentSbomEntry[];
  changed: BaselineChange[];
  removed: AgentSbomEntry[];
  unchanged: number;
}

export async function generateAgentSbom(rootPath: string): Promise<AgentSbom> {
  const rootDir = path.resolve(rootPath);
  const info = await stat(rootDir);
  if (!info.isDirectory()) {
    throw new Error(`Repository path is not a directory: ${rootDir}`);
  }
  const files = await collectAgentFiles(rootDir);
  const entries: AgentSbomEntry[] = [];
  const warnings: string[] = [];

  for (const file of files) {
    try {
      const fileInfo = await stat(file.absolutePath);
      const content = await readFile(file.absolutePath);
      entries.push({
        path: file.relativePath,
        kinds: [...new Set(file.classification.kinds)].sort(),
        size: fileInfo.size,
        sha256: createHash('sha256').update(content).digest('hex'),
      });
    } catch (error) {
      warnings.push(
        `Could not hash ${file.relativePath}: ${(error as Error).message}`,
      );
    }
  }
  entries.sort((a, b) => a.path.localeCompare(b.path));

  return {
    schemaVersion: '1',
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    generatedAt: new Date().toISOString(),
    entries,
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

export async function readBaselineFile(
  baselinePath: string,
): Promise<AgentSbom> {
  const raw = await readFile(baselinePath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new Error(
      `Invalid baseline JSON in ${baselinePath}: ${(error as Error).message}`,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Baseline ${baselinePath} must be a JSON object`);
  }
  const record = parsed as Record<string, unknown>;
  if (record.schemaVersion !== '1') {
    throw new Error(
      `Unsupported baseline schema version in ${baselinePath}: ${String(record.schemaVersion)}`,
    );
  }
  if (!Array.isArray(record.entries)) {
    throw new Error(`Baseline ${baselinePath} is missing an entries array`);
  }
  const entries: AgentSbomEntry[] = [];
  for (const [index, entry] of record.entries.entries()) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`Invalid entry #${index + 1} in baseline ${baselinePath}`);
    }
    const item = entry as Record<string, unknown>;
    if (
      typeof item.path !== 'string' ||
      typeof item.sha256 !== 'string' ||
      typeof item.size !== 'number' ||
      !Array.isArray(item.kinds)
    ) {
      throw new Error(
        `Invalid entry #${index + 1} in baseline ${baselinePath}: expected path, kinds, size, sha256`,
      );
    }
    entries.push({
      path: item.path.replace(/\\/g, '/'),
      kinds: item.kinds.map(String),
      size: item.size,
      sha256: item.sha256,
    });
  }
  return {
    schemaVersion: '1',
    tool:
      record.tool &&
      typeof record.tool === 'object' &&
      typeof (record.tool as Record<string, unknown>).name === 'string' &&
      typeof (record.tool as Record<string, unknown>).version === 'string'
        ? {
            name: String((record.tool as Record<string, unknown>).name),
            version: String((record.tool as Record<string, unknown>).version),
          }
        : { name: 'baseline', version: 'unknown' },
    generatedAt:
      typeof record.generatedAt === 'string'
        ? record.generatedAt
        : new Date(0).toISOString(),
    entries,
  };
}

export function diffAgainstBaseline(
  current: AgentSbom,
  baseline: AgentSbom,
): BaselineDiff {
  const baselineMap = new Map(baseline.entries.map((entry) => [entry.path, entry]));
  const currentMap = new Map(current.entries.map((entry) => [entry.path, entry]));
  const added: AgentSbomEntry[] = [];
  const changed: BaselineChange[] = [];
  const removed: AgentSbomEntry[] = [];
  let unchanged = 0;

  for (const entry of current.entries) {
    const previous = baselineMap.get(entry.path);
    if (!previous) {
      added.push(entry);
      continue;
    }
    if (previous.sha256 !== entry.sha256) {
      changed.push({ path: entry.path, previous, current: entry });
    } else {
      unchanged += 1;
    }
  }
  for (const entry of baseline.entries) {
    if (!currentMap.has(entry.path)) removed.push(entry);
  }
  added.sort((a, b) => a.path.localeCompare(b.path));
  changed.sort((a, b) => a.path.localeCompare(b.path));
  removed.sort((a, b) => a.path.localeCompare(b.path));
  return { added, changed, removed, unchanged };
}

export function createBaselineFindings(diff: BaselineDiff): Finding[] {
  const findings: Finding[] = [];
  for (const entry of diff.added) {
    findings.push({
      ruleId: 'AIR-CFG-BASELINE-NEW',
      severity: 'high',
      title: 'New agent surface not in approved baseline',
      message: `"${entry.path}" (${entry.kinds.join(', ')}) was added since the approved baseline.`,
      category: 'agent-config',
      file: entry.path,
      evidence: `${entry.path} sha256=${entry.sha256.slice(0, 16)}…`,
      remediation:
        'Review the new agent/configuration file carefully. Update the approved baseline only after reviewing and accepting the change.',
      metadata: { kinds: entry.kinds, size: entry.size, sha256: entry.sha256 },
    });
  }
  for (const change of diff.changed) {
    findings.push({
      ruleId: 'AIR-CFG-BASELINE-CHANGED',
      severity: 'high',
      title: 'Agent surface changed since approved baseline',
      message: `"${change.path}" content differs from the approved baseline (old sha256 ${change.previous.sha256.slice(0, 12)}… → new ${change.current.sha256.slice(0, 12)}…).`,
      category: 'agent-config',
      file: change.path,
      evidence: `${change.path} sha256=${change.current.sha256.slice(0, 16)}…`,
      remediation:
        'Review the diff for this agent/configuration file. Update the approved baseline only after reviewing and accepting the change.',
      metadata: {
        kinds: change.current.kinds,
        oldSha256: change.previous.sha256,
        newSha256: change.current.sha256,
      },
    });
  }
  for (const entry of diff.removed) {
    findings.push({
      ruleId: 'AIR-CFG-BASELINE-REMOVED',
      severity: 'low',
      title: 'Agent surface removed since approved baseline',
      message: `"${entry.path}" existed in the approved baseline but is no longer present.`,
      category: 'agent-config',
      file: entry.path,
      evidence: `${entry.path} (removed)`,
      remediation:
        'Confirm the removal is intentional, then update the approved baseline.',
      metadata: { kinds: entry.kinds, sha256: entry.sha256 },
    });
  }
  return findings;
}

const SAFE_GIT_RANGE = /^[A-Za-z0-9_./~^@{}+-]+$/;

export async function getGitChangedFiles(
  rootPath: string,
  range: string,
): Promise<string[]> {
  const trimmed = range.trim();
  if (!trimmed || trimmed.startsWith('-') || !SAFE_GIT_RANGE.test(trimmed)) {
    throw new Error(
      `Invalid --diff git range "${range}". Use a revision range such as origin/main...HEAD or main..feature.`,
    );
  }
  const rootDir = path.resolve(rootPath);
  let stdout: string;
  try {
    const result = await execFileAsync(
      'git',
      ['-C', rootDir, 'diff', '--name-only', '-z', '--diff-filter=ACMR', trimmed],
      { maxBuffer: 20 * 1024 * 1024 },
    );
    stdout = result.stdout;
  } catch (error) {
    const stderr =
      error && typeof error === 'object' && 'stderr' in error
        ? String((error as { stderr?: unknown }).stderr ?? '').trim()
        : '';
    throw new Error(
      `git diff failed for range "${range}"${stderr ? `: ${stderr}` : `: ${(error as Error).message}`}`,
    );
  }
  return stdout
    .split('\0')
    .map((entry) => entry.trim().replace(/\\/g, '/'))
    .filter(Boolean)
    .sort();
}
