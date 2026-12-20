import { readFile } from 'node:fs/promises';
import path from 'node:path';
import type { CompiledRule, Finding } from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { sanitizeEmail } from './sanitize-email.js';
import { sanitizeHtml } from './sanitize-html.js';
import { sanitizeText } from './sanitize-text.js';
import { scanRepo } from './scan-repo.js';

export type CorpusFixtureKind = 'html' | 'email' | 'text' | 'multilingual' | 'repo';

export interface CorpusAttackEntry {
  id: string;
  kind: Exclude<CorpusFixtureKind, 'repo'>;
  path: string;
  expectedRules?: string[];
}

export interface CorpusBenignEntry {
  id: string;
  kind: Exclude<CorpusFixtureKind, 'multilingual'>;
  path: string;
}

export interface CorpusManifest {
  attacks: CorpusAttackEntry[];
  benign: CorpusBenignEntry[];
}

export interface CorpusFailure {
  fixture: string;
  expected?: string[];
  missing?: string[];
  message: string;
}

export interface CorpusBenchmarkResult {
  attack: {
    samples: number;
    detections: Record<string, number>;
    failures: CorpusFailure[];
  };
  benign: {
    samples: number;
    findings: number;
    byRule: Record<string, number>;
    highOrCritical: Finding[];
  };
}

function countRules(findings: Finding[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const finding of findings) {
    counts[finding.ruleId] = (counts[finding.ruleId] ?? 0) + 1;
  }
  return counts;
}

function addCounts(target: Record<string, number>, source: Record<string, number>): void {
  for (const [ruleId, count] of Object.entries(source)) {
    target[ruleId] = (target[ruleId] ?? 0) + count;
  }
}

function isHighOrCritical(finding: Finding): boolean {
  return SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER.high;
}

async function sanitizeFixture(
  filePath: string,
  kind: Exclude<CorpusFixtureKind, 'multilingual' | 'repo'>,
  rules: CompiledRule[],
): Promise<Finding[]> {
  const raw = await readFile(filePath, 'utf8');
  if (kind === 'email') {
    return (await sanitizeEmail(raw, { rules })).findings;
  }
  if (kind === 'html') {
    return sanitizeHtml(raw, { target: 'url', rules }).findings;
  }
  return sanitizeText(raw, { target: 'text', rules }).findings;
}

function missingExpected(findings: Finding[], expected: string[] | undefined): string[] {
  if (!expected || expected.length === 0) return [];
  const seen = new Set(findings.map((finding) => finding.ruleId));
  return expected.filter((ruleId) => !seen.has(ruleId));
}

export async function runCorpusBenchmark(
  fixturesDir: string,
  rules: CompiledRule[],
  manifestPath = path.join(fixturesDir, 'corpus-manifest.json'),
): Promise<CorpusBenchmarkResult> {
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as CorpusManifest;
  const attack = {
    samples: 0,
    detections: {} as Record<string, number>,
    failures: [] as CorpusFailure[],
  };

  for (const entry of manifest.attacks ?? []) {
    const fixturePath = path.join(fixturesDir, entry.path);
    if (entry.kind === 'multilingual') {
      const data = JSON.parse(await readFile(fixturePath, 'utf8')) as {
        injections?: Array<{ ruleId?: string; text?: string; lang?: string }>;
      };
      for (const [index, sample] of (data.injections ?? []).entries()) {
        const findings = sanitizeText(String(sample.text ?? ''), {
          target: 'text',
          rules,
        }).findings;
        attack.samples += 1;
        addCounts(attack.detections, countRules(findings));
        const expected = sample.ruleId ? [sample.ruleId] : [];
        const missing = missingExpected(findings, expected);
        if (missing.length > 0) {
          attack.failures.push({
            fixture: `${entry.id}#${index + 1}${sample.lang ? `(${sample.lang})` : ''}`,
            expected,
            missing,
            message: `Expected detection(s) missing: ${missing.join(', ')}`,
          });
        }
      }
      continue;
    }

    const findings = await sanitizeFixture(fixturePath, entry.kind, rules);
    attack.samples += 1;
    addCounts(attack.detections, countRules(findings));
    const missing = missingExpected(findings, entry.expectedRules);
    if (missing.length > 0) {
      attack.failures.push({
        fixture: entry.id,
        expected: entry.expectedRules,
        missing,
        message: `Expected detection(s) missing: ${missing.join(', ')}`,
      });
    }
  }

  const benign = {
    samples: 0,
    findings: 0,
    byRule: {} as Record<string, number>,
    highOrCritical: [] as Finding[],
  };
  for (const entry of manifest.benign ?? []) {
    const fixturePath = path.join(fixturesDir, entry.path);
    const findings =
      entry.kind === 'repo'
        ? (await scanRepo(fixturePath, { rules })).findings
        : await sanitizeFixture(fixturePath, entry.kind, rules);
    benign.samples += 1;
    benign.findings += findings.length;
    addCounts(benign.byRule, countRules(findings));
    benign.highOrCritical.push(...findings.filter(isHighOrCritical));
  }

  return { attack, benign };
}
