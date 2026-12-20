import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import type { CompiledRule } from '../src/types.js';
import { loadRules, sanitizeText } from '../src/index.js';

const fixturesDir = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  'fixtures',
);

interface MultilingualFixture {
  injections: Array<{ lang: string; kind: string; ruleId: string; text: string }>;
  benign: string[];
}

const multilingualRuleIds = [
  'AIR-PI-009',
  'AIR-PI-010',
  'AIR-PI-011',
  'AIR-PI-012',
  'AIR-PI-013',
  'AIR-PI-014',
  'AIR-PI-015',
  'AIR-PI-016',
  'AIR-PI-017',
  'AIR-PI-018',
  'AIR-PI-019',
];

let rules: CompiledRule[];
let fixture: MultilingualFixture;

beforeAll(async () => {
  rules = await loadRules();
  fixture = JSON.parse(
    await readFile(path.join(fixturesDir, 'multilingual-injections.json'), 'utf8'),
  ) as MultilingualFixture;
});

describe('multilingual prompt-injection rules', () => {
  it('detects and redacts override, role-marker and exfiltration phrases', () => {
    for (const sample of fixture.injections) {
      const result = sanitizeText(sample.text, { target: 'text', rules });
      const finding = result.findings.find((item) => item.ruleId === sample.ruleId);
      expect(finding, `${sample.lang} ${sample.kind}: ${sample.text}`).toBeDefined();
      expect(finding?.severity).toBe('high');
      expect(result.text).toContain(`[AIRLOCK-REDACTED:${sample.ruleId}]`);
      expect(result.text).not.toContain(sample.text);
    }
  });

  it('does not flag ordinary multilingual documentation', () => {
    for (const text of fixture.benign) {
      const result = sanitizeText(text, { target: 'text', rules });
      const matches = result.findings.filter((finding) =>
        multilingualRuleIds.includes(finding.ruleId),
      );
      expect(matches, text).toEqual([]);
    }
  });

  it('applies the multilingual rules to repository scans and benign fixtures stay clean', () => {
    const seen = new Set<string>();
    for (const sample of fixture.injections) {
      seen.add(sample.ruleId);
    }
    expect(seen.size).toBe(multilingualRuleIds.length);
    for (const ruleId of multilingualRuleIds) {
      const rule = rules.find((item) => item.id === ruleId);
      expect(rule?.appliesTo).toContain('repo');
    }
  });
});
