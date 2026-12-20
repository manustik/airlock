import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import type { CompiledRule } from '../src/types.js';
import { loadRules, runCorpusBenchmark } from '../src/index.js';

const fixturesDir = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  'fixtures',
);

let rules: CompiledRule[];

beforeAll(async () => {
  rules = await loadRules();
});

describe('corpus benchmark', () => {
  it('detects every expected attack fixture rule and avoids high/critical benign findings', async () => {
    const result = await runCorpusBenchmark(fixturesDir, rules);
    expect(result.attack.failures).toEqual([]);
    expect(result.attack.samples).toBeGreaterThanOrEqual(15);
    expect(result.attack.detections['AIR-IOC-008']).toBeGreaterThan(0);
    expect(result.attack.detections['AIR-PI-005']).toBeGreaterThan(0);
    expect(result.attack.detections['AIR-PI-009']).toBeGreaterThan(0);
    expect(result.attack.detections['AIR-IOC-006']).toBeGreaterThan(0);
    expect(result.benign.samples).toBe(5);
    expect(result.benign.highOrCritical).toEqual([]);
  });
});
