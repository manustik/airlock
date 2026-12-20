#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadRules, runCorpusBenchmark } from '../dist/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
let fixturesDir = path.join(repoRoot, 'test', 'fixtures');
let json = false;

for (let index = 0; index < args.length; index += 1) {
  const arg = args[index];
  if (arg === '--json') {
    json = true;
  } else if (arg === '--fixtures') {
    const value = args[index + 1];
    if (!value) throw new Error('--fixtures requires a directory');
    fixturesDir = path.resolve(value);
    index += 1;
  } else if (arg === '--help' || arg === '-h') {
    process.stdout.write(
      'Usage: node scripts/corpus-benchmark.mjs [--fixtures <dir>] [--json]\n',
    );
    process.exit(0);
  } else {
    throw new Error(`Unknown option: ${arg}`);
  }
}

const rules = await loadRules();
const result = await runCorpusBenchmark(fixturesDir, rules);
const failed = result.attack.failures.length > 0 || result.benign.highOrCritical.length > 0;

if (json) {
  process.stdout.write(`${JSON.stringify({ ...result, ok: !failed }, null, 2)}\n`);
} else {
  const lines = [
    `Corpus benchmark (${fixturesDir})`,
    `Attack samples: ${result.attack.samples}; detections: ${Object.values(result.attack.detections).reduce((sum, count) => sum + count, 0)}`,
    `Benign samples: ${result.benign.samples}; findings: ${result.benign.findings}; high/critical false positives: ${result.benign.highOrCritical.length}`,
  ];
  if (Object.keys(result.attack.detections).length > 0) {
    lines.push('Attack detections by rule:');
    for (const [ruleId, count] of Object.entries(result.attack.detections).sort()) {
      lines.push(`  ${ruleId}: ${count}`);
    }
  }
  if (Object.keys(result.benign.byRule).length > 0) {
    lines.push('Benign findings by rule:');
    for (const [ruleId, count] of Object.entries(result.benign.byRule).sort()) {
      lines.push(`  ${ruleId}: ${count}`);
    }
  }
  for (const failure of result.attack.failures) {
    lines.push(`ATTACK FAILURE ${failure.fixture}: ${failure.message}`);
  }
  for (const finding of result.benign.highOrCritical) {
    lines.push(
      `BENIGN FALSE POSITIVE ${finding.file ?? finding.ruleId}: ${finding.ruleId} (${finding.severity})`,
    );
  }
  lines.push(failed ? 'Corpus benchmark FAILED' : 'Corpus benchmark passed');
  process.stdout.write(`${lines.join('\n')}\n`);
}

process.exitCode = failed ? 1 : 0;
