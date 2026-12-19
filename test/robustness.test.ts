import { beforeAll, describe, expect, it } from 'vitest';
import type { CompiledRule } from '../src/types.js';
import {
  loadRules,
  sanitizeEmail,
  sanitizeHtml,
  sanitizeText,
} from '../src/index.js';

let rules: CompiledRule[];

beforeAll(async () => {
  rules = await loadRules();
});

describe('robustness / bounded processing', () => {
  it('handles large whitespace-heavy files without catastrophic backtracking', () => {
    const input = `x\n${' '.repeat(1_100_000)}`;
    const started = performance.now();
    const result = sanitizeText(input, { target: 'repo', rules });
    const elapsed = performance.now() - started;
    expect(result.findings).toEqual([]);
    expect(elapsed).toBeLessThan(3000);
  });

  it('handles malformed HTML with deeply nested tags without crashing', () => {
    const html = `${'<div>'.repeat(2000)}hello${'</div>'.repeat(1500)}<script>alert(1)</script>`;
    const started = performance.now();
    const result = sanitizeHtml(html, { target: 'url', rules });
    expect(result.text).toContain('hello');
    expect(result.text).not.toContain('alert(1)');
    expect(performance.now() - started).toBeLessThan(3000);
  });

  it('handles malformed email input gracefully', async () => {
    const raw =
      'From: test@example.com\r\nSubject: Hello\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<div>Visible body</div>';
    const result = await sanitizeEmail(raw, { rules });
    expect(result.text).toContain('Visible body');
  });

  it('does not hang on very long base64-like random data', () => {
    const blob = 'A'.repeat(150_000);
    const started = performance.now();
    const result = sanitizeText(`prefix ${blob} suffix`, { target: 'text', rules });
    expect(result.findings).toEqual([]);
    expect(performance.now() - started).toBeLessThan(3000);
  });

  it('strips a large set of invisible Unicode characters bounded', () => {
    const invisible = '\u200B\u200C\u200D\u200E\u200F\u202E\u2060\uFEFF'.repeat(500);
    const started = performance.now();
    const result = sanitizeText(`hello${invisible}world`, { target: 'text', rules });
    expect(result.text).toBe('helloworld');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(performance.now() - started).toBeLessThan(3000);
  });
});
