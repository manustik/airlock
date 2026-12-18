import type { Finding } from '../types.js';
import { maxSeverity } from './report.js';

/**
 * Build a trusted metadata-only summary safe to show to an AI model.
 * Never include finding evidence, messages, or metadata from untrusted input,
 * because those fields can themselves contain attacker-controlled text.
 */
export function formatFindingsForModel(
  findings: Finding[],
  options: { includeLocation?: boolean } = {},
): string {
  if (findings.length === 0) return 'Airlock scan: no findings.';
  const risk = maxSeverity(findings);
  const lines = [
    `Airlock scan: ${findings.length} finding(s), highest severity: ${risk}.`,
    'Findings metadata (trusted summary; evidence omitted):',
  ];
  for (const finding of findings) {
    let location = '';
    if (options.includeLocation && finding.file) {
      location = ` (${finding.file}${finding.line ? `:${finding.line}` : ''})`;
    }
    lines.push(
      `- [${finding.severity}] ${finding.ruleId} ${finding.title}${location}`,
    );
  }
  return lines.join('\n');
}
