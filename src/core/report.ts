import { createHash } from 'node:crypto';
import pc from 'picocolors';
import type {
  Finding,
  ScanReport,
  ScanStats,
  ScanTarget,
  Severity,
  TargetKind,
} from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { TOOL_NAME, TOOL_VERSION } from '../version.js';

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export function maxSeverity(findings: Finding[]): Severity | 'none' {
  let best: Severity | 'none' = 'none';
  for (const finding of findings) {
    if (best === 'none' || SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]) {
      best = finding.severity;
    }
  }
  return best;
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const finding of findings) {
    counts[finding.severity] += 1;
  }
  return counts;
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sev = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sev !== 0) return sev;
    const file = (a.file ?? '').localeCompare(b.file ?? '');
    if (file !== 0) return file;
    const line = (a.line ?? 0) - (b.line ?? 0);
    if (line !== 0) return line;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

export function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const result: Finding[] = [];
  for (const finding of findings) {
    const key = [
      finding.ruleId,
      finding.severity,
      finding.file ?? '',
      finding.line ?? '',
      finding.column ?? '',
      finding.message,
      finding.evidence ?? '',
    ].join('\u0000');
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(finding);
  }
  return result;
}

export interface CreateReportOptions {
  target: ScanTarget;
  content?: string;
  stats?: ScanStats;
  warnings?: string[];
  findings: Finding[];
}

export function createReport(options: CreateReportOptions): ScanReport {
  const findings = sortFindings(dedupeFindings(options.findings));
  const report: ScanReport = {
    schemaVersion: '1',
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    target: options.target,
    scannedAt: new Date().toISOString(),
    risk: maxSeverity(findings),
    counts: countBySeverity(findings),
    findings,
  };
  if (options.content !== undefined) report.content = options.content;
  if (options.stats !== undefined) report.stats = options.stats;
  if (options.warnings !== undefined && options.warnings.length > 0) {
    report.warnings = options.warnings;
  }
  return report;
}

export function createTextReport(
  kind: TargetKind,
  value: string,
  findings: Finding[],
  extras: Omit<CreateReportOptions, 'target' | 'findings'> = {},
): ScanReport {
  return createReport({ ...extras, target: { kind, value }, findings });
}

export function meetsThreshold(
  findings: Finding[],
  failOn: Severity | 'never',
): boolean {
  if (failOn === 'never') return false;
  const threshold = SEVERITY_ORDER[failOn];
  return findings.some((finding) => SEVERITY_ORDER[finding.severity] >= threshold);
}

function colorSeverity(severity: Severity, text: string): string {
  switch (severity) {
    case 'critical':
      return pc.bgRed(pc.white(pc.bold(text)));
    case 'high':
      return pc.red(pc.bold(text));
    case 'medium':
      return pc.yellow(pc.bold(text));
    case 'low':
      return pc.cyan(text);
    case 'info':
      return pc.gray(text);
  }
}

function summaryCounts(report: ScanReport): string {
  return SEVERITIES.filter((s) => report.counts[s] > 0)
    .map((s) => `${s}=${report.counts[s]}`)
    .join(' ');
}

export function formatHumanReport(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(
    `${pc.bold('airlock')} ${report.tool.version} — ${report.target.kind}: ${report.target.value}`,
  );
  if (report.target.finalUrl && report.target.finalUrl !== report.target.value) {
    lines.push(`Final URL: ${report.target.finalUrl}`);
  }
  if (report.stats?.scannedFiles !== undefined) {
    lines.push(
      `Scanned files: ${report.stats.scannedFiles}` +
        (report.stats.agentFiles?.length
          ? ` · Agent/config files: ${report.stats.agentFiles.length}`
          : ''),
    );
  }
  const riskLabel =
    report.risk === 'none'
      ? pc.green('none')
      : colorSeverity(report.risk, report.risk.toUpperCase());
  lines.push(
    `Risk: ${riskLabel} · Findings: ${report.findings.length}` +
      (report.findings.length > 0 ? ` (${summaryCounts(report)})` : ''),
  );

  if (report.findings.length === 0) {
    lines.push(pc.green('No findings.'));
  } else {
    lines.push('');
    for (const finding of report.findings) {
      const location = finding.file
        ? `${finding.file}${finding.line ? `:${finding.line}${finding.column ? `:${finding.column}` : ''}` : ''}`
        : '';
      lines.push(
        `${colorSeverity(finding.severity, `[${finding.severity.toUpperCase()}]`)} ${pc.bold(finding.title)} (${finding.ruleId})`,
      );
      if (location) lines.push(`  Location: ${location}`);
      lines.push(`  ${finding.message}`);
      if (finding.evidence) lines.push(`  Evidence: ${finding.evidence}`);
      if (finding.remediation) lines.push(`  Fix: ${finding.remediation}`);
      lines.push('');
    }
  }

  if (report.warnings && report.warnings.length > 0) {
    lines.push(pc.yellow('Warnings:'));
    for (const warning of report.warnings) lines.push(`  - ${warning}`);
  }
  return lines.join('\n').trimEnd();
}

export function formatJsonReport(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`# Airlock report — ${report.target.kind}: \`${report.target.value}\``);
  lines.push('');
  lines.push(`- **Risk:** ${report.risk}`);
  lines.push(`- **Findings:** ${report.findings.length}`);
  lines.push(`- **Tool:** airlock ${report.tool.version}`);
  lines.push('');
  if (report.findings.length === 0) {
    lines.push('No findings.');
  } else {
    lines.push('| Severity | Rule | Title | Location |');
    lines.push('| --- | --- | --- | --- |');
    for (const finding of report.findings) {
      const location = finding.file
        ? `${finding.file}${finding.line ? `:${finding.line}` : ''}`
        : '';
      lines.push(
        `| ${finding.severity} | ${finding.ruleId} | ${finding.title.replace(/\|/g, '\\|')} | ${location} |`,
      );
    }
    lines.push('');
    for (const finding of report.findings) {
      lines.push(`## [${finding.severity.toUpperCase()}] ${finding.title} (${finding.ruleId})`);
      lines.push('');
      if (finding.file) {
        lines.push(`**Location:** \`${finding.file}${finding.line ? `:${finding.line}` : ''}\``);
        lines.push('');
      }
      lines.push(finding.message);
      lines.push('');
      if (finding.evidence) {
        lines.push(`**Evidence:** \`${finding.evidence.replace(/`/g, "'")}\``);
        lines.push('');
      }
      if (finding.remediation) {
        lines.push(`**Remediation:** ${finding.remediation}`);
        lines.push('');
      }
    }
  }
  return `${lines.join('\n').trimEnd()}\n`;
}

function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function formatSarifReport(report: ScanReport): string {
  const ruleMap = new Map<string, (typeof report.findings)[number]>();
  for (const finding of report.findings) {
    if (!ruleMap.has(finding.ruleId)) ruleMap.set(finding.ruleId, finding);
  }
  const rules = [...ruleMap.values()].map((finding) => ({
    id: finding.ruleId,
    name: finding.title.replace(/[^A-Za-z0-9]+/g, '_'),
    shortDescription: { text: finding.title },
    fullDescription: { text: finding.message },
    help: finding.remediation
      ? { text: finding.remediation, markdown: finding.remediation }
      : undefined,
    properties: {
      severity: finding.severity,
      category: finding.category,
      tags: [finding.category],
    },
  }));

  const results = report.findings.map((finding) => {
    const fingerprint = createHash('sha256')
      .update(
        [
          finding.ruleId,
          finding.file ?? '',
          finding.line ?? '',
          finding.column ?? '',
          finding.title,
        ].join('|'),
      )
      .digest('hex')
      .slice(0, 32);
    const result: Record<string, unknown> = {
      ruleId: finding.ruleId,
      level: sarifLevel(finding.severity),
      message: { text: `${finding.title}: ${finding.message}` },
      partialFingerprints: {
        'airlockFingerprint/v1': fingerprint,
      },
      properties: {
        severity: finding.severity,
        category: finding.category,
        ...(finding.metadata ?? {}),
      },
    };
    if (finding.file) {
      result.locations = [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.file.replace(/\\/g, '/') },
            region: {
              startLine: finding.line ?? 1,
              startColumn: finding.column ?? 1,
            },
          },
        },
      ];
    }
    if (finding.evidence) {
      result.snippet = { text: finding.evidence };
    }
    return result;
  });

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: 'https://github.com/manustik/airlock',
            rules,
          },
        },
        results,
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

export function formatReport(
  report: ScanReport,
  format: 'text' | 'json' | 'sarif' | 'markdown',
): string {
  switch (format) {
    case 'json':
      return formatJsonReport(report);
    case 'sarif':
      return formatSarifReport(report);
    case 'markdown':
      return formatMarkdownReport(report);
    case 'text':
      return `${formatHumanReport(report)}\n`;
  }
}
