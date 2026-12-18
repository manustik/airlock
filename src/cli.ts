#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { Command } from 'commander';
import type {
  CompiledRule,
  OutputFormat,
  ScanReport,
  Severity,
} from './types.js';
import {
  createReport,
  formatHumanReport,
  formatReport,
  meetsThreshold,
} from './core/report.js';
import { loadRules } from './core/rules.js';
import { scanRepo } from './core/scan-repo.js';
import {
  buildEmailUntrustedContent,
  emailRawSha256,
  sanitizeEmail,
} from './core/sanitize-email.js';
import { sanitizeText } from './core/sanitize-text.js';
import {
  FetchContentError,
  UnsafeUrlError,
  buildUrlUntrustedContent,
  fetchUrlSanitized,
} from './core/fetch-url.js';
import { wrapUntrustedContent } from './core/envelope.js';
import { formatFindingsForModel } from './core/summary.js';
import { TOOL_VERSION } from './version.js';
import { runMcpServer } from './mcp/server.js';

const FORMATS: OutputFormat[] = ['text', 'json', 'sarif', 'markdown'];
const FAIL_ON_VALUES: Array<Severity | 'never'> = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
  'never',
];

interface CommonScanOptions {
  format: string;
  failOn: string;
  rules: string[];
}

function parseFormat(value: string): OutputFormat {
  if (!FORMATS.includes(value as OutputFormat)) {
    throw new Error(
      `Invalid --format "${value}". Expected one of: ${FORMATS.join(', ')}`,
    );
  }
  return value as OutputFormat;
}

function parseFailOn(value: string): Severity | 'never' {
  if (!FAIL_ON_VALUES.includes(value as Severity | 'never')) {
    throw new Error(
      `Invalid --fail-on "${value}". Expected one of: ${FAIL_ON_VALUES.join(', ')}`,
    );
  }
  return value as Severity | 'never';
}

function collectOption(value: string, previous: string[] = []): string[] {
  return [...previous, value];
}

async function loadRulesFromOptions(options: CommonScanOptions): Promise<CompiledRule[]> {
  return loadRules({ extraPaths: options.rules ?? [] });
}

function outputReport(
  report: ScanReport,
  format: OutputFormat,
  failOn: Severity | 'never',
): number {
  process.stdout.write(formatReport(report, format));
  return meetsThreshold(report.findings, failOn) ? 1 : 0;
}

async function readInputFileOrStdin(filePath: string): Promise<string> {
  if (filePath === '-') {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) {
      chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer));
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  const info = await stat(filePath);
  if (!info.isFile()) {
    throw new Error(`Not a file: ${filePath}`);
  }
  if (info.size > 10_000_000) {
    throw new Error(`File is too large (${info.size} bytes > 10000000 byte limit).`);
  }
  return readFile(filePath, 'utf8');
}

async function main(): Promise<void> {
  const program = new Command();
  program
    .name('airlock')
    .description(
      'Zero-trust security harness for AI agents: sanitize untrusted context, scan agent configs, and expose safe MCP tools.',
    )
    .version(TOOL_VERSION, '-V, --version');

  const scan = program
    .command('scan')
    .description('Scan untrusted content or repositories for prompt injection and agent malware');

  scan
    .command('repo [path]')
    .description('Scan a repository for dangerous agent configs, hooks, tasks, hidden content, and IOCs')
    .option('--format <format>', 'Output format: text, json, sarif, markdown', 'text')
    .option('--fail-on <severity>', 'Exit 1 if findings reach this severity (or never)', 'high')
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option('--max-file-bytes <bytes>', 'Skip content scan for files larger than this many bytes', (value: string) => Number(value))
    .option('--large-script-bytes <bytes>', 'Size threshold for suspicious scripts', (value: string) => Number(value))
    .action(
      async (
        repoPath: string | undefined,
        options: CommonScanOptions & {
          maxFileBytes?: number;
          largeScriptBytes?: number;
        },
      ) => {
        const format = parseFormat(options.format);
        const failOn = parseFailOn(options.failOn);
        const rules = await loadRulesFromOptions(options);
        const root = repoPath ?? '.';
        const result = await scanRepo(root, {
          rules,
          ...(Number.isFinite(options.maxFileBytes)
            ? { maxFileBytes: options.maxFileBytes }
            : {}),
          ...(Number.isFinite(options.largeScriptBytes)
            ? { largeScriptBytes: options.largeScriptBytes }
            : {}),
        });
        const report = createReport({
          target: { kind: 'repo', value: root },
          findings: result.findings,
          stats: {
            scannedFiles: result.scannedFiles,
            agentFiles: result.agentFiles,
          },
          warnings: result.warnings,
        });
        process.exitCode = outputReport(report, format, failOn);
      },
    );

  scan
    .command('email <file>')
    .description('Scan and sanitize a .eml file (use "-" to read from stdin)')
    .option('--format <format>', 'Output format: text, json, sarif, markdown', 'text')
    .option('--fail-on <severity>', 'Exit 1 if findings reach this severity (or never)', 'high')
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option('--content', 'Include the sanitized content wrapped as untrusted data', false)
    .action(
      async (file: string, options: CommonScanOptions & { content: boolean }) => {
        const format = parseFormat(options.format);
        const failOn = parseFailOn(options.failOn);
        const rules = await loadRulesFromOptions(options);
        const raw = await readInputFileOrStdin(file);
        const source = file === '-' ? 'stdin' : file;
        const sha256 = emailRawSha256(raw);
        const result = await sanitizeEmail(raw, { rules, filePath: source });
        const envelope = options.content
          ? buildEmailUntrustedContent(result, source, sha256)
          : undefined;
        const report = createReport({
          target: { kind: 'email', value: source, sha256 },
          findings: result.findings,
          stats: { attachments: result.attachments },
          ...(envelope !== undefined ? { content: envelope } : {}),
        });
        if (format === 'text' && options.content && envelope) {
          process.stdout.write(`${formatHumanReport(report)}\n\n${envelope}`);
          process.exitCode = meetsThreshold(report.findings, failOn) ? 1 : 0;
          return;
        }
        process.exitCode = outputReport(report, format, failOn);
      },
    );

  scan
    .command('url <url>')
    .description('Fetch and scan a URL for hidden content and prompt injection (SSRF-safe)')
    .option('--format <format>', 'Output format: text, json, sarif, markdown', 'text')
    .option('--fail-on <severity>', 'Exit 1 if findings reach this severity (or never)', 'high')
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option('--content', 'Include the sanitized visible content', false)
    .action(
      async (url: string, options: CommonScanOptions & { content: boolean }) => {
        const format = parseFormat(options.format);
        const failOn = parseFailOn(options.failOn);
        const rules = await loadRulesFromOptions(options);
        const result = await fetchUrlSanitized(url, { rules });
        const envelope = options.content
          ? buildUrlUntrustedContent(result)
          : undefined;
        const report = createReport({
          target: {
            kind: 'url',
            value: url,
            finalUrl: result.finalUrl,
            contentType: result.contentType,
            sha256: result.sha256,
          },
          findings: result.findings,
          ...(envelope !== undefined ? { content: envelope } : {}),
        });
        if (format === 'text' && options.content && envelope) {
          process.stdout.write(`${formatHumanReport(report)}\n\n${envelope}`);
          process.exitCode = meetsThreshold(report.findings, failOn) ? 1 : 0;
          return;
        }
        process.exitCode = outputReport(report, format, failOn);
      },
    );

  scan
    .command('text [file]')
    .description('Scan arbitrary text from a file, or "-" to read stdin')
    .option('--format <format>', 'Output format: text, json, sarif, markdown', 'text')
    .option('--fail-on <severity>', 'Exit 1 if findings reach this severity (or never)', 'high')
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option('--content', 'Include the sanitized text wrapped as untrusted data', false)
    .action(
      async (file: string | undefined, options: CommonScanOptions & { content: boolean }) => {
        const format = parseFormat(options.format);
        const failOn = parseFailOn(options.failOn);
        const rules = await loadRulesFromOptions(options);
        const source = file ?? '-';
        const input = await readInputFileOrStdin(source);
        const sha256 = createHash('sha256').update(input).digest('hex');
        const result = sanitizeText(input, { target: 'text', rules });
        const envelope = options.content
          ? wrapUntrustedContent({
              kind: 'file',
              content: result.text,
              provenance: source === '-' ? 'stdin' : source,
              sha256,
              findingsSummary: `${result.findings.length} finding(s)`,
            })
          : undefined;
        const report = createReport({
          target: { kind: 'text', value: source, sha256 },
          findings: result.findings,
          ...(envelope !== undefined ? { content: envelope } : {}),
        });
        if (format === 'text' && options.content && envelope) {
          process.stdout.write(`${formatHumanReport(report)}\n\n${envelope}`);
          process.exitCode = meetsThreshold(report.findings, failOn) ? 1 : 0;
          return;
        }
        process.exitCode = outputReport(report, format, failOn);
      },
    );

  program
    .command('fetch <url>')
    .description('Fetch a URL and print sanitized visible content wrapped as untrusted data')
    .option('--json', 'Print JSON including report, findings, and wrapped content', false)
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option('--fail-on <severity>', 'Exit 1 if findings reach this severity (or never)', 'never')
    .action(
      async (
        url: string,
        options: { json: boolean; rules: string[]; failOn: string },
      ) => {
        const failOn = parseFailOn(options.failOn);
        const rules = await loadRulesFromOptions({
          rules: options.rules,
          format: 'text',
          failOn: options.failOn,
        });
        const result = await fetchUrlSanitized(url, { rules });
        const envelope = buildUrlUntrustedContent(result);
        if (options.json) {
          const report = createReport({
            target: {
              kind: 'url',
              value: url,
              finalUrl: result.finalUrl,
              contentType: result.contentType,
              sha256: result.sha256,
            },
            findings: result.findings,
            content: envelope,
          });
          process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
        } else {
          process.stdout.write(envelope);
          process.stderr.write(
            `${formatFindingsForModel(result.findings)}\n`,
          );
        }
        process.exitCode = meetsThreshold(result.findings, failOn) ? 1 : 0;
      },
    );

  program
    .command('mcp')
    .description('Run the Airlock MCP server over stdio (safe_fetch, read_email, sanitize_text, scan_repo)')
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .action(async (options: { rules: string[] }) => {
      const rules = await loadRules({ extraPaths: options.rules ?? [] });
      await runMcpServer({ rules });
    });

  await program.parseAsync(process.argv);
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  const hint =
    error instanceof UnsafeUrlError || error instanceof FetchContentError
      ? ' (fetch safety check)'
      : '';
  process.stderr.write(`airlock: error${hint}: ${message}\n`);
  process.exitCode = 2;
});
