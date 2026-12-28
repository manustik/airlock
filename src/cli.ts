#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFile, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Command } from 'commander';
import type {
  CompiledRule,
  Finding,
  OutputFormat,
  ScanReport,
  Severity,
} from './types.js';
import {
  applyRuleOverrides,
  emptyConfig,
  isFindingIgnored,
  loadConfig,
  type AirlockConfig,
} from './core/config.js';
import {
  createReport,
  formatHumanReport,
  formatReport,
  meetsThreshold,
} from './core/report.js';
import {
  buildAuditRunList,
  collectAuditRuns,
  readAuditLog,
  verifyAuditLog,
} from './core/audit.js';
import { loadRules } from './core/rules.js';
import { scanRepo } from './core/scan-repo.js';
import { scanIncident } from './core/incident.js';
import {
  installSignedRuleBundle,
  verifySignedRuleBundle,
} from './core/rule-feed.js';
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
import {
  createBaselineFindings,
  diffAgainstBaseline,
  generateAgentSbom,
  getGitChangedFiles,
  readBaselineFile,
} from './core/sbom.js';
import {
  formatRunPlanJson,
  runAgent,
  type ContainerRuntimePreference,
  type RunProfile,
} from './core/runner.js';
import {
  applyPolicyToRunOptions,
  loadPolicy,
  type RunPolicyInputs,
} from './core/policy.js';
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
  config?: string;
}

interface RulesOptions {
  rules?: string[];
  config?: string;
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

async function loadRulesFromOptions(
  options: RulesOptions,
): Promise<CompiledRule[]> {
  return loadRules({ extraPaths: options.rules ?? [] });
}

async function resolveRulesAndConfig(
  options: RulesOptions,
): Promise<{ rules: CompiledRule[]; config: AirlockConfig }> {
  const config = options.config ? await loadConfig(options.config) : emptyConfig();
  const loaded = await loadRulesFromOptions(options);
  return { rules: applyRuleOverrides(loaded, config.rules), config };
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

function quoteArg(arg: string): string {
  if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(arg)) return arg;
  return `'${arg.replace(/'/g, `'\\''`)}'`;
}

function validateRunProfile(value: string): RunProfile {
  if (value !== 'untrusted' && value !== 'trusted') {
    throw new Error(
      `Invalid --profile "${value}". Expected "untrusted" or "trusted".`,
    );
  }
  return value;
}

function validateRuntime(value: string): ContainerRuntimePreference {
  if (value !== 'auto' && value !== 'docker' && value !== 'podman') {
    throw new Error(
      `Invalid --runtime "${value}". Expected "auto", "docker" or "podman".`,
    );
  }
  return value;
}

async function main(): Promise<void> {
  const program = new Command();
  program
    .name('airlock')
    .description(
      'Zero-trust security harness for AI agents: sanitize untrusted context, scan agent configs, expose safe MCP tools, and run agents in isolated sandboxes.',
    )
    .version(TOOL_VERSION, '-V, --version');

  const configOption = [
    '--config <path>',
    'Explicit Airlock config YAML for rule overrides/ignores/limits (untrusted repo configs are never auto-loaded)',
  ] as const;

  const scan = program
    .command('scan')
    .description(
      'Scan untrusted content or repositories for prompt injection and agent malware',
    );

  scan
    .command('repo [path]')
    .description(
      'Scan a repository for dangerous agent configs, hooks, tasks, hidden content, and IOCs',
    )
    .option('--format <format>', 'Output format: text, json, sarif, markdown', 'text')
    .option('--fail-on <severity>', 'Exit 1 if findings reach this severity (or never)', 'high')
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option(...configOption)
    .option('--max-file-bytes <bytes>', 'Skip content scan for files larger than this many bytes', (value: string) => Number(value))
    .option('--large-script-bytes <bytes>', 'Size threshold for suspicious scripts', (value: string) => Number(value))
    .option('--baseline <file>', 'Compare agent surfaces against an approved SBOM baseline JSON')
    .option('--diff <range>', 'Scan only agent files changed in a git revision range (e.g. origin/main...HEAD)')
    .action(
      async (
        repoPath: string | undefined,
        options: CommonScanOptions & {
          maxFileBytes?: number;
          largeScriptBytes?: number;
          baseline?: string;
          diff?: string;
        },
      ) => {
        const format = parseFormat(options.format);
        const failOn = parseFailOn(options.failOn);
        const { rules, config } = await resolveRulesAndConfig(options);
        const root = repoPath ?? '.';
        const onlyFiles = options.diff
          ? await getGitChangedFiles(root, options.diff)
          : undefined;
        const result = await scanRepo(root, {
          rules,
          config,
          ...(onlyFiles ? { onlyFiles } : {}),
          ...(Number.isFinite(options.maxFileBytes)
            ? { maxFileBytes: options.maxFileBytes }
            : {}),
          ...(Number.isFinite(options.largeScriptBytes)
            ? { largeScriptBytes: options.largeScriptBytes }
            : {}),
        });
        const extraFindings: Finding[] = [];
        if (options.baseline) {
          const previous = await readBaselineFile(options.baseline);
          const current = await generateAgentSbom(root);
          const diff = diffAgainstBaseline(current, previous);
          extraFindings.push(
            ...createBaselineFindings(diff).filter(
              (finding) => !isFindingIgnored(finding, config),
            ),
          );
        }
        const report = createReport({
          target: { kind: 'repo', value: root },
          findings: [...result.findings, ...extraFindings],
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
    .option(...configOption)
    .option('--content', 'Include the sanitized content wrapped as untrusted data', false)
    .action(
      async (file: string, options: CommonScanOptions & { content: boolean }) => {
        const format = parseFormat(options.format);
        const failOn = parseFailOn(options.failOn);
        const { rules } = await resolveRulesAndConfig(options);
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
    .option(...configOption)
    .option('--content', 'Include the sanitized visible content', false)
    .option('--dom-diff', 'Compare heuristic HTML input with optional Playwright/Chromium rendered text', false)
    .action(
      async (url: string, options: CommonScanOptions & { content: boolean; domDiff: boolean }) => {
        const format = parseFormat(options.format);
        const failOn = parseFailOn(options.failOn);
        const { rules } = await resolveRulesAndConfig(options);
        const result = await fetchUrlSanitized(url, { rules, domVisibilityDiff: options.domDiff });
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
          ...(result.warnings && result.warnings.length > 0 ? { warnings: result.warnings } : {}),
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
    .option(...configOption)
    .option('--content', 'Include the sanitized text wrapped as untrusted data', false)
    .action(
      async (
        file: string | undefined,
        options: CommonScanOptions & { content: boolean },
      ) => {
        const format = parseFormat(options.format);
        const failOn = parseFailOn(options.failOn);
        const { rules } = await resolveRulesAndConfig(options);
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
    .command('sbom [path]')
    .description(
      'Generate an Agent SBOM JSON inventory of agent configs/instructions/scripts with paths, kinds, sizes, and SHA-256 hashes',
    )
    .option('--output <file>', 'Write SBOM JSON to a file instead of stdout')
    .action(async (repoPath: string | undefined, options: { output?: string }) => {
      const root = repoPath ?? '.';
      const sbom = await generateAgentSbom(root);
      const json = `${JSON.stringify(sbom, null, 2)}\n`;
      if (options.output) {
        await writeFile(options.output, json, 'utf8');
        process.stderr.write(
          `Airlock Agent SBOM written to ${options.output} (${sbom.entries.length} entries). Review it before trusting as a baseline.\n`,
        );
      } else {
        process.stdout.write(json);
      }
    });

  program
    .command('fetch <url>')
    .description('Fetch a URL and print sanitized visible content wrapped as untrusted data')
    .option('--json', 'Print JSON including report, findings, and wrapped content', false)
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option(...configOption)
    .option('--fail-on <severity>', 'Exit 1 if findings reach this severity (or never)', 'never')
    .option('--dom-diff', 'Compare heuristic HTML input with optional Playwright/Chromium rendered text', false)
    .action(
      async (
        url: string,
        options: { json: boolean; rules: string[]; failOn: string; config?: string; domDiff: boolean },
      ) => {
        const failOn = parseFailOn(options.failOn);
        const { rules } = await resolveRulesAndConfig(options);
        const result = await fetchUrlSanitized(url, { rules, domVisibilityDiff: options.domDiff });
        const envelope = buildUrlUntrustedContent(result);
        for (const warning of result.warnings ?? []) {
          process.stderr.write(`airlock warning: ${warning}\n`);
        }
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
            ...(result.warnings && result.warnings.length > 0 ? { warnings: result.warnings } : {}),
          });
          process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
        } else {
          process.stdout.write(envelope);
          process.stderr.write(`${formatFindingsForModel(result.findings)}\n`);
        }
        process.exitCode = meetsThreshold(result.findings, failOn) ? 1 : 0;
      },
    );

  const runCommand = program
    .command('run')
    .description(
      'Run an AI coding agent inside a hardened sandbox (rootless Docker/Podman) with hook lockdown, no host credentials, no network by default, git guard, and audit log',
    )
    .option('--repo <path>', 'Repository to copy into the sandbox', '.')
    .option(
      '--policy <file>',
      'Explicit YAML run policy file providing defaults (never auto-loaded from the repo; CLI flags override)',
    )
    .option(
      '--agent <name>',
      'Agent name: claude, codex, gemini, cursor, opencode, aider, or custom (with --command)',
      'claude',
    )
    .option('--command <executable>', 'Executable to run in the container (overrides --agent mapping)')
    .option('--agent-arg <arg>', 'Argument passed to the agent command (repeatable)', collectOption, [])
    .option(
      '--image <image>',
      'Container image containing the agent CLI and git at /usr/bin/git',
      'airlock-agent:latest',
    )
    .option('--profile <profile>', 'Security profile: untrusted or trusted', 'untrusted')
    .option('--trusted-baseline <file>', 'Approved Agent SBOM JSON required to match before a trusted-profile run')
    .option('--runtime <runtime>', 'Container runtime: auto, docker or podman', 'auto')
    .option('--state-dir <path>', 'Directory for run workspaces, quarantine and audit logs (outside repo)')
    .option('--dry-run', 'Prepare workspace/quarantine/audit and print sandbox plan without executing', false)
    .option('--json', 'Print the dry-run sandbox plan as JSON (requires --dry-run)', false)
    .option('--allow-push', 'Allow git push inside the sandbox to allowlisted remotes only', false)
    .option('--allow-remote <prefix>', 'Allowed git remote URL prefix (repeatable)', collectOption, [])
    .option(
      '--allow-domain <domain>',
      'Allowed egress domain via allowlisted proxy sidecar (repeatable; supports *.example.com and host:port)',
      collectOption,
      [],
    )
    .option('--proxy-image <image>', 'Proxy sidecar image with Node.js', 'node:22-alpine')
    .option('--allow-network', 'Disable network isolation (NOT recommended; opt-in)', false)
    .option('--env <name>', 'Pass a host environment variable into the sandbox (name only; repeatable)', collectOption, [])
    .option('--memory <limit>', 'Container memory limit', '2g')
    .option('--cpus <count>', 'Container CPU limit', '2')
    .option('--pids-limit <count>', 'Container PID limit', (value: string) => Number(value))
    .action(
      async (options: {
        repo: string;
        agent: string;
        command?: string;
        agentArg: string[];
        image: string;
        profile: string;
        trustedBaseline?: string;
        runtime: string;
        stateDir?: string;
        dryRun: boolean;
        json: boolean;
        allowPush: boolean;
        allowRemote: string[];
        allowDomain: string[];
        proxyImage: string;
        allowNetwork: boolean;
        env: string[];
        memory: string;
        cpus: string;
        pidsLimit?: number;
        policy?: string;
      }, command: Command) => {
        if (options.json && !options.dryRun) {
          throw new Error('--json requires --dry-run.');
        }
        const loadedPolicy = options.policy ? await loadPolicy(options.policy) : null;
        const merged = applyPolicyToRunOptions(
          loadedPolicy?.policy ?? null,
          {
            profile: options.profile,
            runtime: options.runtime,
            image: options.image,
            trustedBaseline: options.trustedBaseline,
            allowPush: options.allowPush,
            allowRemote: options.allowRemote,
            allowDomain: options.allowDomain,
            proxyImage: options.proxyImage,
            env: options.env,
            memory: options.memory,
            cpus: options.cpus,
            pidsLimit: options.pidsLimit,
          } satisfies RunPolicyInputs,
          (name) => command.getOptionValueSource(name) === 'cli',
        );
        const profile = validateRunProfile(merged.profile);
        const runtime = validateRuntime(merged.runtime);
        const result = await runAgent({
          repoPath: options.repo,
          agent: options.agent,
          ...(options.command ? { command: options.command } : {}),
          agentArgs: options.agentArg,
          image: merged.image,
          profile,
          ...(merged.trustedBaseline ? { trustedBaseline: merged.trustedBaseline } : {}),
          runtime,
          ...(options.stateDir ? { stateDir: options.stateDir } : {}),
          dryRun: options.dryRun,
          allowPush: merged.allowPush,
          allowedRemotes: merged.allowRemote,
          allowedDomains: merged.allowDomain,
          proxyImage: merged.proxyImage,
          allowNetwork: options.allowNetwork,
          envPassthrough: merged.env,
          memory: merged.memory,
          cpus: merged.cpus,
          ...(Number.isFinite(merged.pidsLimit)
            ? { pidsLimit: merged.pidsLimit }
            : {}),
          ...(loadedPolicy
            ? { policyInfo: { path: loadedPolicy.path, sha256: loadedPolicy.sha256 } }
            : {}),
        });
        const { plan } = result;
        if (options.dryRun && options.json) {
          process.stdout.write(
            formatRunPlanJson(
              plan,
              loadedPolicy
                ? { path: loadedPolicy.path, sha256: loadedPolicy.sha256 }
                : undefined,
            ),
          );
        } else if (options.dryRun) {
          const lines = [
            'Airlock sandbox plan (dry-run, not executed)',
            ...(loadedPolicy
              ? [`  Policy:        ${loadedPolicy.path} (sha256 ${loadedPolicy.sha256})`]
              : []),
            `  Run ID:        ${plan.runId}`,
            `  Agent:         ${plan.agent}`,
            `  Profile:       ${plan.profile}`,
            `  Runtime:       ${plan.runtime}`,
            `  Image:         ${plan.image}`,
            `  Network:       ${plan.network}${plan.allowedDomains.length ? ` (allow: ${plan.allowedDomains.join(', ')}; proxy image: ${plan.proxyImage}; network: ${plan.internalNetworkName})` : ''}`,
            `  Workspace:     ${plan.workspaceDir}`,
            `  Quarantine:    ${plan.quarantineDir} (${plan.quarantine.length} file(s))`,
            `  Audit log:     ${plan.auditPath}`,
            ...(plan.egressLogPath ? [`  Egress log:    ${plan.egressLogPath}`] : []),
            `  Allow push:    ${plan.allowPush}${plan.allowedRemotes.length ? ` (${plan.allowedRemotes.join(', ')})` : ''}`,
            `  Env passed:    ${plan.envNames.length ? plan.envNames.join(', ') : '(none)'}`,
            `  Command:       ${[plan.runtime, ...plan.runtimeArgs].map(quoteArg).join(' ')}`,
          ];
          if (plan.warnings.length > 0) {
            lines.push('  Warnings:');
            for (const warning of plan.warnings) lines.push(`    - ${warning}`);
          }
          process.stdout.write(`${lines.join('\n')}\n`);
        } else {
          process.stderr.write(
            `airlock run ${plan.runId}: ${plan.profile} profile · network=${plan.network} · workspace=${plan.workspaceDir} · audit=${plan.auditPath}\n`,
          );
          for (const warning of plan.warnings) {
            process.stderr.write(`airlock warning: ${warning}\n`);
          }
          process.stderr.write(
            `airlock run finished with exit code ${result.exitCode}; workspace kept at ${plan.workspaceDir}\n`,
          );
        }
        process.exitCode = result.exitCode;
      },
    );

  const incident = program
    .command('incident')
    .description('Incident response scanners for AI Hulud-style compromises');

  incident
    .command('scan [path]')
    .description('Scan a repository and/or home directory for AI Hulud-style markers and agent surfaces; prints a safe remediation runbook')
    .option('--home <dir>', 'Home directory to scan for host markers and agent configs')
    .option('--json', 'Print JSON result', false)
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option(...configOption)
    .action(
      async (
        repoPath: string | undefined,
        options: { home?: string; json: boolean; rules: string[]; config?: string },
      ) => {
        const { rules, config } = await resolveRulesAndConfig(options);
        const effectiveRepo = repoPath ?? (options.home ? undefined : '.');
        const result = await scanIncident({
          ...(effectiveRepo ? { repoPath: effectiveRepo } : {}),
          ...(options.home ? { homePath: options.home } : {}),
          rules,
          config,
        });
        if (options.json) {
          process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
        } else {
          const lines = [
            `Airlock incident scan${result.repoPath ? ` — repo: ${result.repoPath}` : ''}${result.homePath ? ` — home: ${result.homePath}` : ''}`,
            `Risk: ${result.risk.toUpperCase()} · Findings: ${result.findings.length}`,
            `  critical=${result.counts.critical} high=${result.counts.high} medium=${result.counts.medium} low=${result.counts.low} info=${result.counts.info}`,
          ];
          if (result.findings.length > 0) {
            lines.push('', 'Findings:');
            for (const finding of result.findings) {
              lines.push(
                `- [${finding.severity.toUpperCase()}] ${finding.ruleId}${finding.file ? ` (${finding.file}${finding.line ? `:${finding.line}` : ''})` : ''}: ${finding.title}`,
              );
              if (finding.message) lines.push(`  ${finding.message}`);
            }
          } else {
            lines.push('', 'No incident indicators found in the scanned paths.');
          }
          lines.push(
            '',
            `IMPORTANT: ${result.tokenRevocationWarning}`,
            '',
            'Runbook:',
            ...result.runbook.map((step, index) => `${index + 1}. ${step}`),
          );
          process.stdout.write(`${lines.join('\n')}\n`);
        }
        const severe = result.findings.some(
          (finding) => finding.severity === 'high' || finding.severity === 'critical',
        );
        process.exitCode = severe ? 1 : 0;
      },
    );

  const rulesCommand = program
    .command('rules')
    .description('Verify or install signed community rule bundles');

  rulesCommand
    .command('verify <file>')
    .description('Verify an Ed25519-signed rule bundle JSON file')
    .requiredOption('--public-key <file>', 'Ed25519 public key PEM file')
    .option('--json', 'Print JSON result', false)
    .action(async (file: string, options: { publicKey: string; json: boolean }) => {
      const bundle = JSON.parse(await readFile(file, 'utf8')) as unknown;
      const publicKey = await readFile(options.publicKey, 'utf8');
      const verification = verifySignedRuleBundle(bundle, publicKey);
      if (options.json) {
        process.stdout.write(
          `${JSON.stringify(
            {
              valid: verification.valid,
              ...(verification.error ? { error: verification.error } : {}),
              ruleCount: verification.ruleCount,
              ...(verification.bundle
                ? {
                    id: verification.bundle.id,
                    version: verification.bundle.version,
                    issuedAt: verification.bundle.issuedAt,
                    keyId: verification.bundle.signature.keyId,
                  }
                : {}),
            },
            null,
            2,
          )}\n`,
        );
      } else if (verification.valid && verification.bundle) {
        process.stdout.write(
          `Signed rule bundle valid: ${verification.bundle.id}@${verification.bundle.version} (${verification.ruleCount} rule(s)).\n`,
        );
      } else {
        process.stderr.write(`Signed rule bundle INVALID: ${verification.error}\n`);
      }
      process.exitCode = verification.valid ? 0 : 1;
    });

  rulesCommand
    .command('install <file>')
    .description('Verify a signed rule bundle and write its YAML rules to an explicit directory')
    .requiredOption('--public-key <file>', 'Ed25519 public key PEM file')
    .requiredOption('--output <dir>', 'Directory to write the verified rules file')
    .option('--json', 'Print JSON result', false)
    .action(
      async (
        file: string,
        options: { publicKey: string; output: string; json: boolean },
      ) => {
        const bundle = JSON.parse(await readFile(file, 'utf8')) as unknown;
        const publicKey = await readFile(options.publicKey, 'utf8');
        const installed = await installSignedRuleBundle(bundle, publicKey, options.output);
        if (options.json) {
          process.stdout.write(
            `${JSON.stringify(
              {
                path: installed.path,
                ruleCount: installed.ruleCount,
                id: installed.bundle.id,
                version: installed.bundle.version,
              },
              null,
              2,
            )}\n`,
          );
        } else {
          process.stdout.write(
            `Installed ${installed.ruleCount} signed rule(s) from ${installed.bundle.id}@${installed.bundle.version} to ${installed.path}. Pass --rules ${options.output} to opt in.\n`,
          );
        }
      },
    );

  const audit = program
    .command('audit')
    .description('Inspect or verify hash-chained Airlock run audit logs');

  audit
    .command('verify <file>')
    .description('Verify the hash chain and sequence of an audit log')
    .option('--json', 'Print JSON result', false)
    .action(async (file: string, options: { json: boolean }) => {
      const events = await readAuditLog(file);
      const verification = verifyAuditLog(events);
      if (options.json) {
        process.stdout.write(`${JSON.stringify(verification, null, 2)}\n`);
      } else if (verification.valid) {
        process.stdout.write(
          `Audit log valid: ${verification.events} event(s), hash chain intact.\n`,
        );
      } else {
        process.stdout.write(
          `Audit log INVALID: ${verification.events} event(s), errors:\n${verification.errors
            .map((error) => `- ${error}`)
            .join('\n')}\n`,
        );
      }
      process.exitCode = verification.valid ? 0 : 1;
    });

  audit
    .command('show <file>')
    .description('Show events from an audit log')
    .option('--json', 'Print raw JSON events', false)
    .action(async (file: string, options: { json: boolean }) => {
      const events = await readAuditLog(file);
      if (options.json) {
        process.stdout.write(`${JSON.stringify(events, null, 2)}\n`);
        return;
      }
      for (const event of events) {
        process.stdout.write(
          `#${event.seq} ${event.timestamp} ${event.type} ${JSON.stringify(event.data)}\n`,
        );
      }
    });

  audit
    .command('list [path]')
    .description('List audit runs under a state directory (default: ~/.airlock)')
    .option('--json', 'Print JSON summary', false)
    .action(async (rootPath: string | undefined, options: { json: boolean }) => {
      const root = rootPath ?? path.join(os.homedir(), '.airlock');
      const runs = await collectAuditRuns(root);
      if (options.json) {
        process.stdout.write(
          `${JSON.stringify(buildAuditRunList(root, runs), null, 2)}\n`,
        );
      } else if (runs.length === 0) {
        console.log(`No audit logs found under ${path.resolve(root)}`);
      } else {
        for (const run of runs) {
          console.log(
            `${run.runId} ${run.valid ? 'valid' : 'INVALID'} events=${run.events}${run.profile ? ` profile=${run.profile}` : ''}${run.agent ? ` agent=${run.agent}` : ''}${run.createdAt ? ` createdAt=${run.createdAt}` : ''} (${run.runDir})`,
          );
          for (const error of run.errors) console.log(`  - ${error}`);
        }
      }
    });

  audit
    .command('export [path]')
    .description('Export a JSON summary of all audit runs under a state directory')
    .option('--output <file>', 'Write the summary JSON to a file instead of stdout')
    .action(async (rootPath: string | undefined, options: { output?: string }) => {
      const root = rootPath ?? path.join(os.homedir(), '.airlock');
      const summary = buildAuditRunList(root, await collectAuditRuns(root));
      const json = `${JSON.stringify(summary, null, 2)}\n`;
      if (options.output) {
        await writeFile(options.output, json, 'utf8');
        process.stderr.write(
          `Audit run summary written to ${options.output} (${summary.count} run(s)).\n`,
        );
      } else {
        process.stdout.write(json);
      }
    });

  program
    .command('mcp')
    .description(
      'Run the Airlock MCP server over stdio (safe_fetch, read_email, sanitize_text, scan_repo)',
    )
    .option('--rules <path>', 'Additional rule file or directory (repeatable)', collectOption, [])
    .option(...configOption)
    .action(async (options: { rules: string[]; config?: string }) => {
      const { rules } = await resolveRulesAndConfig(options);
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
