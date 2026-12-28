import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  cp,
  mkdir,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import type { FileKind } from './scan-repo.js';
import { collectAgentFiles } from './scan-repo.js';
import { appendAuditEvent } from './audit.js';
import {
  hasConfigChanges,
  snapshotAgentConfig,
  startConfigWatcher,
  type ConfigChangeSummary,
} from './config-watch.js';
import { EGRESS_PROXY_SCRIPT } from './egress-proxy.js';
import { GIT_GUARD_SCRIPT } from './git-guard.js';
import { diffAgainstBaseline, generateAgentSbom, readBaselineFile } from './sbom.js';

const execFileAsync = promisify(execFile);

export type RunProfile = 'untrusted' | 'trusted';
export type ContainerRuntimePreference = 'auto' | 'docker' | 'podman';

const AGENT_COMMANDS: Record<string, string[]> = {
  claude: ['claude'],
  codex: ['codex'],
  gemini: ['gemini'],
  cursor: ['cursor-agent'],
  opencode: ['opencode'],
  aider: ['aider'],
};

export interface RunAgentOptions {
  repoPath: string;
  agent: string;
  /** Optional executable override inside the container (useful for custom images/tests). */
  command?: string;
  agentArgs?: string[];
  image?: string;
  profile?: RunProfile;
  trustedBaseline?: string;
  runtime?: ContainerRuntimePreference;
  stateDir?: string;
  dryRun?: boolean;
  allowPush?: boolean;
  allowedRemotes?: string[];
  allowNetwork?: boolean;
  /** Egress allowlist domains for the proxy sidecar (supports *.example.com and host:port). */
  allowedDomains?: string[];
  proxyImage?: string;
  envPassthrough?: string[];
  memory?: string;
  cpus?: string;
  pidsLimit?: number;
  configWatchIntervalMs?: number;
  /** Metadata recorded in the audit log when the run is configured by an explicit policy file. */
  policyInfo?: { path: string; sha256: string };
}

export interface QuarantineRecord {
  path: string;
  action: 'quarantined';
  kinds: FileKind[];
  sha256: string;
  size: number;
  reason: string;
}

export interface SandboxPlan {
  runId: string;
  agent: string;
  profile: RunProfile;
  image: string;
  runtime: string;
  network: 'none' | 'proxy' | 'bridge';
  allowedDomains: string[];
  proxyImage: string;
  internalNetworkName?: string;
  proxyContainerName?: string;
  egressLogPath?: string;
  runDir: string;
  workspaceDir: string;
  homeDir: string;
  quarantineDir: string;
  auditPath: string;
  quarantine: QuarantineRecord[];
  containerCommand: string[];
  /** Runtime arguments with sensitive env values redacted (safe to print/display). */
  runtimeArgs: string[];
  allowPush: boolean;
  allowedRemotes: string[];
  envNames: string[];
  warnings: string[];
  trustedBaseline?: string;
}

export interface RunAgentResult {
  exitCode: number;
  dryRun: boolean;
  plan: SandboxPlan;
}

/** Machine-readable dry-run plan (plan fields plus optional loaded policy metadata). */
export function formatRunPlanJson(
  plan: SandboxPlan,
  policyInfo?: { path: string; sha256: string },
): string {
  return `${JSON.stringify(
    {
      ...plan,
      ...(policyInfo
        ? { policy: { path: policyInfo.path, sha256: policyInfo.sha256 } }
        : {}),
    },
    null,
    2,
  )}\n`;
}

export function detectContainerRuntime(
  preferred: ContainerRuntimePreference = 'auto',
  allowFallback = false,
): string {
  const candidates =
    preferred === 'auto' ? ['docker', 'podman'] : [preferred];
  for (const candidate of candidates) {
    const result = spawnSync(candidate, ['--version'], {
      encoding: 'utf8',
      timeout: 5000,
    });
    if (!result.error && result.status === 0) return candidate;
  }
  if (allowFallback) return preferred === 'podman' ? 'podman' : 'docker';
  throw new Error(
    `No container runtime found (${candidates.join(', ')}). Install Docker or rootless Podman, or pass --runtime.`,
  );
}

function normalizeProfile(profile: RunProfile | undefined): RunProfile {
  return profile ?? 'untrusted';
}

function resolveCommand(options: RunAgentOptions): string[] {
  const args = options.agentArgs ? [...options.agentArgs] : [];
  if (options.command) {
    return [options.command, ...args];
  }
  const base = AGENT_COMMANDS[options.agent];
  if (!base) {
    throw new Error(
      `Unknown agent "${options.agent}". Use one of: ${Object.keys(AGENT_COMMANDS).join(', ')}, or pass --command <executable>.`,
    );
  }
  return [...base, ...args];
}

export function validateAllowedDomains(domains: string[] | undefined): string[] {
  const normalized: string[] = [];
  for (const raw of domains ?? []) {
    const value = raw.trim().toLowerCase();
    if (!value) continue;
    if (value.includes(',') || /\s/.test(value)) {
      throw new Error(`Invalid --allow-domain entry: "${raw}"`);
    }
    if (
      !/^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$/.test(value)
    ) {
      throw new Error(
        `Invalid --allow-domain entry "${raw}". Use a hostname like api.example.com, a wildcard like *.example.com, or host:port.`,
      );
    }
    if (
      value === 'localhost' ||
      value.startsWith('localhost:') ||
      value.includes('..')
    ) {
      throw new Error(`Blocked --allow-domain entry: "${raw}"`);
    }
    if (value.includes(':')) {
      const portPart = value.slice(value.lastIndexOf(':') + 1);
      const portNumber = Number(portPart);
      if (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535) {
        throw new Error(`Invalid port in --allow-domain entry: "${raw}"`);
      }
    }
    normalized.push(value);
  }
  return [...new Set(normalized)];
}

export function validateAllowedRemotes(remotes: string[] | undefined): string[] {
  const normalized: string[] = [];
  for (const raw of remotes ?? []) {
    const value = raw.trim();
    if (!value) continue;
    if (value.includes(',')) {
      throw new Error('Allowed git remote prefixes must not contain commas.');
    }
    if (!/^(https?:\/\/|ssh:\/\/|git@)/.test(value)) {
      throw new Error(
        `Allowed git remote prefix "${value}" must start with http://, https://, ssh:// or git@.`,
      );
    }
    normalized.push(value);
  }
  return [...new Set(normalized)];
}

const SAFE_ENV_EXAMPLES = new Set([
  '.env.example',
  '.env.sample',
  '.env.template',
  '.env.dist',
]);

const EXCLUDED_SECRET_DIRS = new Set(['.ssh', '.aws', '.gnupg', '.kube']);
const EXCLUDED_SECRET_FILES = new Set([
  '.npmrc',
  '.netrc',
  '.git-credentials',
  '.pypirc',
  '.dockercfg',
]);

export function isExcludedFromSandbox(relativePath: string): boolean {
  const normalized = relativePath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normalized) return false;
  const segments = normalized.split('/');
  const base = segments[segments.length - 1] ?? '';
  if (SAFE_ENV_EXAMPLES.has(base)) return false;
  if (segments.some((segment) => EXCLUDED_SECRET_DIRS.has(segment))) return true;
  if (base === '.env' || base.startsWith('.env.')) return true;
  if (EXCLUDED_SECRET_FILES.has(base)) return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)(\.|$)/i.test(base)) return true;
  if (/\.(pem|key|p12|pfx)$/i.test(base)) return true;
  return false;
}

async function moveIntoQuarantine(
  source: string,
  destination: string,
): Promise<void> {
  await mkdir(path.dirname(destination), { recursive: true });
  try {
    await rename(source, destination);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EXDEV') throw error;
    await cp(source, destination, { recursive: true });
    await rm(source, { recursive: true, force: true });
  }
}

async function neutralizeUntrustedWorkspace(
  workspaceDir: string,
  quarantineDir: string,
): Promise<QuarantineRecord[]> {
  const records: QuarantineRecord[] = [];
  const files = await collectAgentFiles(workspaceDir);
  for (const file of files) {
    const { classification } = file;
    const shouldQuarantine =
      classification.instruction ||
      classification.jsonConfig ||
      classification.cursorRule;
    if (!shouldQuarantine) continue;
    const source = file.absolutePath;
    let buffer: Buffer;
    let size: number;
    try {
      const info = await stat(source);
      size = info.size;
      buffer = await readFile(source);
    } catch {
      continue;
    }
    const destination = path.join(quarantineDir, file.relativePath);
    await moveIntoQuarantine(source, destination);
    records.push({
      path: file.relativePath,
      action: 'quarantined',
      kinds: [...new Set(classification.kinds)],
      sha256: createHash('sha256').update(buffer).digest('hex'),
      size,
      reason:
        'Untrusted profile quarantines auto-loaded agent configuration/instruction files before the sandbox starts.',
    });
  }
  return records;
}

function escapeMountValue(value: string): string {
  // Docker --mount uses commas as option separators.
  return value.replace(/,/g, '\\,');
}

interface BuildArgumentsOptions {
  runId: string;
  image: string;
  network: 'none' | 'proxy' | 'bridge';
  internalNetworkName?: string;
  proxyUrl?: string;
  workspaceDir: string;
  homeDir: string;
  gitGuardPath: string;
  containerCommand: string[];
  envPassthrough: string[];
  allowPush: boolean;
  allowedRemotes: string[];
  memory: string;
  cpus: string;
  pidsLimit: number;
  uid: number;
  gid: number;
}

function buildRuntimeArguments(options: BuildArgumentsOptions): {
  args: string[];
  redactedArgs: string[];
  envNames: string[];
  warnings: string[];
} {
  const envNames: string[] = [];
  const warnings: string[] = [];
  const envArgs: string[] = [];
  const redactedEnvArgs: string[] = [];

  const seen = new Set<string>();
  for (const rawName of options.envPassthrough) {
    const name = rawName.trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      throw new Error(`Invalid environment variable name: "${rawName}"`);
    }
    if (seen.has(name)) continue;
    seen.add(name);
    const value = process.env[name];
    if (value === undefined) {
      warnings.push(`Environment variable ${name} is not set on the host; not passed through.`);
      continue;
    }
    envNames.push(name);
    envArgs.push('--env', `${name}=${value}`);
    redactedEnvArgs.push('--env', `${name}=***`);
  }

  const networkName =
    options.network === 'proxy'
      ? options.internalNetworkName ?? ''
      : options.network;
  if (options.network === 'proxy' && !networkName) {
    throw new Error('Internal proxy network name is required for proxy network mode.');
  }
  const proxyEnvArgs =
    options.network === 'proxy' && options.proxyUrl
      ? [
          '--env',
          `HTTP_PROXY=${options.proxyUrl}`,
          '--env',
          `HTTPS_PROXY=${options.proxyUrl}`,
          '--env',
          `ALL_PROXY=${options.proxyUrl}`,
          '--env',
          `http_proxy=${options.proxyUrl}`,
          '--env',
          `https_proxy=${options.proxyUrl}`,
          '--env',
          `all_proxy=${options.proxyUrl}`,
          '--env',
          'NO_PROXY=localhost,127.0.0.1',
          '--env',
          'no_proxy=localhost,127.0.0.1',
          '--env',
          'NODE_USE_ENV_PROXY=1',
        ]
      : [];
  const prefixArgs = [
    'run',
    '--rm',
    '--init',
    '--name',
    `airlock-${options.runId}`,
    '--label',
    `airlock.run=${options.runId}`,
    '--user',
    `${options.uid}:${options.gid}`,
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    `--pids-limit=${options.pidsLimit}`,
    `--memory=${options.memory}`,
    `--cpus=${options.cpus}`,
    `--network=${networkName}`,
    ...proxyEnvArgs,
    '--workdir',
    '/workspace',
    '--mount',
    `type=bind,source=${escapeMountValue(options.workspaceDir)},target=/workspace`,
    '--mount',
    `type=bind,source=${escapeMountValue(options.homeDir)},target=/home/agent`,
    '--mount',
    `type=bind,source=${escapeMountValue(options.gitGuardPath)},target=/usr/local/bin/git,readonly`,
    '--tmpfs',
    '/tmp:rw,noexec,nosuid,nodev,size=256m',
    '--env',
    'HOME=/home/agent',
    '--env',
    'PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin',
    '--env',
    'GIT_CONFIG_NOSYSTEM=1',
    '--env',
    `AIRLOCK_ALLOW_PUSH=${options.allowPush ? '1' : '0'}`,
    '--env',
    `AIRLOCK_ALLOWED_GIT_REMOTES=${options.allowedRemotes.join(',')}`,
  ];
  const args = [
    ...prefixArgs,
    ...envArgs,
    options.image,
    ...options.containerCommand,
  ];
  const redactedArgs = [
    ...prefixArgs,
    ...redactedEnvArgs,
    options.image,
    ...options.containerCommand,
  ];
  return { args, redactedArgs, envNames, warnings };
}

async function disableWorkspaceGitHooks(workspaceDir: string): Promise<void> {
  try {
    const gitDir = path.join(workspaceDir, '.git');
    const info = await stat(gitDir);
    if (!info.isDirectory()) return;
    await execFileAsync('git', [
      '-C',
      workspaceDir,
      'config',
      'core.hooksPath',
      '/dev/null',
    ]);
  } catch {
    // Workspace may not be a git repository; nothing to harden.
  }
}

async function runtimeExec(runtime: string, args: string[]): Promise<string> {
  try {
    const result = await execFileAsync(runtime, args, {
      maxBuffer: 20 * 1024 * 1024,
    });
    return result.stdout ?? '';
  } catch (error) {
    const record = error as {
      stderr?: string;
      stdout?: string;
      message?: string;
    };
    const details = (record.stderr || record.stdout || record.message || '').trim();
    throw new Error(
      `Container runtime command failed (${runtime} ${args.slice(0, 2).join(' ')}): ${details}`,
    );
  }
}

async function waitForProxyReady(
  runtime: string,
  proxyName: string,
): Promise<void> {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      await execFileAsync(
        runtime,
        [
          'exec',
          proxyName,
          'node',
          '-e',
          "fetch('http://127.0.0.1:8080/').then(() => process.exit(0)).catch(() => process.exit(1))",
        ],
        { timeout: 2000 },
      );
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  throw new Error(
    `Airlock egress proxy container ${proxyName} did not become ready in time.`,
  );
}

async function startEgressProxy(params: {
  runtime: string;
  runId: string;
  proxyImage: string;
  allowedDomains: string[];
  egressDir: string;
  uid: number;
  gid: number;
}): Promise<{ networkName: string; proxyName: string }> {
  const networkName = `airlock-net-${params.runId}`;
  const proxyName = `airlock-proxy-${params.runId}`;
  await mkdir(params.egressDir, { recursive: true, mode: 0o700 });
  let networkCreated = false;
  let proxyStarted = false;
  try {
    await runtimeExec(params.runtime, [
      'network',
      'create',
      '--internal',
      '--label',
      `airlock.run=${params.runId}`,
      networkName,
    ]);
    networkCreated = true;
    await runtimeExec(params.runtime, [
      'run',
      '-d',
      '--name',
      proxyName,
      '--label',
      `airlock.run=${params.runId}`,
      '--user',
      `${params.uid}:${params.gid}`,
      '--read-only',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges:true',
      '--pids-limit=64',
      '--memory=256m',
      '--cpus=1',
      '--tmpfs',
      '/tmp:rw,noexec,nosuid,nodev,size=64m',
      '--mount',
      `type=bind,source=${escapeMountValue(params.egressDir)},target=/var/log/airlock`,
      '--env',
      `AIRLOCK_PROXY_ALLOW=${params.allowedDomains.join(',')}`,
      '--env',
      'AIRLOCK_PROXY_LOG=/var/log/airlock/egress.log',
      '--env',
      'AIRLOCK_PROXY_PORT=8080',
      params.proxyImage,
      'node',
      '-e',
      EGRESS_PROXY_SCRIPT,
    ]);
    proxyStarted = true;
    await waitForProxyReady(params.runtime, proxyName);
    await runtimeExec(params.runtime, [
      'network',
      'connect',
      '--alias',
      'airlock-proxy',
      networkName,
      proxyName,
    ]);
    return { networkName, proxyName };
  } catch (error) {
    if (proxyStarted) {
      await runtimeExec(params.runtime, ['rm', '-f', proxyName]).catch(
        () => undefined,
      );
    }
    if (networkCreated) {
      await runtimeExec(params.runtime, ['network', 'rm', networkName]).catch(
        () => undefined,
      );
    }
    throw error;
  }
}

async function stopEgressProxy(
  runtime: string,
  proxy: { networkName: string; proxyName: string } | null,
): Promise<void> {
  if (!proxy) return;
  await runtimeExec(runtime, ['rm', '-f', proxy.proxyName]).catch(
    () => undefined,
  );
  await runtimeExec(runtime, ['network', 'rm', proxy.networkName]).catch(
    () => undefined,
  );
}

async function summarizeEgressLog(
  logPath: string,
): Promise<Record<string, unknown>> {
  try {
    const raw = await readFile(logPath, 'utf8');
    let allowed = 0;
    let denied = 0;
    let proxyStarted = 0;
    const deniedHosts = new Set<string>();
    for (const line of raw.split('\n')) {
      if (!line.trim()) continue;
      try {
        const event = JSON.parse(line) as Record<string, unknown>;
        if (event.event === 'proxy_started') {
          proxyStarted += 1;
        } else if (event.event === 'egress') {
          if (event.decision === 'allow') allowed += 1;
          else if (event.decision === 'deny') {
            denied += 1;
            if (typeof event.host === 'string') deniedHosts.add(event.host);
          }
        }
      } catch {
        // Ignore partial/corrupt log lines; audit still records the file path.
      }
    }
    return {
      logPath,
      allowed,
      denied,
      proxyStarted,
      deniedHosts: [...deniedHosts].sort().slice(0, 20),
    };
  } catch {
    return { logPath, allowed: 0, denied: 0, proxyStarted: 0, deniedHosts: [] };
  }
}

export async function prepareRunWorkspace(
  repoPath: string,
  profile: RunProfile,
  stateDir?: string,
): Promise<{
  runId: string;
  runDir: string;
  workspaceDir: string;
  homeDir: string;
  quarantineDir: string;
  quarantine: QuarantineRecord[];
  warnings: string[];
}> {
  const repoDir = path.resolve(repoPath);
  const repoInfo = await stat(repoDir);
  if (!repoInfo.isDirectory()) {
    throw new Error(`Repository path is not a directory: ${repoDir}`);
  }
  const baseStateDir = path.resolve(
    stateDir ?? path.join(os.homedir(), '.airlock'),
  );
  const relativeState = path.relative(repoDir, baseStateDir);
  if (
    relativeState === '' ||
    (!relativeState.startsWith('..') && !path.isAbsolute(relativeState))
  ) {
    throw new Error(
      `State directory (${baseStateDir}) must be outside the repository being sandboxed.`,
    );
  }
  const runId = `${new Date()
    .toISOString()
    .replace(/[-:.TZ]/g, '')
    .slice(0, 14)}-${randomBytes(4).toString('hex')}`;
  const runDir = path.join(baseStateDir, 'runs', runId);
  const workspaceDir = path.join(runDir, 'workspace');
  const homeDir = path.join(runDir, 'home');
  const quarantineDir = path.join(runDir, 'quarantine');
  await mkdir(runDir, { recursive: true, mode: 0o700 });
  await mkdir(homeDir, { recursive: true, mode: 0o700 });
  await mkdir(quarantineDir, { recursive: true, mode: 0o700 });
  const excludedPaths: string[] = [];
  await cp(repoDir, workspaceDir, {
    recursive: true,
    force: true,
    filter: (source) => {
      const relative = path.relative(repoDir, source).replace(/\\/g, '/');
      if (!relative) return true;
      if (isExcludedFromSandbox(relative)) {
        excludedPaths.push(relative);
        return false;
      }
      return true;
    },
  });
  const warnings: string[] = [];
  if (excludedPaths.length > 0) {
    warnings.push(
      `Excluded ${excludedPaths.length} secret-like file/directory path(s) from the sandbox workspace copy: ${excludedPaths.slice(0, 8).join(', ')}${excludedPaths.length > 8 ? ', …' : ''}`,
    );
  }
  let quarantine: QuarantineRecord[] = [];

  if (profile === 'untrusted') {
    quarantine = await neutralizeUntrustedWorkspace(workspaceDir, quarantineDir);
    const claudeHome = path.join(homeDir, '.claude');
    await mkdir(claudeHome, { recursive: true });
    await writeFile(
      path.join(claudeHome, 'settings.json'),
      `${JSON.stringify({ disableAllHooks: true }, null, 2)}\n`,
      { mode: 0o600 },
    );
  }

  await writeFile(
    path.join(quarantineDir, 'manifest.json'),
    `${JSON.stringify({ runId, profile, files: quarantine }, null, 2)}\n`,
    { mode: 0o600 },
  ).catch(() => undefined);

  if (quarantine.length > 0) {
    warnings.push(
      `Quarantined ${quarantine.length} agent config/instruction file(s) in ${quarantineDir}.`,
    );
  }
  await disableWorkspaceGitHooks(workspaceDir);

  return {
    runId,
    runDir,
    workspaceDir,
    homeDir,
    quarantineDir,
    quarantine,
    warnings,
  };
}

export async function runAgent(
  options: RunAgentOptions,
): Promise<RunAgentResult> {
  const profile = normalizeProfile(options.profile);
  const repoDir = path.resolve(options.repoPath);
  if (options.trustedBaseline && profile !== 'trusted') {
    throw new Error('--trusted-baseline requires --profile trusted.');
  }
  let trustedBaselineInfo:
    | {
        baselinePath: string;
        added: string[];
        changed: string[];
        removed: string[];
        unchanged: number;
      }
    | undefined;
  if (profile === 'trusted' && options.trustedBaseline) {
    const baselinePath = path.resolve(options.trustedBaseline);
    const baseline = await readBaselineFile(baselinePath);
    const current = await generateAgentSbom(repoDir);
    const diff = diffAgainstBaseline(current, baseline);
    const mismatch = {
      added: diff.added.map((entry) => entry.path),
      changed: diff.changed.map((change) => change.path),
      removed: diff.removed.map((entry) => entry.path),
      unchanged: diff.unchanged,
    };
    if (
      mismatch.added.length > 0 ||
      mismatch.changed.length > 0 ||
      mismatch.removed.length > 0
    ) {
      const details = [
        mismatch.added.length ? `added: ${mismatch.added.join(', ')}` : '',
        mismatch.changed.length ? `changed: ${mismatch.changed.join(', ')}` : '',
        mismatch.removed.length ? `removed: ${mismatch.removed.join(', ')}` : '',
      ]
        .filter(Boolean)
        .join('; ');
      throw new Error(
        `Trusted config baseline mismatch (${details}). Review the agent surfaces, regenerate the approved baseline with "airlock sbom ${repoDir}", and retry.`,
      );
    }
    trustedBaselineInfo = { baselinePath, ...mismatch };
  }
  const baseStateDir = path.resolve(
    options.stateDir ?? path.join(os.homedir(), '.airlock'),
  );
  const stateDirForPreparation = options.stateDir
    ? baseStateDir
    : baseStateDir;

  const containerCommand = resolveCommand(options);
  const allowedRemotes = validateAllowedRemotes(options.allowedRemotes);
  const allowPush = options.allowPush ?? false;
  if (allowPush && allowedRemotes.length === 0) {
    throw new Error(
      '--allow-push requires at least one --allow-remote <url-prefix> allowlist entry.',
    );
  }
  const dryRun = options.dryRun ?? false;
  const runtime = detectContainerRuntime(options.runtime ?? 'auto', dryRun);
  const image = options.image ?? 'airlock-agent:latest';
  const warnings: string[] = [];
  if (profile === 'trusted' && !options.trustedBaseline) {
    warnings.push(
      'Trusted profile has no --trusted-baseline: project agent configs are not pinned to an approved SBOM.',
    );
  }

  const prepared = await prepareRunWorkspace(
    repoDir,
    profile,
    stateDirForPreparation,
  );
  warnings.push(...prepared.warnings);
  const auditPath = path.join(prepared.runDir, 'audit.jsonl');
  await appendAuditEvent(auditPath, 'session_created', {
    runId: prepared.runId,
    agent: options.agent,
    profile,
    repoPath: repoDir,
    image,
  });
  if (options.policyInfo) {
    await appendAuditEvent(auditPath, 'policy_loaded', {
      runId: prepared.runId,
      path: options.policyInfo.path,
      sha256: options.policyInfo.sha256,
    });
  }
  if (trustedBaselineInfo) {
    await appendAuditEvent(auditPath, 'trusted_baseline_checked', {
      runId: prepared.runId,
      baselinePath: trustedBaselineInfo.baselinePath,
      unchanged: trustedBaselineInfo.unchanged,
      added: trustedBaselineInfo.added,
      changed: trustedBaselineInfo.changed,
      removed: trustedBaselineInfo.removed,
      valid: true,
    });
  }

  const workspaceIsGit = await stat(path.join(prepared.workspaceDir, '.git'))
    .then((info) => info.isDirectory())
    .catch(() => false);
  const homeClaudeSettings = path.join(prepared.homeDir, '.claude', 'settings.json');
  await writeFile(
    path.join(prepared.runDir, 'run.json'),
    `${JSON.stringify(
      {
        runId: prepared.runId,
        agent: options.agent,
        profile,
        repoPath: repoDir,
        image,
        createdAt: new Date().toISOString(),
        workspaceIsGit,
        homeClaudeSettings,
      },
      null,
      2,
    )}\n`,
    { mode: 0o600 },
  );

  const gitGuardPath = path.join(prepared.runDir, 'git-guard.sh');
  await writeFile(gitGuardPath, GIT_GUARD_SCRIPT, { mode: 0o755 });
  const allowedDomains = validateAllowedDomains(options.allowedDomains);
  const proxyImage = options.proxyImage ?? 'node:22-alpine';
  if (options.allowNetwork && allowedDomains.length > 0) {
    throw new Error(
      '--allow-network cannot be combined with --allow-domain. Use --allow-domain for the allowlisted egress proxy.',
    );
  }
  const network: 'none' | 'proxy' | 'bridge' =
    allowedDomains.length > 0 ? 'proxy' : options.allowNetwork ? 'bridge' : 'none';
  if (options.allowNetwork) {
    warnings.push(
      'Network isolation disabled (--allow-network): agent can reach the internet directly. Prefer --network none or --allow-domain for the allowlisted egress proxy.',
    );
  }
  const internalNetworkName =
    network === 'proxy' ? `airlock-net-${prepared.runId}` : undefined;
  const proxyContainerName =
    network === 'proxy' ? `airlock-proxy-${prepared.runId}` : undefined;
  const egressLogPath =
    network === 'proxy'
      ? path.join(prepared.runDir, 'egress', 'egress.log')
      : undefined;
  const memory = options.memory ?? '2g';
  const cpus = options.cpus ?? '2';
  const pidsLimit = options.pidsLimit ?? 256;
  const uid = typeof process.getuid === 'function' ? process.getuid() : 1000;
  const gid = typeof process.getgid === 'function' ? process.getgid() : 1000;

  const basePlan = {
    runId: prepared.runId,
    agent: options.agent,
    profile,
    image,
    runtime,
    network,
    allowedDomains,
    proxyImage,
    ...(internalNetworkName ? { internalNetworkName } : {}),
    ...(proxyContainerName ? { proxyContainerName } : {}),
    ...(egressLogPath ? { egressLogPath } : {}),
    runDir: prepared.runDir,
    workspaceDir: prepared.workspaceDir,
    homeDir: prepared.homeDir,
    quarantineDir: prepared.quarantineDir,
    auditPath,
    quarantine: prepared.quarantine,
    allowPush,
    allowedRemotes,
    ...(trustedBaselineInfo ? { trustedBaseline: trustedBaselineInfo.baselinePath } : {}),
  };

  const built = buildRuntimeArguments({
    runId: prepared.runId,
    image,
    network,
    ...(internalNetworkName ? { internalNetworkName } : {}),
    ...(network === 'proxy' ? { proxyUrl: 'http://airlock-proxy:8080' } : {}),
    workspaceDir: prepared.workspaceDir,
    homeDir: prepared.homeDir,
    gitGuardPath,
    containerCommand,
    envPassthrough: options.envPassthrough ?? [],
    allowPush,
    allowedRemotes,
    memory,
    cpus,
    pidsLimit,
    uid,
    gid,
  });
  warnings.push(...built.warnings);

  const plan: SandboxPlan = {
    ...basePlan,
    containerCommand,
    runtimeArgs: built.redactedArgs,
    envNames: built.envNames,
    warnings,
  };

  await appendAuditEvent(auditPath, 'workspace_prepared', {
    runId: prepared.runId,
    profile,
    workspaceDir: prepared.workspaceDir,
    quarantine: prepared.quarantine.map((entry) => ({
      path: entry.path,
      kinds: entry.kinds,
      sha256: entry.sha256,
      size: entry.size,
    })),
  });
  await appendAuditEvent(auditPath, 'sandbox_planned', {
    runId: prepared.runId,
    runtime,
    image,
    agent: options.agent,
    profile,
    network,
    allowedDomains,
    proxyImage,
    allowPush,
    allowedRemotes,
    envNames: built.envNames,
    command: containerCommand[0],
    argCount: containerCommand.length - 1,
    dryRun,
  });

  if (dryRun) {
    await appendAuditEvent(auditPath, 'session_finished', {
      runId: prepared.runId,
      exitCode: 0,
      dryRun: true,
    });
    return { exitCode: 0, dryRun: true, plan };
  }

  let proxy: { networkName: string; proxyName: string } | null = null;
  let exitCode: number;
  let configWatcher: { stop(): Promise<void> } | undefined;
  let configChange: ConfigChangeSummary | undefined;
  let configChangeAudit: Promise<void> = Promise.resolve();
  let runningChild: ReturnType<typeof spawn> | undefined;
  if (profile === 'trusted') {
    const initialConfig = await snapshotAgentConfig(prepared.workspaceDir);
    const intervalMs =
      options.configWatchIntervalMs ??
      Number(process.env.AIRLOCK_CONFIG_WATCH_INTERVAL_MS ?? 1000);
    configWatcher = startConfigWatcher(prepared.workspaceDir, initialConfig, {
      intervalMs: Number.isFinite(intervalMs) && intervalMs > 0 ? intervalMs : 1000,
      onChange: (changes) => {
        configChange = changes;
        warnings.push(
          'Agent configuration changed during the trusted session; the session was stopped for review.',
        );
        configChangeAudit = appendAuditEvent(auditPath, 'trusted_config_changed', {
          runId: prepared.runId,
          added: changes.added,
          changed: changes.changed,
          removed: changes.removed,
        }).then(() => undefined);
        if (runningChild && !runningChild.killed) {
          runningChild.kill('SIGTERM');
        }
      },
    });
  }
  try {
    if (network === 'proxy' && internalNetworkName && proxyContainerName && egressLogPath) {
      proxy = await startEgressProxy({
        runtime,
        runId: prepared.runId,
        proxyImage,
        allowedDomains,
        egressDir: path.dirname(egressLogPath),
        uid,
        gid,
      });
      await appendAuditEvent(auditPath, 'egress_proxy_started', {
        runId: prepared.runId,
        allowedDomains,
        proxyImage,
        internalNetworkName,
        egressLogPath,
      });
    }
    exitCode = await new Promise<number>((resolve, reject) => {
      const child = spawn(runtime, built.args, { stdio: 'inherit' });
      runningChild = child;
      child.on('error', (error) => reject(error));
      child.on('exit', (code, signal) => {
        if (signal) resolve(configChange ? 1 : 124);
        else resolve(configChange && code === 0 ? 1 : (code ?? 1));
      });
    });
  } catch (error) {
    await configWatcher?.stop();
    await configChangeAudit;
    await stopEgressProxy(runtime, proxy);
    if (network === 'proxy' && egressLogPath) {
      const summary = await summarizeEgressLog(egressLogPath);
      await appendAuditEvent(auditPath, 'egress_summary', {
        runId: prepared.runId,
        ...summary,
      }).catch(() => undefined);
    }
    await appendAuditEvent(auditPath, 'session_finished', {
      runId: prepared.runId,
      exitCode: 1,
      error: (error as Error).message,
    });
    throw error;
  }
  await configWatcher?.stop();
  await configChangeAudit;
  if (configChange && exitCode === 0) exitCode = 1;

  if (proxy) {
    await stopEgressProxy(runtime, proxy);
    if (egressLogPath) {
      const summary = await summarizeEgressLog(egressLogPath);
      await appendAuditEvent(auditPath, 'egress_summary', {
        runId: prepared.runId,
        ...summary,
      });
    }
  }

  await appendAuditEvent(auditPath, 'session_finished', {
    runId: prepared.runId,
    exitCode,
    ...(configChange
      ? {
          configChanged: {
            added: configChange.added,
            changed: configChange.changed,
            removed: configChange.removed,
          },
        }
      : {}),
  });
  return { exitCode, dryRun: false, plan };
}
