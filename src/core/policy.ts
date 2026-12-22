import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { validateAllowedDomains, validateAllowedRemotes } from './runner.js';

export type PolicyProfile = 'untrusted' | 'trusted';
export type PolicyRuntime = 'auto' | 'docker' | 'podman';

export interface AirlockRunPolicy {
  version: 1;
  profile?: PolicyProfile;
  image?: string;
  proxyImage?: string;
  runtime?: PolicyRuntime;
  network: {
    mode: 'none' | 'allowlist';
    allowDomains: string[];
  };
  git: {
    allowPush: boolean;
    allowRemotes: string[];
  };
  env: {
    passthrough: string[];
  };
  limits: {
    memory?: string;
    cpus?: string;
    pidsLimit?: number;
  };
  trustedBaseline?: string;
}

export interface LoadedRunPolicy {
  policy: AirlockRunPolicy;
  path: string;
  sha256: string;
}

export interface RunPolicyInputs {
  profile: string;
  runtime: string;
  image: string;
  trustedBaseline?: string;
  allowPush: boolean;
  allowRemote: string[];
  allowDomain: string[];
  proxyImage: string;
  env: string[];
  memory: string;
  cpus: string;
  pidsLimit?: number;
}

function asRecord(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label}: policy must be a YAML mapping`);
  }
  return value as Record<string, unknown>;
}

function rejectUnknownKeys(
  record: Record<string, unknown>,
  allowed: string[],
  label: string,
): void {
  const known = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (!known.has(key)) {
      throw new Error(`${label}: unknown key "${key}"`);
    }
  }
}

function nonEmptyString(value: unknown, label: string): string {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return value.trim();
}

function stringList(value: unknown, label: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    throw new Error(`${label} must be a list of strings`);
  }
  return value.map((entry, index) => {
    if (typeof entry !== 'string' || !entry.trim()) {
      throw new Error(`${label}[${index}] must be a non-empty string`);
    }
    return entry.trim();
  });
}

function parseNetwork(value: unknown): AirlockRunPolicy['network'] {
  if (value === undefined) return { mode: 'none', allowDomains: [] };
  const record = asRecord(value, 'policy.network');
  rejectUnknownKeys(record, ['mode', 'allowDomains'], 'policy.network');
  const rawDomains = stringList(record.allowDomains, 'policy.network.allowDomains');
  const inferredMode = rawDomains.length > 0 ? 'allowlist' : 'none';
  const mode = record.mode === undefined ? inferredMode : record.mode;
  if (mode !== 'none' && mode !== 'allowlist') {
    throw new Error(
      `policy.network.mode: expected "none" or "allowlist", got ${JSON.stringify(mode)}. Unsafe open-network modes are not allowed in policy files.`,
    );
  }
  if (mode === 'none' && rawDomains.length > 0) {
    throw new Error('policy.network.mode "none" cannot be combined with allowDomains');
  }
  if (mode === 'allowlist' && rawDomains.length === 0) {
    throw new Error('policy.network.mode "allowlist" requires at least one allowDomains entry');
  }
  return { mode, allowDomains: validateAllowedDomains(rawDomains) };
}

function parseGit(value: unknown): AirlockRunPolicy['git'] {
  if (value === undefined) return { allowPush: false, allowRemotes: [] };
  const record = asRecord(value, 'policy.git');
  rejectUnknownKeys(record, ['allowPush', 'allowRemotes'], 'policy.git');
  if (record.allowPush !== undefined && typeof record.allowPush !== 'boolean') {
    throw new Error('policy.git.allowPush must be a boolean');
  }
  const allowPush = record.allowPush === true;
  const allowRemotes = validateAllowedRemotes(
    stringList(record.allowRemotes, 'policy.git.allowRemotes'),
  );
  if (allowPush && allowRemotes.length === 0) {
    throw new Error('policy.git.allowPush requires at least one allowRemotes entry');
  }
  return { allowPush, allowRemotes };
}

function parseEnv(value: unknown): AirlockRunPolicy['env'] {
  if (value === undefined) return { passthrough: [] };
  const record = asRecord(value, 'policy.env');
  rejectUnknownKeys(record, ['passthrough'], 'policy.env');
  const names = stringList(record.passthrough, 'policy.env.passthrough');
  for (const [index, name] of names.entries()) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      throw new Error(`policy.env.passthrough[${index}] is not a valid environment variable name`);
    }
  }
  return { passthrough: [...new Set(names)] };
}

function parseLimits(value: unknown): AirlockRunPolicy['limits'] {
  if (value === undefined) return {};
  const record = asRecord(value, 'policy.limits');
  rejectUnknownKeys(record, ['memory', 'cpus', 'pidsLimit'], 'policy.limits');
  const limits: AirlockRunPolicy['limits'] = {};
  if (record.memory !== undefined) {
    const memory = nonEmptyString(record.memory, 'policy.limits.memory');
    if (!/^\d+(?:\.\d+)?[bkmg]?$/i.test(memory) || Number.parseFloat(memory) <= 0) {
      throw new Error(`policy.limits.memory is invalid: "${memory}" (example: 2g)`);
    }
    limits.memory = memory;
  }
  if (record.cpus !== undefined) {
    const rawCpus =
      typeof record.cpus === 'number' ? String(record.cpus) : record.cpus;
    const cpus = nonEmptyString(rawCpus, 'policy.limits.cpus');
    if (!/^\d+(?:\.\d+)?$/.test(cpus) || Number(cpus) <= 0) {
      throw new Error(`policy.limits.cpus is invalid: "${cpus}" (example: 2)`);
    }
    limits.cpus = cpus;
  }
  if (record.pidsLimit !== undefined) {
    if (
      typeof record.pidsLimit !== 'number' ||
      !Number.isInteger(record.pidsLimit) ||
      record.pidsLimit <= 0
    ) {
      throw new Error('policy.limits.pidsLimit must be a positive integer');
    }
    limits.pidsLimit = record.pidsLimit;
  }
  return limits;
}

export function parsePolicyObject(
  raw: unknown,
  sourceLabel = 'policy',
  baseDir?: string,
): AirlockRunPolicy {
  const record = asRecord(raw, sourceLabel);
  rejectUnknownKeys(
    record,
    [
      'version',
      'profile',
      'image',
      'proxyImage',
      'runtime',
      'network',
      'git',
      'env',
      'limits',
      'trustedBaseline',
    ],
    sourceLabel,
  );
  if (record.version !== undefined && record.version !== 1) {
    throw new Error(`${sourceLabel}: unsupported policy version ${String(record.version)} (expected 1)`);
  }

  let profile: PolicyProfile | undefined;
  if (record.profile !== undefined) {
    if (record.profile !== 'untrusted' && record.profile !== 'trusted') {
      throw new Error(`${sourceLabel}: policy.profile must be "untrusted" or "trusted"`);
    }
    profile = record.profile;
  }

  let runtime: PolicyRuntime | undefined;
  if (record.runtime !== undefined) {
    if (record.runtime !== 'auto' && record.runtime !== 'docker' && record.runtime !== 'podman') {
      throw new Error(`${sourceLabel}: policy.runtime must be "auto", "docker" or "podman"`);
    }
    runtime = record.runtime;
  }

  const parseImage = (key: 'image' | 'proxyImage'): string | undefined => {
    if (record[key] === undefined) return undefined;
    const image = nonEmptyString(record[key], `${sourceLabel}: policy.${key}`);
    if (/\s/.test(image)) {
      throw new Error(`${sourceLabel}: policy.${key} must not contain whitespace`);
    }
    return image;
  };

  let trustedBaseline: string | undefined;
  if (record.trustedBaseline !== undefined) {
    const baseline = nonEmptyString(
      record.trustedBaseline,
      `${sourceLabel}: policy.trustedBaseline`,
    );
    trustedBaseline = baseDir ? path.resolve(baseDir, baseline) : baseline;
  }

  const policy: AirlockRunPolicy = {
    version: 1,
    network: parseNetwork(record.network),
    git: parseGit(record.git),
    env: parseEnv(record.env),
    limits: parseLimits(record.limits),
  };
  if (profile !== undefined) policy.profile = profile;
  if (runtime !== undefined) policy.runtime = runtime;
  const image = parseImage('image');
  if (image !== undefined) policy.image = image;
  const proxyImage = parseImage('proxyImage');
  if (proxyImage !== undefined) policy.proxyImage = proxyImage;
  if (trustedBaseline !== undefined) policy.trustedBaseline = trustedBaseline;
  return policy;
}

export async function loadPolicy(policyPath: string): Promise<LoadedRunPolicy> {
  const absolutePath = path.resolve(policyPath);
  const raw = await readFile(absolutePath, 'utf8');
  let parsed: unknown;
  try {
    parsed = parseYaml(raw);
  } catch (error) {
    throw new Error(`Failed to parse policy ${policyPath}: ${(error as Error).message}`);
  }
  return {
    policy: parsePolicyObject(parsed, policyPath, path.dirname(absolutePath)),
    path: absolutePath,
    sha256: createHash('sha256').update(raw).digest('hex'),
  };
}

/**
 * Applies policy defaults to CLI values. Explicitly provided CLI flags always
 * win; flags left at their Commander defaults inherit the policy value.
 */
export function applyPolicyToRunOptions(
  policy: AirlockRunPolicy | null,
  cli: RunPolicyInputs,
  isExplicit: (optionName: string) => boolean,
): RunPolicyInputs {
  if (!policy) return { ...cli };
  const pick = <T>(key: string, cliValue: T, policyValue: T | undefined): T =>
    isExplicit(key) ? cliValue : (policyValue ?? cliValue);
  return {
    profile: pick('profile', cli.profile, policy.profile),
    runtime: pick('runtime', cli.runtime, policy.runtime),
    image: pick('image', cli.image, policy.image),
    trustedBaseline: pick('trustedBaseline', cli.trustedBaseline, policy.trustedBaseline),
    allowPush: pick('allowPush', cli.allowPush, policy.git.allowPush),
    allowRemote: pick('allowRemote', cli.allowRemote, policy.git.allowRemotes),
    allowDomain: pick('allowDomain', cli.allowDomain, policy.network.allowDomains),
    proxyImage: pick('proxyImage', cli.proxyImage, policy.proxyImage),
    env: pick('env', cli.env, policy.env.passthrough),
    memory: pick('memory', cli.memory, policy.limits.memory),
    cpus: pick('cpus', cli.cpus, policy.limits.cpus),
    pidsLimit: pick('pidsLimit', cli.pidsLimit, policy.limits.pidsLimit),
  };
}
