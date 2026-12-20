import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { stringify as stringifyYaml } from 'yaml';
import type { RuleDefinition, Severity } from '../types.js';

const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
const TARGETS = ['repo', 'email', 'url', 'text'];

export interface RuleBundlePayload {
  schemaVersion: 1;
  id: string;
  version: string;
  issuedAt: string;
  rules: RuleDefinition[];
}

export interface SignedRuleBundle extends RuleBundlePayload {
  signature: {
    algorithm: 'ed25519';
    value: string;
    keyId?: string;
  };
}

export interface RuleBundleVerification {
  valid: boolean;
  error?: string;
  bundle?: SignedRuleBundle;
  ruleCount: number;
}

function stableValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableValue);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      sorted[key] = stableValue(record[key]);
    }
    return sorted;
  }
  return value;
}

export function canonicalRuleBundlePayload(payload: RuleBundlePayload): Buffer {
  return Buffer.from(
    JSON.stringify(
      stableValue({
        schemaVersion: payload.schemaVersion,
        id: payload.id,
        version: payload.version,
        issuedAt: payload.issuedAt,
        rules: payload.rules,
      }),
    ),
    'utf8',
  );
}

function validatePayload(value: unknown): {
  ok: true;
  payload: RuleBundlePayload;
} | { ok: false; error: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return { ok: false, error: 'Rule bundle must be a JSON object' };
  }
  const record = value as Record<string, unknown>;
  if (record.schemaVersion !== 1) {
    return {
      ok: false,
      error: `Unsupported rule bundle schemaVersion: ${String(record.schemaVersion)}`,
    };
  }
  for (const field of ['id', 'version', 'issuedAt'] as const) {
    if (typeof record[field] !== 'string' || !record[field].trim()) {
      return { ok: false, error: `Rule bundle "${field}" must be a non-empty string` };
    }
  }
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(record.id as string)) {
    return {
      ok: false,
      error: 'Rule bundle "id" may only contain letters, numbers, dot, underscore and hyphen',
    };
  }
  if (!Array.isArray(record.rules) || record.rules.length === 0) {
    return { ok: false, error: 'Rule bundle "rules" must be a non-empty array' };
  }
  if (record.rules.length > 10_000) {
    return { ok: false, error: 'Rule bundle contains too many rules (limit 10000)' };
  }
  const seen = new Set<string>();
  for (const [index, entry] of record.rules.entries()) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return { ok: false, error: `Invalid rule #${index + 1}: expected an object` };
    }
    const rule = entry as Record<string, unknown>;
    for (const field of ['id', 'title', 'category', 'description', 'pattern'] as const) {
      if (typeof rule[field] !== 'string' || !rule[field].trim()) {
        return {
          ok: false,
          error: `Invalid rule #${index + 1}: missing required string field "${field}"`,
        };
      }
    }
    const id = rule.id as string;
    if (seen.has(id)) {
      return { ok: false, error: `Duplicate rule id "${id}" in bundle` };
    }
    seen.add(id);
    if (!SEVERITIES.includes(rule.severity as Severity)) {
      return { ok: false, error: `Rule ${id} has invalid severity` };
    }
    const flags = rule.flags;
    if (flags !== undefined && (typeof flags !== 'string' || !/^[dgimsuvy]*$/.test(flags))) {
      return { ok: false, error: `Rule ${id} has invalid regex flags` };
    }
    try {
      new RegExp(rule.pattern as string, (flags as string | undefined) ?? '');
    } catch (error) {
      return {
        ok: false,
        error: `Rule ${id} has invalid regex: ${(error as Error).message}`,
      };
    }
    if (rule.appliesTo !== undefined) {
      if (
        !Array.isArray(rule.appliesTo) ||
        !rule.appliesTo.every((target) => TARGETS.includes(String(target)))
      ) {
        return { ok: false, error: `Rule ${id} has invalid appliesTo targets` };
      }
    }
    if (rule.fileGlobs !== undefined) {
      if (
        !Array.isArray(rule.fileGlobs) ||
        !rule.fileGlobs.every((glob) => typeof glob === 'string' && glob.trim())
      ) {
        return { ok: false, error: `Rule ${id} has invalid fileGlobs` };
      }
    }
    if (rule.tags !== undefined) {
      if (
        !Array.isArray(rule.tags) ||
        !rule.tags.every((tag) => typeof tag === 'string' && tag.trim())
      ) {
        return { ok: false, error: `Rule ${id} has invalid tags` };
      }
    }
  }
  return {
    ok: true,
    payload: {
      schemaVersion: 1,
      id: record.id as string,
      version: record.version as string,
      issuedAt: record.issuedAt as string,
      rules: record.rules as RuleDefinition[],
    },
  };
}

function ed25519PrivateKey(pem: string | Buffer) {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('Rule bundle signing key must be an Ed25519 private key');
  }
  return key;
}

function ed25519PublicKey(pem: string | Buffer) {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('Rule bundle verification key must be an Ed25519 public key');
  }
  return key;
}

export function signRuleBundle(
  payload: RuleBundlePayload,
  privateKeyPem: string | Buffer,
  keyId?: string,
): SignedRuleBundle {
  const validated = validatePayload(payload);
  if (!validated.ok) throw new Error(validated.error);
  const key = ed25519PrivateKey(privateKeyPem);
  const signature = sign(null, canonicalRuleBundlePayload(validated.payload), key);
  return {
    ...validated.payload,
    signature: {
      algorithm: 'ed25519',
      value: signature.toString('base64'),
      ...(keyId ? { keyId } : {}),
    },
  };
}

export function verifySignedRuleBundle(
  input: unknown,
  publicKeyPem: string | Buffer,
): RuleBundleVerification {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, error: 'Rule bundle must be a JSON object', ruleCount: 0 };
  }
  const record = input as Record<string, unknown>;
  const signature = record.signature;
  if (!signature || typeof signature !== 'object' || Array.isArray(signature)) {
    return { valid: false, error: 'Rule bundle is missing a signature object', ruleCount: 0 };
  }
  const signatureRecord = signature as Record<string, unknown>;
  if (signatureRecord.algorithm !== 'ed25519') {
    return {
      valid: false,
      error: `Unsupported signature algorithm: ${String(signatureRecord.algorithm)}`,
      ruleCount: 0,
    };
  }
  if (typeof signatureRecord.value !== 'string' || !signatureRecord.value.trim()) {
    return { valid: false, error: 'Rule bundle signature value is missing', ruleCount: 0 };
  }
  const validated = validatePayload(record);
  if (!validated.ok) {
    return { valid: false, error: validated.error, ruleCount: 0 };
  }
  let key;
  try {
    key = ed25519PublicKey(publicKeyPem);
  } catch (error) {
    return {
      valid: false,
      error: `Invalid Ed25519 public key: ${(error as Error).message}`,
      ruleCount: 0,
    };
  }
  let signatureBytes: Buffer;
  try {
    signatureBytes = Buffer.from(signatureRecord.value, 'base64');
  } catch {
    return { valid: false, error: 'Rule bundle signature is not valid base64', ruleCount: 0 };
  }
  const verified = verify(
    null,
    canonicalRuleBundlePayload(validated.payload),
    key,
    signatureBytes,
  );
  if (!verified) {
    return {
      valid: false,
      error: 'Signature verification failed (bundle was modified or signed by another key)',
      ruleCount: 0,
    };
  }
  const bundle: SignedRuleBundle = {
    ...validated.payload,
    signature: {
      algorithm: 'ed25519',
      value: signatureRecord.value,
      ...(typeof signatureRecord.keyId === 'string' ? { keyId: signatureRecord.keyId } : {}),
    },
  };
  return { valid: true, bundle, ruleCount: bundle.rules.length };
}

export async function installSignedRuleBundle(
  input: unknown,
  publicKeyPem: string | Buffer,
  outputDir: string,
): Promise<{ path: string; ruleCount: number; bundle: SignedRuleBundle }> {
  const verification = verifySignedRuleBundle(input, publicKeyPem);
  if (!verification.valid || !verification.bundle) {
    throw new Error(`Signed rule bundle rejected: ${verification.error ?? 'invalid bundle'}`);
  }
  const bundle = verification.bundle;
  await mkdir(outputDir, { recursive: true });
  const target = path.join(outputDir, `${bundle.id}.yaml`);
  const header = `# Verified Airlock rule bundle: ${bundle.id}@${bundle.version} (${bundle.issuedAt})\n`;
  await writeFile(target, `${header}${stringifyYaml({ rules: bundle.rules })}`, 'utf8');
  return { path: target, ruleCount: bundle.rules.length, bundle };
}
