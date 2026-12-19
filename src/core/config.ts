import { readFile } from 'node:fs/promises';
import picomatch from 'picomatch';
import { parse as parseYaml } from 'yaml';
import type { CompiledRule, Finding, Severity } from '../types.js';

const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export interface ConfigIgnoreRule {
  path: string;
  rules?: string[];
}

export interface AirlockConfig {
  version: 1;
  ignore: ConfigIgnoreRule[];
  rules: Record<string, Severity | 'off'>;
  maxFileBytes?: number;
  largeScriptBytes?: number;
}

const EMPTY_CONFIG: AirlockConfig = {
  version: 1,
  ignore: [],
  rules: {},
};

function normalizeIgnoreEntry(value: unknown, index: number): ConfigIgnoreRule {
  if (typeof value === 'string' && value.trim()) {
    return { path: value.trim() };
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    if (typeof record.path !== 'string' || !record.path.trim()) {
      throw new Error(`Invalid ignore entry #${index + 1}: "path" must be a non-empty string`);
    }
    if (record.rules !== undefined) {
      if (
        !Array.isArray(record.rules) ||
        !record.rules.every((rule) => typeof rule === 'string' && rule.trim())
      ) {
        throw new Error(
          `Invalid ignore entry #${index + 1}: "rules" must be an array of rule IDs`,
        );
      }
    }
    return {
      path: record.path.trim(),
      ...(Array.isArray(record.rules) && record.rules.length > 0
        ? { rules: (record.rules as string[]).map((rule) => rule.trim()) }
        : {}),
    };
  }
  throw new Error(`Invalid ignore entry #${index + 1}`);
}

export function parseConfigObject(raw: unknown, sourceLabel = 'config'): AirlockConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`${sourceLabel}: config must be a YAML mapping`);
  }
  const record = raw as Record<string, unknown>;
  if (record.version !== undefined && record.version !== 1) {
    throw new Error(`${sourceLabel}: unsupported config version ${String(record.version)} (expected 1)`);
  }
  const ignoreRaw = record.ignore ?? [];
  if (!Array.isArray(ignoreRaw)) {
    throw new Error(`${sourceLabel}: "ignore" must be a list`);
  }
  const ignore = ignoreRaw.map((entry, index) => normalizeIgnoreEntry(entry, index));
  for (const entry of ignore) {
    // Validates that the glob pattern is well-formed.
    picomatch(entry.path, { dot: true, posixSlashes: true });
  }
  const rulesRaw = record.rules ?? {};
  if (!rulesRaw || typeof rulesRaw !== 'object' || Array.isArray(rulesRaw)) {
    throw new Error(`${sourceLabel}: "rules" must be a mapping of rule ID to severity or "off"`);
  }
  const rules: Record<string, Severity | 'off'> = {};
  for (const [id, value] of Object.entries(rulesRaw as Record<string, unknown>)) {
    if (value !== 'off' && (typeof value !== 'string' || !SEVERITIES.includes(value as Severity))) {
      throw new Error(
        `${sourceLabel}: invalid override for rule "${id}": expected a severity or "off"`,
      );
    }
    rules[id] = value as Severity | 'off';
  }
  const maxFileBytes = record.maxFileBytes;
  if (maxFileBytes !== undefined && (!Number.isInteger(maxFileBytes) || (maxFileBytes as number) <= 0)) {
    throw new Error(`${sourceLabel}: "maxFileBytes" must be a positive integer`);
  }
  const largeScriptBytes = record.largeScriptBytes;
  if (
    largeScriptBytes !== undefined &&
    (!Number.isInteger(largeScriptBytes) || (largeScriptBytes as number) <= 0)
  ) {
    throw new Error(`${sourceLabel}: "largeScriptBytes" must be a positive integer`);
  }
  return {
    version: 1,
    ignore,
    rules,
    ...(maxFileBytes !== undefined ? { maxFileBytes: maxFileBytes as number } : {}),
    ...(largeScriptBytes !== undefined
      ? { largeScriptBytes: largeScriptBytes as number }
      : {}),
  };
}

export async function loadConfig(configPath: string): Promise<AirlockConfig> {
  const raw = await readFile(configPath, 'utf8');
  let parsed: unknown;
  try {
    parsed = parseYaml(raw);
  } catch (error) {
    throw new Error(`Failed to parse config ${configPath}: ${(error as Error).message}`);
  }
  return parseConfigObject(parsed, configPath);
}

export const emptyConfig = (): AirlockConfig => ({
  ...EMPTY_CONFIG,
  ignore: [],
  rules: {},
});

export function applyRuleOverrides(
  rules: CompiledRule[],
  overrides: Record<string, Severity | 'off'> | undefined,
): CompiledRule[] {
  if (!overrides || Object.keys(overrides).length === 0) return rules;
  const knownIds = new Set(rules.map((rule) => rule.id));
  for (const id of Object.keys(overrides)) {
    if (!knownIds.has(id)) {
      throw new Error(`Config overrides unknown rule ID "${id}"`);
    }
  }
  return rules.flatMap((rule) => {
    const override = overrides[rule.id];
    if (override === undefined) return [rule];
    if (override === 'off') return [];
    return [{ ...rule, severity: override }];
  });
}

export function isFindingIgnored(
  finding: Finding,
  config: AirlockConfig,
): boolean {
  if (!finding.file) return false;
  const file = finding.file.replace(/\\/g, '/');
  for (const entry of config.ignore) {
    const isMatch = picomatch(entry.path, { dot: true, posixSlashes: true });
    if (!isMatch(file)) continue;
    if (!entry.rules || entry.rules.length === 0) return true;
    if (entry.rules.includes(finding.ruleId)) return true;
  }
  return false;
}

export function isPathIgnored(filePath: string, config: AirlockConfig): boolean {
  const normalized = filePath.replace(/\\/g, '/');
  return config.ignore.some((entry) => {
    if (entry.rules && entry.rules.length > 0) return false;
    return picomatch(entry.path, { dot: true, posixSlashes: true })(normalized);
  });
}
