import { readdir, readFile, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import picomatch from 'picomatch';
import { parse as parseYaml } from 'yaml';
import type {
  CompiledRule,
  Finding,
  RuleDefinition,
  Severity,
  TargetKind,
} from '../types.js';
import { lineColumnAt, sanitizeForDisplay } from './text-utils.js';

const VALID_SEVERITIES: Severity[] = [
  'info',
  'low',
  'medium',
  'high',
  'critical',
];

const TARGET_KINDS: TargetKind[] = ['repo', 'email', 'url', 'text'];

const MAX_MATCHES_PER_RULE = 10;

export function builtinRulesDir(): string {
  return fileURLToPath(new URL('../../rules', import.meta.url));
}

async function collectYamlFiles(inputPath: string): Promise<string[]> {
  const info = await stat(inputPath);
  if (info.isFile()) return [inputPath];
  if (!info.isDirectory()) {
    throw new Error(`Rules path is not a file or directory: ${inputPath}`);
  }
  const entries = await readdir(inputPath, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    if (!/\.(ya?ml)$/i.test(entry.name)) continue;
    files.push(path.join(inputPath, entry.name));
  }
  return files.sort();
}

function validateSeverity(value: unknown, file: string, index: number): Severity {
  if (typeof value !== 'string' || !VALID_SEVERITIES.includes(value as Severity)) {
    throw new Error(
      `Invalid severity in ${file} (rule ${index + 1}): ${String(value)}`,
    );
  }
  return value as Severity;
}

function compileRule(definition: RuleDefinition, file: string): CompiledRule {
  if (!definition || typeof definition !== 'object') {
    throw new Error(`Invalid rule entry in ${file}`);
  }
  for (const field of ['id', 'title', 'category', 'description', 'pattern'] as const) {
    if (typeof definition[field] !== 'string' || !definition[field].trim()) {
      throw new Error(`Rule in ${file} is missing required string field "${field}"`);
    }
  }
  const flags = definition.flags ?? '';
  if (!/^[dgimsuvy]*$/.test(flags)) {
    throw new Error(`Rule ${definition.id} in ${file} has invalid regex flags: ${flags}`);
  }
  let regex: RegExp;
  try {
    regex = new RegExp(definition.pattern, flags);
  } catch (error) {
    throw new Error(
      `Rule ${definition.id} in ${file} has invalid regex: ${(error as Error).message}`,
    );
  }
  const appliesTo = definition.appliesTo ?? TARGET_KINDS;
  for (const target of appliesTo) {
    if (!TARGET_KINDS.includes(target)) {
      throw new Error(
        `Rule ${definition.id} in ${file} has invalid appliesTo target: ${String(target)}`,
      );
    }
  }
  return {
    ...definition,
    severity: validateSeverity(definition.severity, file, 0),
    regex,
    appliesTo: [...appliesTo],
    fileGlobs: definition.fileGlobs ? [...definition.fileGlobs] : undefined,
  };
}

export interface LoadRulesOptions {
  extraPaths?: string[];
  includeBuiltin?: boolean;
}

export async function loadRules(
  options: LoadRulesOptions = {},
): Promise<CompiledRule[]> {
  const includeBuiltin = options.includeBuiltin ?? true;
  const paths: string[] = [];
  if (includeBuiltin) paths.push(builtinRulesDir());
  for (const extra of options.extraPaths ?? []) paths.push(extra);

  const files: string[] = [];
  for (const inputPath of paths) {
    files.push(...(await collectYamlFiles(inputPath)));
  }

  const rules: CompiledRule[] = [];
  const seenIds = new Map<string, string>();
  for (const file of files) {
    const raw = await readFile(file, 'utf8');
    let parsed: unknown;
    try {
      parsed = parseYaml(raw);
    } catch (error) {
      throw new Error(`Failed to parse rule file ${file}: ${(error as Error).message}`);
    }
    const list = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as { rules?: unknown }).rules)
        ? (parsed as { rules: unknown[] }).rules
        : null;
    if (!list) {
      throw new Error(`Rule file ${file} must contain a top-level "rules" list`);
    }
    list.forEach((entry) => {
      const compiled = compileRule(entry as RuleDefinition, file);
      const existing = seenIds.get(compiled.id);
      if (existing) {
        throw new Error(
          `Duplicate rule id "${compiled.id}" in ${file} (already defined in ${existing})`,
        );
      }
      seenIds.set(compiled.id, file);
      rules.push(compiled);
    });
  }
  return rules;
}

export interface ApplyRulesOptions {
  target: TargetKind;
  /** Relative file path for repo scans; used to apply rule.fileGlobs. */
  filePath?: string;
}

function shouldApplyRule(rule: CompiledRule, options: ApplyRulesOptions): boolean {
  if (!rule.appliesTo.includes(options.target)) return false;
  if (
    options.target === 'repo' &&
    rule.fileGlobs &&
    rule.fileGlobs.length > 0 &&
    options.filePath
  ) {
    const matchers = rule.fileGlobs.map((glob) =>
      picomatch(glob, { dot: true, posixSlashes: true }),
    );
    const normalized = options.filePath.replace(/\\/g, '/');
    if (!matchers.some((isMatch) => isMatch(normalized))) return false;
  }
  return true;
}

function globalFlags(flags: string | undefined): string {
  const set = new Set((flags ?? '').replace(/[gy]/g, '').split('').filter(Boolean));
  set.add('g');
  return [...set].join('');
}

export function applyRules(
  text: string,
  rules: CompiledRule[],
  options: ApplyRulesOptions,
): Finding[] {
  const findings: Finding[] = [];
  for (const rule of rules) {
    if (!shouldApplyRule(rule, options)) continue;
    const regex = new RegExp(rule.pattern, globalFlags(rule.flags));
    let count = 0;
    for (const match of text.matchAll(regex)) {
      if (count >= MAX_MATCHES_PER_RULE) break;
      if (typeof match.index !== 'number') continue;
      const matched = match[0] ?? '';
      if (matched.length === 0) continue;
      const { line, column } = lineColumnAt(text, match.index);
      const finding: Finding = {
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title,
        message: rule.description,
        category: rule.category,
        line,
        column,
        evidence: sanitizeForDisplay(matched),
      };
      if (options.filePath) finding.file = options.filePath;
      if (rule.remediation) finding.remediation = rule.remediation;
      if (rule.tags && rule.tags.length > 0) {
        finding.metadata = { tags: rule.tags };
      }
      findings.push(finding);
      count += 1;
    }
  }
  return findings;
}

export function hasInjectionMatch(
  text: string,
  rules: CompiledRule[],
): boolean {
  return applyRules(text, rules, { target: 'text' }).some((finding) =>
    ['high', 'critical'].includes(finding.severity),
  );
}

export interface RuleRedactionSpan {
  start: number;
  end: number;
  ruleId: string;
}

const MAX_REDACTION_SPANS = 200;

export function findRedactionSpans(
  text: string,
  rules: CompiledRule[],
  options: ApplyRulesOptions,
): RuleRedactionSpan[] {
  const spans: RuleRedactionSpan[] = [];
  for (const rule of rules) {
    if (rule.severity !== 'high' && rule.severity !== 'critical') continue;
    if (!shouldApplyRule(rule, options)) continue;
    const regex = new RegExp(rule.pattern, globalFlags(rule.flags));
    for (const match of text.matchAll(regex)) {
      if (spans.length >= MAX_REDACTION_SPANS) break;
      if (typeof match.index !== 'number') continue;
      const matched = match[0] ?? '';
      if (!matched) continue;
      spans.push({
        start: match.index,
        end: match.index + matched.length,
        ruleId: rule.id,
      });
    }
  }
  return spans;
}

export function redactSpans(text: string, spans: RuleRedactionSpan[]): string {
  if (spans.length === 0) return text;
  const sorted = [...spans].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    return b.end - b.start - (a.end - a.start);
  });
  const selected: RuleRedactionSpan[] = [];
  let cursor = 0;
  for (const span of sorted) {
    if (span.start < cursor) continue;
    selected.push(span);
    cursor = span.end;
  }
  let output = '';
  let position = 0;
  for (const span of selected) {
    output += text.slice(position, span.start);
    output += `[AIRLOCK-REDACTED:${span.ruleId}]`;
    position = span.end;
  }
  output += text.slice(position);
  return output;
}
