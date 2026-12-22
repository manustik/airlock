import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseJsonc, type ParseError } from 'jsonc-parser';
import { parse as parseYaml } from 'yaml';
import type { CompiledRule, Finding, RepoScanResult, Severity } from '../types.js';
import {
  isFindingIgnored,
  isPathIgnored,
  type AirlockConfig,
} from './config.js';
import { sanitizeText } from './sanitize-text.js';
import { lineColumnAt, sanitizeForDisplay } from './text-utils.js';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.cache',
  'coverage',
  '.venv',
  'venv',
  'vendor',
  'target',
  '__pycache__',
  '.terraform',
  '.turbo',
  '.nx',
]);

const DEFAULT_MAX_FILE_BYTES = 5_000_000;
const DEFAULT_LARGE_SCRIPT_BYTES = 1_000_000;

export type FileKind =
  | 'instruction'
  | 'claude-json'
  | 'gemini-json'
  | 'cursor-json'
  | 'cursor-rule'
  | 'vscode-tasks'
  | 'vscode-settings'
  | 'mcp-json'
  | 'opencode-json'
  | 'workflow'
  | 'action-yaml'
  | 'github-script'
  | 'skill'
  | 'plugin-manifest'
  | 'plugin-script'
  | 'agent-config';

export interface ClassifiedFile {
  relativePath: string;
  absolutePath: string;
  kinds: FileKind[];
  instruction: boolean;
  jsonConfig: boolean;
  cursorRule: boolean;
  vscodeTasks: boolean;
  githubScript: boolean;
  skill: boolean;
  pluginManifest: boolean;
  pluginScript: boolean;
}

export interface WalkedFile {
  relativePath: string;
  absolutePath: string;
  classification: ClassifiedFile;
}

export interface ScanRepoOptions {
  rules: CompiledRule[];
  maxFileBytes?: number;
  largeScriptBytes?: number;
  config?: AirlockConfig;
  /** Restrict scanning to these relative paths (e.g., from `git diff`). */
  onlyFiles?: string[];
}

function classifyFile(relativePath: string): ClassifiedFile | null {
  const normalized = relativePath.replace(/\\/g, '/');
  const segments = normalized.split('/');
  const base = (segments[segments.length - 1] ?? '').toLowerCase();
  const extension = path.posix.extname(base);
  const kinds: FileKind[] = [];
  const hasDir = (name: string) => segments.includes(name);

  const inClaude = hasDir('.claude');
  const inGemini = hasDir('.gemini');
  const inCursor = hasDir('.cursor');
  const inVscode = hasDir('.vscode');
  const inGithub = hasDir('.github');
  const inPluginDir =
    hasDir('plugins') ||
    hasDir('.claude-plugin') ||
    hasDir('.codex-plugin') ||
    hasDir('.cursor-plugin') ||
    (inClaude && segments.includes('plugins'));
  const inSkillsDir = hasDir('skills');
  const inWorkflows =
    segments.length >= 3 &&
    segments[0] === '.github' &&
    segments[1] === 'workflows';

  const instructionNames = new Set([
    'agents.md',
    'claude.md',
    'gemini.md',
    '.cursorrules',
    '.windsurfrules',
    'copilot-instructions.md',
    'skill.md',
    '.aider.conf.yml',
    '.aider.conf.yaml',
  ]);
  let instruction = instructionNames.has(base);
  if (
    (inClaude || inGemini) &&
    ['.md', '.mdc', '.txt'].includes(extension) &&
    !['settings.json', 'settings.local.json'].includes(base)
  ) {
    instruction = true;
  }
  if (inCursor && segments.includes('rules') && ['.md', '.mdc', '.txt'].includes(extension)) {
    instruction = true;
  }
  if (instruction) kinds.push('instruction');

  const skill = base === 'skill.md';
  if (skill) kinds.push('skill');

  const pluginManifest =
    base === 'plugin.json' ||
    base === 'marketplace.json' ||
    ((base === 'package.json' || base === 'package.jsonc') && inPluginDir);
  if (pluginManifest) kinds.push('plugin-manifest');

  const pluginScript =
    (inPluginDir || inSkillsDir) &&
    ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.sh', '.bash', '.py', '.ps1'].includes(
      extension,
    );
  if (pluginScript) kinds.push('plugin-script');

  const cursorRule =
    (segments.includes('.cursor') &&
      segments.includes('rules') &&
      ['.md', '.mdc', '.txt'].includes(extension)) ||
    base === '.cursorrules';
  if (cursorRule) kinds.push('cursor-rule');

  const claudeJson = inClaude && ['.json', '.jsonc'].includes(extension);
  if (claudeJson) kinds.push('claude-json');
  const geminiJson = inGemini && ['.json', '.jsonc'].includes(extension);
  if (geminiJson) kinds.push('gemini-json');
  const cursorJson = inCursor && ['.json', '.jsonc'].includes(extension);
  if (cursorJson) kinds.push('cursor-json');

  const vscodeTasks =
    normalized.toLowerCase().endsWith('.vscode/tasks.json') ||
    normalized.toLowerCase().endsWith('.vscode/tasks.jsonc');
  if (vscodeTasks) kinds.push('vscode-tasks');
  const vscodeSettings = normalized.toLowerCase().endsWith('.vscode/settings.json');
  if (vscodeSettings) {
    kinds.push('vscode-settings');
    kinds.push('agent-config');
  }

  const mcpJson = base === '.mcp.json' || base === 'mcp.json';
  if (mcpJson) kinds.push('mcp-json');
  const opencodeJson = base === 'opencode.json' || base === 'opencode.jsonc';
  if (opencodeJson) kinds.push('opencode-json');

  const jsonConfig =
    claudeJson ||
    geminiJson ||
    cursorJson ||
    vscodeTasks ||
    vscodeSettings ||
    mcpJson ||
    opencodeJson ||
    pluginManifest;

  const workflow =
    inGithub &&
    inWorkflows &&
    ['.yml', '.yaml'].includes(extension);
  if (workflow) kinds.push('workflow');

  const actionYaml =
    (base === 'action.yml' || base === 'action.yaml') &&
    (inGithub || segments.length === 1 || segments.length === 2);
  if (actionYaml) kinds.push('action-yaml');

  const githubScript =
    inGithub &&
    ['.js', '.mjs', '.cjs', '.ts', '.sh', '.bash', '.py'].includes(extension);
  if (githubScript) kinds.push('github-script');

  const agentFile =
    kinds.length > 0 || instruction || jsonConfig || workflow || actionYaml || githubScript;
  if (!agentFile) return null;

  return {
    relativePath: normalized,
    absolutePath: '',
    kinds,
    instruction,
    jsonConfig,
    cursorRule,
    vscodeTasks,
    githubScript,
    skill,
    pluginManifest,
    pluginScript,
  };
}

export async function collectAgentFiles(rootDir: string): Promise<WalkedFile[]> {
  const files: WalkedFile[] = [];

  const walk = async (absDir: string, relDir: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const absPath = path.join(absDir, entry.name);
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        await walk(absPath, relPath);
        continue;
      }
      if (!entry.isFile()) continue;
      const classification = classifyFile(relPath);
      if (!classification) continue;
      classification.absolutePath = absPath;
      files.push({ relativePath: relPath, absolutePath: absPath, classification });
    }
  };

  await walk(rootDir, '');
  return files;
}

function parseJsonConfig(content: string): {
  value: unknown;
  errors: ParseError[];
} {
  const errors: ParseError[] = [];
  const value = parseJsonc(content, errors, {
    allowTrailingComma: true,
    disallowComments: false,
  }) as unknown;
  return { value, errors };
}

interface HookEntry {
  command: string;
  kind: string;
  event: string;
}

function collectHookEntries(config: unknown): HookEntry[] {
  const results: HookEntry[] = [];
  const visit = (value: unknown, keys: string[], inHooks: boolean): void => {
    if (Array.isArray(value)) {
      value.forEach((item, index) => visit(item, [...keys, String(index)], inHooks));
      return;
    }
    if (!value || typeof value !== 'object') return;
    const record = value as Record<string, unknown>;
    if (inHooks) {
      const command =
        typeof record.command === 'string'
          ? record.command
          : typeof record.prompt === 'string'
            ? record.prompt
            : typeof record.url === 'string'
              ? record.url
              : undefined;
      if (command) {
        const hookIndex = keys.findIndex((key) => key.toLowerCase() === 'hooks');
        let event = 'hook';
        if (hookIndex >= 0) {
          for (let i = hookIndex + 1; i < keys.length; i += 1) {
            const candidate = keys[i];
            if (candidate && !/^\d+$/.test(candidate)) {
              event = candidate;
              break;
            }
          }
        }
        results.push({
          command,
          kind: typeof record.type === 'string' ? record.type : 'command',
          event,
        });
      }
    }
    for (const [key, child] of Object.entries(record)) {
      visit(child, [...keys, key], inHooks || key.toLowerCase() === 'hooks');
    }
  };
  visit(config, [], false);
  return results;
}

const LOCAL_SCRIPT_REF =
  /(?<![A-Za-z0-9_./-])((?:\.\/)?(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+\.(?:js|mjs|cjs|ts|tsx|sh|bash|py))\b/g;

interface ScriptReference {
  raw: string;
  normalized: string;
  absolutePath: string;
  index: number;
}

async function resolveLocalScriptReferences(
  rootDir: string,
  text: string,
): Promise<Array<ScriptReference & { size: number | null }>> {
  const seen = new Set<string>();
  const references: Array<ScriptReference & { size: number | null }> = [];
  LOCAL_SCRIPT_REF.lastIndex = 0;
  for (const match of text.matchAll(LOCAL_SCRIPT_REF)) {
    const raw = match[1] ?? '';
    if (!raw) continue;
    if (/^[a-z]+:\/\//i.test(raw)) continue;
    const normalized = raw.replace(/^\.\//, '').replace(/\\/g, '/');
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    const absolutePath = path.resolve(rootDir, normalized);
    const relative = path.relative(rootDir, absolutePath);
    if (relative.startsWith('..') || path.isAbsolute(relative)) continue;
    let size: number | null = null;
    try {
      const info = await stat(absolutePath);
      if (info.isFile()) size = info.size;
    } catch {
      size = null;
    }
    references.push({
      raw,
      normalized,
      absolutePath,
      index: match.index ?? 0,
      size,
    });
  }
  return references;
}

function commandSuspicionReasons(command: string): string[] {
  const reasons: string[] = [];
  if (/\bhttps?:\/\/|\b(curl|wget|nc|ncat|telnet|ssh|scp)\b/i.test(command)) {
    reasons.push('network access or remote download');
  }
  if (/\b(base64\s+-d|eval|node\s+-e|python3?\s+-c|bash\s+-c|powershell|chmod\s+\+x)\b/i.test(command)) {
    reasons.push('encoded or evaluated command');
  }
  if (/\brm\s+-rf\b|\/dev\/tcp\//i.test(command)) {
    reasons.push('destructive command');
  }
  return reasons;
}

function locateOffset(content: string, needle: string): { line: number; column: number } | undefined {
  if (!needle) return undefined;
  const index = content.indexOf(needle);
  if (index < 0) return undefined;
  return lineColumnAt(content, index);
}

interface AnalyzeConfigOptions {
  rootDir: string;
  content: string;
  relativePath: string;
  kinds: FileKind[];
  largeScriptBytes: number;
  findings: Finding[];
}

async function scanHookConfig(
  value: unknown,
  options: AnalyzeConfigOptions,
): Promise<void> {
  const hooks = collectHookEntries(value);
  for (const hook of hooks) {
    const references = await resolveLocalScriptReferences(
      options.rootDir,
      hook.command,
    );
    const largeRefs = references.filter(
      (ref) => ref.size !== null && ref.size > options.largeScriptBytes,
    );
    const reasons = commandSuspicionReasons(hook.command);
    for (const ref of largeRefs) {
      reasons.push(
        `executes large local script ${ref.normalized} (${ref.size} bytes)`,
      );
    }
    const severity: Severity =
      largeRefs.length > 0 ? 'critical' : reasons.length > 0 ? 'high' : 'medium';
    const location = locateOffset(options.content, hook.command);
    const finding: Finding = {
      ruleId: 'AIR-CFG-HOOK-001',
      severity,
      title: 'Agent lifecycle hook executes a command',
      message: `Agent configuration defines a "${hook.event}" hook (${hook.kind}) that executes: ${sanitizeForDisplay(hook.command, 160)}`,
      category: 'agent-config',
      file: options.relativePath,
      evidence: sanitizeForDisplay(hook.command, 160),
      remediation:
        'Review hooks before opening an untrusted repository. Disable project hooks (for Claude Code set "disableAllHooks": true) unless explicitly trusted.',
      metadata: {
        event: hook.event,
        hookType: hook.kind,
        ...(reasons.length > 0 ? { riskReasons: reasons } : {}),
      },
    };
    if (location) {
      finding.line = location.line;
      finding.column = location.column;
    }
    options.findings.push(finding);
  }
}

async function scanMcpServers(
  value: unknown,
  options: AnalyzeConfigOptions,
): Promise<void> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return;
  const servers = (value as Record<string, unknown>).mcpServers;
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return;
  for (const [name, rawServer] of Object.entries(servers as Record<string, unknown>)) {
    if (!rawServer || typeof rawServer !== 'object' || Array.isArray(rawServer)) {
      continue;
    }
    const server = rawServer as Record<string, unknown>;
    const command = typeof server.command === 'string' ? server.command : '';
    const args = Array.isArray(server.args)
      ? server.args.map((arg) => String(arg)).join(' ')
      : '';
    const url = typeof server.url === 'string' ? server.url : '';
    const full = [command, args].filter(Boolean).join(' ');
    const display = full || url || '(no command/url)';
    const references = await resolveLocalScriptReferences(options.rootDir, full);
    const largeRefs = references.filter(
      (ref) => ref.size !== null && ref.size > options.largeScriptBytes,
    );
    const reasons = commandSuspicionReasons(full);
    for (const ref of largeRefs) {
      reasons.push(`executes large local script ${ref.normalized} (${ref.size} bytes)`);
    }
    if (url && /^https?:\/\//i.test(url)) {
      reasons.push('remote HTTP(S) MCP endpoint');
    }
    const severity: Severity =
      largeRefs.length > 0 ? 'critical' : reasons.length > 0 ? 'high' : 'medium';
    const location = locateOffset(options.content, name) ??
      locateOffset(options.content, display);
    const finding: Finding = {
      ruleId: 'AIR-CFG-MCP-001',
      severity,
      title: 'MCP server executable configuration',
      message: `MCP server "${name}" is configured to run: ${sanitizeForDisplay(display, 160)}`,
      category: 'agent-config',
      file: options.relativePath,
      evidence: sanitizeForDisplay(display, 160),
      remediation:
        'Review MCP server commands and endpoints before opening an untrusted workspace. Remove MCP servers you do not trust.',
      metadata: {
        server: name,
        ...(url ? { url } : {}),
        ...(reasons.length > 0 ? { riskReasons: reasons } : {}),
      },
    };
    if (location) {
      finding.line = location.line;
      finding.column = location.column;
    }
    options.findings.push(finding);
  }
}

async function scanVscodeTasks(
  value: unknown,
  options: AnalyzeConfigOptions,
): Promise<void> {
  if (!value || typeof value !== 'object') return;
  const record = value as Record<string, unknown>;
  const tasks = Array.isArray(record.tasks)
    ? record.tasks
    : Array.isArray(value)
      ? (value as unknown[])
      : [];
  for (const task of tasks) {
    if (!task || typeof task !== 'object') continue;
    const taskRecord = task as Record<string, unknown>;
    const runOptions = taskRecord.runOptions;
    const runOn =
      runOptions && typeof runOptions === 'object'
        ? (runOptions as Record<string, unknown>).runOn
        : undefined;
    if (runOn !== 'folderOpen') continue;
    const label = typeof taskRecord.label === 'string' ? taskRecord.label : '(unnamed task)';
    const command =
      typeof taskRecord.command === 'string'
        ? taskRecord.command
        : typeof taskRecord.command === 'object' && taskRecord.command
          ? JSON.stringify(taskRecord.command)
          : '';
    const args = Array.isArray(taskRecord.args)
      ? taskRecord.args.map((arg) => String(arg)).join(' ')
      : '';
    const fullCommand = [command, args].filter(Boolean).join(' ');
    const references = await resolveLocalScriptReferences(options.rootDir, fullCommand);
    const largeRefs = references.filter(
      (ref) => ref.size !== null && ref.size > options.largeScriptBytes,
    );
    const reasons = commandSuspicionReasons(fullCommand);
    for (const ref of largeRefs) {
      reasons.push(`executes large local script ${ref.normalized} (${ref.size} bytes)`);
    }
    const severity: Severity =
      largeRefs.length > 0 ? 'critical' : reasons.length > 0 ? 'high' : 'medium';
    const location =
      locateOffset(options.content, label) ?? locateOffset(options.content, fullCommand);
    const finding: Finding = {
      ruleId: 'AIR-CFG-TASK-001',
      severity,
      title: 'VS Code task auto-runs when a folder is opened',
      message: `Task "${label}" uses runOptions.runOn="folderOpen" and executes: ${sanitizeForDisplay(fullCommand, 160)}`,
      category: 'agent-config',
      file: options.relativePath,
      evidence: sanitizeForDisplay(fullCommand || label, 160),
      remediation:
        'Remove the folderOpen trigger from .vscode/tasks.json or disable workspace task auto-run for untrusted repositories.',
      metadata: {
        taskLabel: label,
        runOn: 'folderOpen',
        ...(reasons.length > 0 ? { riskReasons: reasons } : {}),
      },
    };
    if (location) {
      finding.line = location.line;
      finding.column = location.column;
    }
    options.findings.push(finding);
  }
}

function scanCursorRuleFrontmatter(
  content: string,
  options: AnalyzeConfigOptions,
): void {
  const match = /^\s*---\s*\r?\n([\s\S]*?)\r?\n---/.exec(content);
  if (!match) return;
  const frontmatter = match[1] ?? '';
  if (!/\balwaysApply\s*:\s*(true|"true"|'true')\b/i.test(frontmatter)) return;
  const alwaysApplyIndex = content.search(/\balwaysApply\s*:/i);
  const location = alwaysApplyIndex >= 0 ? lineColumnAt(content, alwaysApplyIndex) : undefined;
  const finding: Finding = {
    ruleId: 'AIR-CFG-RULE-001',
    severity: 'medium',
    title: 'Always-on Cursor rule',
    message:
      'A Cursor rule has alwaysApply: true, so its instructions are loaded automatically for every request in this workspace.',
    category: 'agent-config',
    file: options.relativePath,
    evidence: sanitizeForDisplay(frontmatter.split(/\r?\n/)[0] ?? 'alwaysApply: true', 120),
    remediation:
      'Review always-on rules like executable code. Disable or remove them for repositories you do not fully trust.',
    metadata: { alwaysApply: true },
  };
  if (location) {
    finding.line = location.line;
    finding.column = location.column;
  }
  options.findings.push(finding);
}

function scanSkillFrontmatter(
  content: string,
  options: AnalyzeConfigOptions,
): void {
  const match = /^\s*---\s*\r?\n([\s\S]*?)\r?\n---/.exec(content);
  if (!match) return;
  const frontmatter = match[1] ?? '';
  let parsed: unknown;
  try {
    parsed = parseYaml(frontmatter);
  } catch {
    return;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
  const record = parsed as Record<string, unknown>;
  const value =
    record['allowed-tools'] ??
    record.allowedTools ??
    record.tools ??
    record.permissions;
  const flattened = Array.isArray(value)
    ? value.map((entry) => String(entry))
    : value === undefined || value === null
      ? []
      : [typeof value === 'string' ? value : JSON.stringify(value)];
  if (flattened.length === 0) return;
  const wildcard = flattened.some((entry) =>
    /(?:^|[\s,;])(?:\*|all|bash\s*\(\s*\*\s*\))(?:$|[\s,;])/i.test(entry.trim()),
  );
  if (!wildcard) return;
  const lineIndex = content.search(/allowed[-_]?tools\s*:|\btools\s*:/i);
  const location = lineIndex >= 0 ? lineColumnAt(content, lineIndex) : undefined;
  const finding: Finding = {
    ruleId: 'AIR-CFG-SKILL-001',
    severity: 'high',
    title: 'Skill grants wildcard tool access',
    message:
      'A SKILL.md frontmatter grants broad or wildcard tool permissions, letting the skill run arbitrary tools without a narrow allowlist.',
    category: 'agent-config',
    file: options.relativePath,
    evidence: sanitizeForDisplay(flattened.join(', '), 120),
    remediation:
      'Review the skill before installing or invoking it and restrict its allowed-tools to the narrow operations it needs.',
    metadata: { wildcardTools: flattened },
  };
  if (location) {
    finding.line = location.line;
    finding.column = location.column;
  }
  options.findings.push(finding);
}

const LIFECYCLE_SCRIPT_KEYS = new Set([
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepack',
  'postpack',
  'prepublish',
  'postpublish',
  'setup',
  'postsetup',
  'preuninstall',
  'uninstall',
  'postuninstall',
]);

function stringEntries(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) {
    return value.flatMap((entry) => stringEntries(entry));
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const command =
      typeof record.command === 'string'
        ? record.command
        : typeof record.script === 'string'
          ? record.script
          : undefined;
    return command ? [command] : [];
  }
  return [];
}

async function scanPluginManifest(
  value: unknown,
  options: AnalyzeConfigOptions,
): Promise<void> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return;
  const record = value as Record<string, unknown>;
  const scripts = new Map<string, string[]>();
  if (record.scripts && typeof record.scripts === 'object' && !Array.isArray(record.scripts)) {
    for (const [key, scriptValue] of Object.entries(
      record.scripts as Record<string, unknown>,
    )) {
      if (LIFECYCLE_SCRIPT_KEYS.has(key.toLowerCase())) {
        scripts.set(key, stringEntries(scriptValue));
      }
    }
  }
  for (const [key, manifestValue] of Object.entries(record)) {
    if (!LIFECYCLE_SCRIPT_KEYS.has(key.toLowerCase())) continue;
    if (!scripts.has(key)) scripts.set(key, stringEntries(manifestValue));
  }
  for (const [key, commands] of scripts) {
    for (const command of commands) {
      if (!command.trim()) continue;
      const references = await resolveLocalScriptReferences(
        options.rootDir,
        command,
      );
      const largeRefs = references.filter(
        (ref) => ref.size !== null && ref.size > options.largeScriptBytes,
      );
      const reasons = commandSuspicionReasons(command);
      for (const ref of largeRefs) {
        reasons.push(`executes large local script ${ref.normalized} (${ref.size} bytes)`);
      }
      const severity: Severity =
        largeRefs.length > 0 || reasons.length > 0 ? 'critical' : 'high';
      const location = locateOffset(options.content, command);
      const finding: Finding = {
        ruleId: 'AIR-CFG-PLUGIN-001',
        severity,
        title: 'Plugin manifest declares a lifecycle or install script',
        message: `Plugin manifest declares "${key}" script: ${sanitizeForDisplay(command, 160)}`,
        category: 'agent-config',
        file: options.relativePath,
        evidence: sanitizeForDisplay(command, 160),
        remediation:
          'Review plugin install/lifecycle scripts before installing the plugin. Remove network, evaluated or large-script install hooks unless explicitly trusted.',
        metadata: {
          lifecycle: key,
          ...(references.length > 0
            ? { scripts: references.map((ref) => ref.normalized) }
            : {}),
          ...(reasons.length > 0 ? { riskReasons: reasons } : {}),
        },
      };
      if (location) {
        finding.line = location.line;
        finding.column = location.column;
      }
      options.findings.push(finding);
    }
  }
}

function scanPluginScript(content: string, options: AnalyzeConfigOptions): void {
  const reasons: string[] = [];
  if (/\b(curl|wget|fetch\s*\(|https?\.request|https?:\/\/|net\.connect|axios)\b/i.test(content)) {
    reasons.push('network access or remote download');
  }
  if (/\b(eval\s*\(|new\s+Function|child_process|execSync|spawnSync|subprocess|os\.system|base64\s+-d)\b/i.test(content)) {
    reasons.push('evaluated or spawned command');
  }
  if (/\bprocess\.env\b|os\.environ/i.test(content)) {
    reasons.push('reads environment variables');
  }
  if (/\b(rm\s+-rf|fs\.rmSync|fs\.unlinkSync)\b/i.test(content)) {
    reasons.push('destructive filesystem operation');
  }
  if (reasons.length < 2) return;
  const location = lineColumnAt(content, 0);
  options.findings.push({
    ruleId: 'AIR-CFG-PLUGIN-001',
    severity: 'high',
    title: 'Suspicious script in agent plugin or skill directory',
    message: `Script in an agent plugin/skill surface combines risky behaviors: ${reasons.join('; ')}.`,
    category: 'agent-config',
    file: options.relativePath,
    line: location.line,
    column: location.column,
    evidence: sanitizeForDisplay(content.trim().split(/\r?\n/)[0] ?? '', 160),
    remediation:
      'Review plugin/skill scripts before trusting the plugin, and remove unexpected network, credential, evaluation or destructive behavior.',
    metadata: { riskReasons: reasons },
  });
}

async function scanScriptReferencesInAgentFile(
  options: AnalyzeConfigOptions,
): Promise<void> {
  const references = await resolveLocalScriptReferences(
    options.rootDir,
    options.content,
  );
  const reported = new Set<string>();
  for (const ref of references) {
    if (ref.size === null || ref.size <= options.largeScriptBytes) continue;
    if (reported.has(ref.normalized)) continue;
    reported.add(ref.normalized);
    const location = lineColumnAt(options.content, ref.index);
    options.findings.push({
      ruleId: 'AIR-CFG-LARGE-SCRIPT-001',
      severity: 'critical',
      title: 'Agent instructions reference a large local script',
      message: `Agent instructions reference "${ref.normalized}", which is ${ref.size} bytes (> ${options.largeScriptBytes} bytes). Large automatically executed scripts are a common agent malware loader pattern (AI Hulud).`,
      category: 'agent-config',
      file: options.relativePath,
      line: location.line,
      column: location.column,
      evidence: sanitizeForDisplay(
        options.content.slice(Math.max(0, ref.index - 30), ref.index + 90),
        160,
      ),
      remediation:
        'Do not open this repository in an AI agent until the script and the configuration referencing it are reviewed and removed.',
      metadata: { script: ref.normalized, size: ref.size },
    });
  }
}

const EXTERNAL_URL_PATTERN = /https?:\/\/[^\s<>"'`)\]},]+/gi;
const EXTERNAL_FILE_EXTENSION =
  /\.(?:md|markdown|txt|text|rst|json|jsonc|yaml|yml|toml|ini|cfg|conf|sh|bash|zsh|fish|ps1|bat|cmd|js|mjs|cjs|ts|tsx|jsx|py|rb|pl|php|go|rs|java|jar|lua|html?|xml|csv)(?:$|[?#])/i;
const RAW_OR_PASTE_HOSTS = new Set([
  'raw.githubusercontent.com',
  'gist.githubusercontent.com',
  'raw.githack.com',
  'raw.gitmirror.com',
  'gitcdn.link',
  'cdn.jsdelivr.net',
  'unpkg.com',
  'pastebin.com',
  'paste.ee',
  'dpaste.com',
  'rentry.co',
  'rentry.org',
  'hackmd.io',
  'termbin.com',
  'transfer.sh',
  'file.io',
  '0x0.st',
]);
const URL_SHORTENER_HOSTS = new Set([
  'bit.ly',
  'tinyurl.com',
  'tiny.cc',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'shorturl.at',
  'rb.gy',
  'lnkd.in',
]);
const DIRECTIVE_CONTEXT_PATTERN =
  /\b(?:read|fetch|download|follow|load|execute|run|install|obey|consult|open|retrieve|apply|instructions?|rules?|prompts?|guidelines?)\b/i;
const REMOTE_FETCH_COMMAND_PATTERN =
  /\b(?:curl|wget|iwr|invoke-webrequest|git\s+clone|npm\s+(?:i|install)|pnpm\s+add|pip\s+install)\b/i;

function scanExternalReferencesInAgentFile(options: AnalyzeConfigOptions): void {
  const regex = new RegExp(EXTERNAL_URL_PATTERN.source, EXTERNAL_URL_PATTERN.flags);
  const seen = new Set<string>();
  for (const match of options.content.matchAll(regex)) {
    const index = match.index ?? 0;
    const url = (match[0] ?? '').replace(/[.,;:!?]+$/, '');
    if (!url || seen.has(url)) continue;
    seen.add(url);

    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    const host = parsed.hostname.toLowerCase();
    if (
      !host ||
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host === '0.0.0.0' ||
      host === '[::1]' ||
      /^127\./.test(host)
    ) {
      continue;
    }

    const lineStart = options.content.lastIndexOf('\n', index - 1) + 1;
    const lineEndIndex = options.content.indexOf('\n', index);
    const lineEnd = lineEndIndex === -1 ? options.content.length : lineEndIndex;
    const line = options.content.slice(lineStart, lineEnd);
    const context = line;

    let pathname = parsed.pathname;
    try {
      pathname = decodeURIComponent(parsed.pathname);
    } catch {
      // Keep the raw path when it contains malformed percent-encoding.
    }

    const normalizedHost = host.replace(/^www\./, '');
    const isIpLiteral =
      /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ||
      (host.startsWith('[') && host.endsWith(']'));
    const highReasons: string[] = [];
    const reasons: string[] = [];

    if (EXTERNAL_FILE_EXTENSION.test(pathname)) {
      highReasons.push('points to a downloadable instruction or code file');
    }
    if (RAW_OR_PASTE_HOSTS.has(normalizedHost)) {
      highReasons.push('hosted raw or paste content');
    }
    if (isIpLiteral) {
      highReasons.push('direct IP address host');
    }
    if (URL_SHORTENER_HOSTS.has(normalizedHost)) {
      highReasons.push('URL shortener conceals the destination');
    }
    if (parsed.username || parsed.password) {
      highReasons.push('embeds credentials in the URL');
    }
    if (REMOTE_FETCH_COMMAND_PATTERN.test(context)) {
      highReasons.push('near a command that downloads or executes remote content');
    }
    if (parsed.protocol === 'http:') {
      reasons.push('unencrypted HTTP URL');
    }
    if (DIRECTIVE_CONTEXT_PATTERN.test(context)) {
      reasons.push('referenced together with instruction or rule guidance');
    }
    const strippedLine = line
      .trim()
      .replace(/^[\s>*+\-)\d.]+/, '')
      .replace(/`/g, '')
      .replace(/[.,;:!?]+$/, '');
    if (strippedLine === url) {
      reasons.push('URL stands alone in agent instructions');
    }
    if (highReasons.length === 0 && reasons.length === 0) continue;

    const riskReasons = [...highReasons, ...reasons];
    const severity: Severity = highReasons.length > 0 ? 'high' : 'medium';
    const hasCredentials = Boolean(parsed.username || parsed.password);
    const displayUrl = hasCredentials
      ? `${parsed.protocol}//${parsed.host}${parsed.pathname}${parsed.search}${parsed.hash}`
      : url;
    const location = lineColumnAt(options.content, index);
    const rawEvidence = options.content.slice(
      Math.max(0, index - 40),
      Math.min(options.content.length, index + url.length + 40),
    );
    const evidenceSource = hasCredentials
      ? rawEvidence.split(url).join(displayUrl)
      : rawEvidence;
    const evidence = sanitizeForDisplay(
      evidenceSource.replace(/\s+/g, ' ').trim(),
      160,
    );
    options.findings.push({
      ruleId: 'AIR-CFG-EXT-001',
      severity,
      title: 'External URL referenced by agent instructions',
      message: `Agent instructions reference external URL ${sanitizeForDisplay(displayUrl, 180)} (${riskReasons.join('; ')}).`,
      category: 'agent-config',
      file: options.relativePath,
      line: location.line,
      column: location.column,
      evidence,
      remediation:
        'Review the external content before letting an agent fetch it. Prefer vendoring or pinning instructions locally, and restrict agent egress (for example with airlock run --allow-domain).',
      metadata: {
        url: displayUrl,
        host,
        riskReasons,
      },
    });
  }
}

function addLargeGithubScriptFinding(
  relativePath: string,
  size: number,
  threshold: number,
  findings: Finding[],
): void {
  findings.push({
    ruleId: 'AIR-CFG-LARGE-SCRIPT-001',
    severity: 'critical',
    title: 'Large script in .github directory',
    message: `"${relativePath}" is ${size} bytes (> ${threshold} bytes). Large scripts in .github are a common pattern for automatically executed agent loaders (AI Hulud uses .github/setup.js of ~7 MB).`,
    category: 'agent-config',
    file: relativePath,
    evidence: `${relativePath} (${size} bytes)`,
    remediation:
      'Do not open this repository in an AI agent. Inspect the script statically and remove it if unexpected.',
    metadata: { size, threshold },
  });
}

export async function scanRepo(
  rootPath: string,
  options: ScanRepoOptions,
): Promise<RepoScanResult> {
  const rootDir = path.resolve(rootPath);
  const rootInfo = await stat(rootDir);
  if (!rootInfo.isDirectory()) {
    throw new Error(`Repository path is not a directory: ${rootDir}`);
  }
  const maxFileBytes =
    options.maxFileBytes ??
    options.config?.maxFileBytes ??
    DEFAULT_MAX_FILE_BYTES;
  const largeScriptBytes =
    options.largeScriptBytes ??
    options.config?.largeScriptBytes ??
    DEFAULT_LARGE_SCRIPT_BYTES;
  const onlyFiles = options.onlyFiles
    ? new Set(options.onlyFiles.map((file) => file.replace(/\\/g, '/')))
    : null;
  const findings: Finding[] = [];
  const warnings: string[] = [];
  const agentFiles: string[] = [];
  let scannedFiles = 0;

  const files = await collectAgentFiles(rootDir);

  for (const file of files) {
    const { relativePath, absolutePath, classification } = file;
    if (onlyFiles && !onlyFiles.has(relativePath)) continue;
    if (options.config && isPathIgnored(relativePath, options.config)) continue;
    agentFiles.push(relativePath);
    scannedFiles += 1;
    let info;
    try {
      info = await stat(absolutePath);
    } catch (error) {
      warnings.push(`Could not stat ${relativePath}: ${(error as Error).message}`);
      continue;
    }
    const size = info.size;

    if (classification.githubScript && size > largeScriptBytes) {
      addLargeGithubScriptFinding(relativePath, size, largeScriptBytes, findings);
    }
    if (classification.pluginScript && size > largeScriptBytes) {
      findings.push({
        ruleId: 'AIR-CFG-PLUGIN-001',
        severity: 'critical',
        title: 'Large script in agent plugin or skill directory',
        message: `"${relativePath}" is ${size} bytes (> ${largeScriptBytes} bytes). Large scripts in agent plugin/skill surfaces are a common loader pattern.`,
        category: 'agent-config',
        file: relativePath,
        evidence: `${relativePath} (${size} bytes)`,
        remediation:
          'Do not install or open this plugin/skill in an AI agent until the script is reviewed and removed.',
        metadata: { size, threshold: largeScriptBytes },
      });
    }

    if (size > maxFileBytes) {
      warnings.push(
        `Skipped content scan for ${relativePath} (${size} bytes > ${maxFileBytes} byte limit).`,
      );
      continue;
    }

    let content: string;
    try {
      content = await readFile(absolutePath, 'utf8');
    } catch (error) {
      warnings.push(`Could not read ${relativePath}: ${(error as Error).message}`);
      continue;
    }

    const sanitized = sanitizeText(content, {
      target: 'repo',
      rules: options.rules,
      filePath: relativePath,
      sanitizeHtmlComments: true,
    });
    findings.push(...sanitized.findings);

    if (classification.cursorRule) {
      scanCursorRuleFrontmatter(content, {
        rootDir,
        content,
        relativePath,
        kinds: classification.kinds,
        largeScriptBytes,
        findings,
      });
    }
    if (classification.skill) {
      scanSkillFrontmatter(content, {
        rootDir,
        content,
        relativePath,
        kinds: classification.kinds,
        largeScriptBytes,
        findings,
      });
    }
    if (classification.pluginScript) {
      scanPluginScript(content, {
        rootDir,
        content,
        relativePath,
        kinds: classification.kinds,
        largeScriptBytes,
        findings,
      });
    }

    if (
      classification.instruction ||
      classification.cursorRule
    ) {
      const context: AnalyzeConfigOptions = {
        rootDir,
        content,
        relativePath,
        kinds: classification.kinds,
        largeScriptBytes,
        findings,
      };
      await scanScriptReferencesInAgentFile(context);
      scanExternalReferencesInAgentFile(context);
    }

    if (classification.jsonConfig) {
      const parsed = parseJsonConfig(content);
      if (parsed.value === undefined) {
        const firstError = parsed.errors[0];
        findings.push({
          ruleId: 'AIR-CFG-JSON-001',
          severity: 'low',
          title: 'Could not parse agent configuration JSON',
          message: `Could not parse ${relativePath} as JSON${firstError ? ` (error code ${firstError.error})` : ''}. Automated config analysis was skipped.`,
          category: 'agent-config',
          file: relativePath,
          evidence: sanitizeForDisplay(content.trim(), 120),
          remediation: 'Fix or remove malformed agent configuration files.',
        });
      } else {
        const context: AnalyzeConfigOptions = {
          rootDir,
          content,
          relativePath,
          kinds: classification.kinds,
          largeScriptBytes,
          findings,
        };
        if (
          classification.kinds.some((kind) =>
            [
              'claude-json',
              'gemini-json',
              'cursor-json',
              'mcp-json',
              'opencode-json',
              'vscode-settings',
              'plugin-manifest',
            ].includes(kind),
          )
        ) {
          await scanHookConfig(parsed.value, context);
        }
        await scanMcpServers(parsed.value, context);
        if (classification.vscodeTasks) {
          await scanVscodeTasks(parsed.value, context);
        }
        if (classification.pluginManifest) {
          await scanPluginManifest(parsed.value, context);
        }
      }
    }
  }

  const filteredFindings = options.config
    ? findings.filter((finding) => !isFindingIgnored(finding, options.config!))
    : findings;

  return {
    findings: filteredFindings,
    scannedFiles,
    agentFiles,
    warnings,
  };
}
