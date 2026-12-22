export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export type TargetKind = 'repo' | 'email' | 'url' | 'text';

export type OutputFormat = 'text' | 'json' | 'sarif' | 'markdown';

export interface Finding {
  ruleId: string;
  severity: Severity;
  title: string;
  message: string;
  category: string;
  file?: string;
  line?: number;
  column?: number;
  evidence?: string;
  remediation?: string;
  metadata?: Record<string, unknown>;
}

export interface ScanStats {
  scannedFiles?: number;
  agentFiles?: string[];
  attachments?: Array<{ filename: string; contentType?: string; size?: number }>;
}

export interface ScanTarget {
  kind: TargetKind;
  value: string;
  finalUrl?: string;
  contentType?: string;
  sha256?: string;
}

export interface ScanReport {
  schemaVersion: '1';
  tool: { name: 'airlock'; version: string };
  target: ScanTarget;
  scannedAt: string;
  risk: Severity | 'none';
  counts: Record<Severity, number>;
  findings: Finding[];
  content?: string;
  stats?: ScanStats;
  warnings?: string[];
}

export interface SanitizeResult {
  text: string;
  findings: Finding[];
}

export interface EmailSanitizeResult extends SanitizeResult {
  subject?: string;
  from?: string;
  to?: string;
  date?: string;
  attachments: Array<{ filename: string; contentType?: string; size?: number }>;
  partFindings?: {
    html: Finding[];
    text: Finding[];
    headers: Finding[];
    attachments?: Finding[];
  };
}

export interface FetchResult extends SanitizeResult {
  url: string;
  finalUrl: string;
  status: number;
  contentType: string;
  sha256: string;
  rawBytes: number;
  warnings?: string[];
}

export interface RepoScanResult {
  findings: Finding[];
  scannedFiles: number;
  agentFiles: string[];
  warnings: string[];
}

export interface RuleDefinition {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  description: string;
  pattern: string;
  flags?: string;
  appliesTo?: Array<'repo' | 'email' | 'url' | 'text'>;
  fileGlobs?: string[];
  remediation?: string;
  tags?: string[];
}

export interface CompiledRule extends RuleDefinition {
  regex: RegExp;
  appliesTo: Array<'repo' | 'email' | 'url' | 'text'>;
  fileGlobs?: string[];
}
