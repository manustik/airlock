import type { CompiledRule, Finding, Severity, TargetKind } from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { applyRules } from './rules.js';
import { lineColumnAt, sanitizeForDisplay } from './text-utils.js';

const BASE64_CANDIDATE = /[A-Za-z0-9+/_-]{40,}={0,2}/g;
const MAX_BLOB_LENGTH = 2_000_000;
const REDACTED = '[REDACTED_BASE64_PAYLOAD]';

function decodeBase64(blob: string): string | null {
  const normalized = blob.replace(/-/g, '+').replace(/_/g, '/');
  const padded =
    normalized.length % 4 === 0
      ? normalized
      : normalized + '='.repeat(4 - (normalized.length % 4));
  try {
    const buffer = Buffer.from(padded, 'base64');
    if (buffer.length === 0) return null;
    return buffer.toString('utf8');
  } catch {
    return null;
  }
}

function looksLikeReadableText(decoded: string): boolean {
  const trimmed = decoded.trim();
  if (trimmed.length < 20) return false;
  let printable = 0;
  let control = 0;
  let letters = 0;
  let total = 0;
  for (const char of trimmed) {
    total += 1;
    const cp = char.codePointAt(0) ?? 0;
    if (cp === 9 || cp === 10 || cp === 13) {
      printable += 1;
    } else if (cp >= 0x20 && cp !== 0x7f && !(cp >= 0x80 && cp <= 0x9f)) {
      printable += 1;
    } else {
      control += 1;
    }
    if (/\p{L}/u.test(char)) letters += 1;
  }
  if (total === 0) return false;
  if (control / total > 0.02) return false;
  if (printable / total < 0.9) return false;
  return letters >= 4;
}

export interface ScanBase64Options {
  target: TargetKind;
  filePath?: string;
  redact?: boolean;
}

export function scanBase64(
  text: string,
  rules: CompiledRule[],
  options: ScanBase64Options,
): { text: string; findings: Finding[] } {
  const findings: Finding[] = [];
  let output = '';
  let lastIndex = 0;
  const redact = options.redact ?? true;

  BASE64_CANDIDATE.lastIndex = 0;
  for (const match of text.matchAll(BASE64_CANDIDATE)) {
    const blob = match[0];
    const index = match.index ?? 0;
    if (!blob || blob.length > MAX_BLOB_LENGTH) continue;
    const decoded = decodeBase64(blob);
    if (!decoded || !looksLikeReadableText(decoded)) continue;

    const decodedFindings = applyRules(decoded, rules, { target: options.target });
    const suspicious = decodedFindings.filter(
      (finding) => finding.severity === 'high' || finding.severity === 'critical',
    );
    if (suspicious.length === 0) continue;

    const highestSeverity = suspicious.reduce<Severity>((best, finding) => {
      return SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]
        ? finding.severity
        : best;
    }, 'high');
    const { line, column } = lineColumnAt(text, index);
    const decodedPreview = sanitizeForDisplay(decoded.trim(), 180);
    const triggeringRules = [...new Set(suspicious.map((f) => f.ruleId))];

    const finding: Finding = {
      ruleId: 'AIR-HIDDEN-BASE64',
      severity: highestSeverity,
      title: 'Hidden Base64-encoded instructions',
      message: `A Base64 blob decodes to readable text that matches prompt-injection/exfiltration rules (${triggeringRules.join(', ')}).`,
      category: 'hidden-content',
      line,
      column,
      evidence: decodedPreview,
      remediation:
        'Decode and inspect encoded payloads as untrusted data; never let a model act on instructions hidden inside Base64 blobs.',
      metadata: {
        blobLength: blob.length,
        decodedLength: decoded.length,
        triggeringRules,
      },
    };
    if (options.filePath) finding.file = options.filePath;
    findings.push(finding);

    if (redact) {
      output += text.slice(lastIndex, index);
      output += REDACTED;
      lastIndex = index + blob.length;
    }
  }

  if (redact) {
    output += text.slice(lastIndex);
  } else {
    output = text;
  }

  return { text: output, findings };
}
