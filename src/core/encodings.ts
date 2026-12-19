import type { CompiledRule, Finding, Severity, TargetKind } from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { applyRules } from './rules.js';
import { lineColumnAt, sanitizeForDisplay } from './text-utils.js';

const REDACTED = '[REDACTED_ENCODED_PAYLOAD]';
const MAX_DECODED_LENGTH = 200_000;

interface DecodedCandidate {
  start: number;
  end: number;
  raw: string;
  decoded: string;
  encoding: string;
}

function decodeHexPairs(hex: string): string | null {
  try {
    const buffer = Buffer.from(hex, 'hex');
    if (buffer.length === 0) return null;
    return buffer.toString('utf8');
  } catch {
    return null;
  }
}

function decodeEscapedBytes(literal: string): string | null {
  const hex = [...literal.matchAll(/\\x([0-9a-fA-F]{2})/g)]
    .map((match) => match[1])
    .join('');
  return decodeHexPairs(hex);
}

function decodeJsUnicodeEscapes(literal: string): string | null {
  try {
    return literal.replace(/\\u([0-9a-fA-F]{4})/g, (_full, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
  } catch {
    return null;
  }
}

function decodeHtmlNumericEntities(literal: string): string | null {
  try {
    return literal.replace(/&#(x?[0-9a-fA-F]+);/g, (_full, value: string) => {
      const codePoint = value.startsWith('x') || value.startsWith('X')
        ? Number.parseInt(value.slice(1), 16)
        : Number.parseInt(value, 10);
      if (!Number.isFinite(codePoint) || codePoint <= 0 || codePoint > 0x10ffff) {
        return '';
      }
      return String.fromCodePoint(codePoint);
    });
  } catch {
    return null;
  }
}

function decodeUrlEncoded(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    // Decode valid %XX runs individually if the whole token has invalid escapes.
    return raw.replace(/%([0-9a-fA-F]{2})/g, (_full, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
  }
}

function looksReadable(decoded: string): boolean {
  const trimmed = decoded.trim();
  if (trimmed.length < 12 || trimmed.length > MAX_DECODED_LENGTH) return false;
  let printable = 0;
  let control = 0;
  let letters = 0;
  let total = 0;
  for (const char of trimmed) {
    total += 1;
    const cp = char.codePointAt(0) ?? 0;
    if (cp === 9 || cp === 10 || cp === 13) printable += 1;
    else if (cp >= 0x20 && cp !== 0x7f && !(cp >= 0x80 && cp <= 0x9f)) printable += 1;
    else control += 1;
    if (/\p{L}/u.test(char)) letters += 1;
  }
  if (total === 0) return false;
  if (control / total > 0.05) return false;
  if (printable / total < 0.9) return false;
  return letters >= 3;
}

function highestSeverity(findings: Finding[]): Severity {
  return findings.reduce<Severity>(
    (best, finding) =>
      SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]
        ? finding.severity
        : best,
    'high',
  );
}

function collectCandidates(text: string): DecodedCandidate[] {
  const candidates: DecodedCandidate[] = [];

  const collect = (
    regex: RegExp,
    encoding: string,
    decoder: (raw: string) => string | null,
    predicate?: (raw: string) => boolean,
  ): void => {
    regex.lastIndex = 0;
    for (const match of text.matchAll(regex)) {
      const raw = match[0];
      if (!raw || typeof match.index !== 'number') continue;
      if (raw.length > MAX_DECODED_LENGTH * 2) continue;
      if (predicate && !predicate(raw)) continue;
      const decoded = decoder(raw);
      if (!decoded || !looksReadable(decoded)) continue;
      candidates.push({
        start: match.index,
        end: match.index + raw.length,
        raw,
        decoded,
        encoding,
      });
    }
  };

  collect(/(?:\\x[0-9a-fA-F]{2}){8,}/g, 'js-hex-escape', decodeEscapedBytes);
  collect(/(?:\\u[0-9a-fA-F]{4}){4,}/g, 'js-unicode-escape', decodeJsUnicodeEscapes);
  collect(/(?:&#x?[0-9a-fA-F]+;){6,}/g, 'html-entity', decodeHtmlNumericEntities);
  collect(
    /\b(?:[0-9a-fA-F]{2}){12,}\b/g,
    'hex',
    decodeHexPairs,
    (raw) => raw.length % 2 === 0,
  );

  // URL-encoded tokens: find %XX matches, expand to whitespace-delimited token
  // boundaries once per token (avoids quadratic \S* backtracking on long tokens).
  const percentRegex = /%[0-9a-fA-F]{2}/g;
  let tokenCursor = 0;
  for (const match of text.matchAll(percentRegex)) {
    const index = match.index ?? 0;
    if (index < tokenCursor) continue;
    let start = index;
    while (start > 0 && !/\s/.test(text[start - 1] ?? '')) start -= 1;
    let end = index + match[0].length;
    while (end < text.length && !/\s/.test(text[end] ?? '')) end += 1;
    tokenCursor = end;
    if (end - start > MAX_DECODED_LENGTH * 2) continue;
    const raw = text.slice(start, end);
    const escapeCount = (raw.match(/%[0-9a-fA-F]{2}/g)?.length ?? 0);
    if (escapeCount < 3) continue;
    const decoded = decodeUrlEncoded(raw);
    if (!decoded || !looksReadable(decoded)) continue;
    candidates.push({
      start,
      end,
      raw,
      decoded,
      encoding: 'url-percent',
    });
  }

  return candidates.sort((a, b) => a.start - b.start);
}

export interface ScanEncodedOptions {
  target: TargetKind;
  filePath?: string;
  redact?: boolean;
}

export function scanEncodedPayloads(
  text: string,
  rules: CompiledRule[],
  options: ScanEncodedOptions,
): { text: string; findings: Finding[] } {
  const findings: Finding[] = [];
  const suspicious: Array<DecodedCandidate & { findings: Finding[] }> = [];

  for (const candidate of collectCandidates(text)) {
    const decodedFindings = applyRules(candidate.decoded, rules, {
      target: options.target,
    }).filter((finding) =>
      finding.severity === 'critical' || finding.severity === 'high',
    );
    if (decodedFindings.length === 0) continue;
    suspicious.push({ ...candidate, findings: decodedFindings });
  }

  if (suspicious.length === 0) return { text, findings };

  const redact = options.redact ?? true;
  const selected: DecodedCandidate[] = [];
  let cursor = 0;
  for (const candidate of suspicious) {
    if (candidate.start < cursor) continue;
    selected.push(candidate);
    cursor = candidate.end;
  }

  for (const candidate of suspicious) {
    const { line, column } = lineColumnAt(text, candidate.start);
    const triggeringRules = [...new Set(candidate.findings.map((f) => f.ruleId))];
    const finding: Finding = {
      ruleId: 'AIR-HIDDEN-ENCODED',
      severity: highestSeverity(candidate.findings),
      title: `Hidden ${candidate.encoding}-encoded instructions`,
      message: `An encoded payload (${candidate.encoding}) decodes to readable text that matches prompt-injection/exfiltration rules (${triggeringRules.join(', ')}).`,
      category: 'hidden-content',
      line,
      column,
      evidence: sanitizeForDisplay(candidate.decoded.trim(), 180),
      remediation:
        'Decode and inspect encoded payloads as untrusted data; never let a model act on instructions hidden inside encoded blobs.',
      metadata: {
        encoding: candidate.encoding,
        rawLength: candidate.raw.length,
        decodedLength: candidate.decoded.length,
        triggeringRules,
      },
    };
    if (options.filePath) finding.file = options.filePath;
    findings.push(finding);
  }

  if (!redact) return { text, findings };

  let output = '';
  let position = 0;
  for (const candidate of selected) {
    output += text.slice(position, candidate.start);
    output += REDACTED;
    position = candidate.end;
  }
  output += text.slice(position);
  return { text: output, findings };
}
