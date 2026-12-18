import type { Finding, SanitizeResult, Severity } from '../types.js';
import { lineColumnAt, sanitizeForDisplay } from './text-utils.js';

interface InvisibleEntry {
  name: string;
  severity: Severity;
}

function codePointHex(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

const INVISIBLE_CHARS: Record<number, InvisibleEntry> = {
  0x200b: { name: 'ZERO WIDTH SPACE', severity: 'high' },
  0x200c: { name: 'ZERO WIDTH NON-JOINER', severity: 'medium' },
  0x200d: { name: 'ZERO WIDTH JOINER', severity: 'medium' },
  0x200e: { name: 'LEFT-TO-RIGHT MARK', severity: 'high' },
  0x200f: { name: 'RIGHT-TO-LEFT MARK', severity: 'high' },
  0x202a: { name: 'LEFT-TO-RIGHT EMBEDDING', severity: 'high' },
  0x202b: { name: 'RIGHT-TO-LEFT EMBEDDING', severity: 'high' },
  0x202c: { name: 'POP DIRECTIONAL FORMATTING', severity: 'high' },
  0x202d: { name: 'LEFT-TO-RIGHT OVERRIDE', severity: 'high' },
  0x202e: { name: 'RIGHT-TO-LEFT OVERRIDE', severity: 'high' },
  0x2060: { name: 'WORD JOINER', severity: 'high' },
  0x2066: { name: 'LEFT-TO-RIGHT ISOLATE', severity: 'high' },
  0x2067: { name: 'RIGHT-TO-LEFT ISOLATE', severity: 'high' },
  0x2068: { name: 'FIRST STRONG ISOLATE', severity: 'high' },
  0x2069: { name: 'POP DIRECTIONAL ISOLATE', severity: 'high' },
  0x061c: { name: 'ARABIC LETTER MARK', severity: 'high' },
  0x034f: { name: 'COMBINING GRAPHEME JOINER', severity: 'medium' },
  0x180e: { name: 'MONGOLIAN VOWEL SEPARATOR', severity: 'medium' },
  0x3164: { name: 'HANGUL FILLER', severity: 'medium' },
  0xffa0: { name: 'HALFWIDTH HANGUL FILLER', severity: 'medium' },
  0xfeff: { name: 'ZERO WIDTH NO-BREAK SPACE / BOM', severity: 'high' },
};

function isInvisible(cp: number): InvisibleEntry | undefined {
  if (cp >= 0xe0000 && cp <= 0xe007f) {
    return { name: 'UNICODE TAG CHARACTER', severity: 'high' };
  }
  return INVISIBLE_CHARS[cp];
}

export function hiddenUnicodeCount(text: string): number {
  let count = 0;
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    if (cp === undefined) break;
    const entry = isInvisible(cp);
    const isFileBom = cp === 0xfeff && i === 0;
    if (entry && !isFileBom) count += 1;
    i += cp > 0xffff ? 2 : 1;
  }
  return count;
}

interface Occurrence {
  cp: number;
  index: number;
  name: string;
  severity: Severity;
}

function buildEvidence(text: string, firstIndex: number): string {
  const start = Math.max(0, firstIndex - 30);
  const end = Math.min(text.length, firstIndex + 60);
  let snippet = '';
  const slice = text.slice(start, end);
  for (let i = 0; i < slice.length; ) {
    const cp = slice.codePointAt(i);
    if (cp === undefined) break;
    const entry = isInvisible(cp);
    if (entry) {
      snippet += `[${codePointHex(cp)}]`;
    } else {
      snippet += String.fromCodePoint(cp);
    }
    i += cp > 0xffff ? 2 : 1;
  }
  return sanitizeForDisplay(snippet, 180);
}

export interface SanitizeUnicodeOptions {
  preserveLeadingBom?: boolean;
}

export function stripHiddenUnicode(
  text: string,
  options: SanitizeUnicodeOptions = {},
): SanitizeResult {
  let cleaned = '';
  const occurrences = new Map<string, Occurrence & { count: number }>();

  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    if (cp === undefined) break;
    const char = String.fromCodePoint(cp);
    const entry = isInvisible(cp);
    const isLeadingBom = cp === 0xfeff && i === 0;
    if (entry && !isLeadingBom) {
      const key = `${cp}:${entry.name}`;
      const existing = occurrences.get(key);
      if (existing) {
        existing.count += 1;
      } else {
        occurrences.set(key, {
          cp,
          index: i,
          name: entry.name,
          severity: entry.severity,
          count: 1,
        });
      }
      // Drop invisible formatting characters from sanitized output.
    } else if (!isLeadingBom || options.preserveLeadingBom) {
      cleaned += char;
    }
    i += char.length;
  }

  const findings: Finding[] = [];
  for (const occurrence of occurrences.values()) {
    const { line, column } = lineColumnAt(text, occurrence.index);
    const hex = codePointHex(occurrence.cp);
    findings.push({
      ruleId: 'AIR-HIDDEN-UNICODE',
      severity: occurrence.severity,
      title: `Hidden Unicode character: ${occurrence.name} (${hex})`,
      message: `Removed ${occurrence.count} invisible character(s) ${hex} (${occurrence.name}) that can hide or smuggle instructions.`,
      category: 'hidden-content',
      line,
      column,
      evidence: buildEvidence(text, occurrence.index),
      remediation:
        'Strip invisible Unicode formatting characters from untrusted content before passing it to models or tools.',
      metadata: {
        codepoint: hex,
        count: occurrence.count,
        name: occurrence.name,
      },
    });
  }

  return { text: cleaned, findings };
}
