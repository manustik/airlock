import type {
  CompiledRule,
  Finding,
  SanitizeResult,
  Severity,
  TargetKind,
} from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { scanBase64 } from './base64.js';
import { extractHtmlComments, stripRanges } from './comments.js';
import { scanEncodedPayloads } from './encodings.js';
import { applyRules, findRedactionSpans, redactSpans } from './rules.js';
import { lineColumnAt, sanitizeForDisplay } from './text-utils.js';
import { stripHiddenUnicode } from './unicode.js';

export interface SanitizeTextOptions {
  target: TargetKind;
  rules: CompiledRule[];
  filePath?: string;
  /** Strip HTML comments from plain text/Markdown (default: true). */
  sanitizeHtmlComments?: boolean;
}

function highestSeverity(findings: Finding[]): Severity {
  return findings.reduce<Severity>((best, finding) => {
    return SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]
      ? finding.severity
      : best;
  }, 'info');
}

function shiftFindingLines(findings: Finding[], lineOffset: number): Finding[] {
  if (lineOffset === 0) return findings;
  return findings.map((finding) =>
    finding.line !== undefined
      ? { ...finding, line: finding.line + lineOffset }
      : finding,
  );
}

export function sanitizeText(
  input: string,
  options: SanitizeTextOptions,
): SanitizeResult {
  const findings: Finding[] = [];
  let text = input;

  if (options.sanitizeHtmlComments ?? true) {
    const comments = extractHtmlComments(text);
    if (comments.length > 0) {
      const ranges: Array<{ start: number; end: number }> = [];
      for (const comment of comments) {
        ranges.push({ start: comment.start, end: comment.end });
        if (!comment.content.trim()) continue;
        const analysis = sanitizeText(comment.content, {
          ...options,
          sanitizeHtmlComments: true,
        });
        if (analysis.findings.length === 0) continue;
        const { line, column } = lineColumnAt(text, comment.start);
        const severity = highestSeverity(analysis.findings);
        const commentFinding: Finding = {
          ruleId: 'AIR-HIDDEN-HTML-COMMENT',
          severity: severity === 'critical' ? 'critical' : severity === 'high' ? 'high' : 'medium',
          title: 'Hidden HTML comment with suspicious content',
          message:
            'An HTML comment is invisible to human readers but remains in the source read by AI agents. It contains instruction-like or exfiltration-like content.',
          category: 'hidden-content',
          line,
          column,
          evidence: sanitizeForDisplay(comment.content.trim(), 180),
          remediation:
            'Strip HTML comments from untrusted content before passing it to a model, and treat comment text as data only.',
        };
        if (options.filePath) commentFinding.file = options.filePath;
        findings.push(commentFinding);
        findings.push(
          ...shiftFindingLines(analysis.findings, line - 1).map((finding) =>
            options.filePath && !finding.file
              ? { ...finding, file: options.filePath }
              : finding,
          ),
        );
      }
      text = stripRanges(text, ranges);
    }
  }

  const unicodeResult = stripHiddenUnicode(text);
  text = unicodeResult.text;
  findings.push(
    ...unicodeResult.findings.map((finding) =>
      options.filePath && !finding.file
        ? { ...finding, file: options.filePath }
        : finding,
    ),
  );

  const encodedResult = scanEncodedPayloads(text, options.rules, {
    target: options.target,
    filePath: options.filePath,
    redact: true,
  });
  text = encodedResult.text;
  findings.push(...encodedResult.findings);

  const base64Result = scanBase64(text, options.rules, {
    target: options.target,
    filePath: options.filePath,
    redact: true,
  });
  text = base64Result.text;
  findings.push(...base64Result.findings);

  const ruleFindings = applyRules(text, options.rules, {
    target: options.target,
    filePath: options.filePath,
  });
  findings.push(...ruleFindings);

  const redactionSpans = findRedactionSpans(text, options.rules, {
    target: options.target,
    filePath: options.filePath,
  });
  text = redactSpans(text, redactionSpans);

  return { text, findings };
}

/**
 * Inspect text for suspicious content without stripping HTML comments
 * recursively. Useful for hidden DOM nodes, attributes, and headers.
 */
export function analyzeTextForSuspicion(
  text: string,
  options: Omit<SanitizeTextOptions, 'sanitizeHtmlComments'> & {
    sanitizeHtmlComments?: boolean;
  },
): SanitizeResult {
  return sanitizeText(text, {
    ...options,
    sanitizeHtmlComments: options.sanitizeHtmlComments ?? false,
  });
}
