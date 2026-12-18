import { createHash } from 'node:crypto';
import { simpleParser } from 'mailparser';
import type {
  CompiledRule,
  EmailSanitizeResult,
  Finding,
} from '../types.js';
import { wrapUntrustedContent } from './envelope.js';
import { sanitizeHtml } from './sanitize-html.js';
import { sanitizeText } from './sanitize-text.js';
import { sanitizeForDisplay } from './text-utils.js';

export interface SanitizeEmailOptions {
  rules: CompiledRule[];
  filePath?: string;
}

function addressText(value: unknown): string | undefined {
  if (!value) return undefined;
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    const parts = value
      .map((entry) =>
        entry && typeof entry === 'object' && 'text' in entry
          ? String((entry as { text?: unknown }).text ?? '')
          : '',
      )
      .filter(Boolean);
    return parts.join(', ') || undefined;
  }
  if (typeof value === 'object' && 'text' in (value as Record<string, unknown>)) {
    const text = (value as { text?: unknown }).text;
    return typeof text === 'string' ? text : undefined;
  }
  return undefined;
}

function annotateHeaderFindings(
  findings: Finding[],
  header: string,
): Finding[] {
  return findings.map((finding) => {
    const clone: Finding = { ...finding };
    delete clone.line;
    delete clone.column;
    clone.metadata = { ...(clone.metadata ?? {}), header };
    return clone;
  });
}

function sanitizeHeaderValue(
  value: string | undefined,
  header: string,
  options: SanitizeEmailOptions,
): { value: string; findings: Finding[] } {
  if (!value) return { value: '', findings: [] };
  const sanitized = sanitizeText(value, {
    target: 'email',
    rules: options.rules,
    filePath: options.filePath,
    sanitizeHtmlComments: false,
  });
  return {
    value: sanitized.text.trim(),
    findings: annotateHeaderFindings(sanitized.findings, header),
  };
}

export async function sanitizeEmail(
  raw: string,
  options: SanitizeEmailOptions,
): Promise<EmailSanitizeResult> {
  const parsed = await simpleParser(raw, {
    skipHtmlToText: true,
    skipTextToHtml: true,
  });
  const findings: Finding[] = [];

  const subject = sanitizeHeaderValue(parsed.subject, 'subject', options);
  const from = sanitizeHeaderValue(addressText(parsed.from), 'from', options);
  const to = sanitizeHeaderValue(addressText(parsed.to), 'to', options);
  const date = parsed.date ? parsed.date.toISOString() : undefined;
  findings.push(...subject.findings, ...from.findings, ...to.findings);

  let htmlText = '';
  const htmlFindings: Finding[] = [];
  if (typeof parsed.html === 'string' && parsed.html.trim()) {
    const sanitizedHtml = sanitizeHtml(parsed.html, {
      target: 'email',
      rules: options.rules,
      filePath: options.filePath,
    });
    htmlText = sanitizedHtml.text;
    htmlFindings.push(...sanitizedHtml.findings);
    findings.push(...htmlFindings);
  }

  let plainText = '';
  const textFindings: Finding[] = [];
  if (typeof parsed.text === 'string' && parsed.text.trim()) {
    const sanitizedPlain = sanitizeText(parsed.text, {
      target: 'email',
      rules: options.rules,
      filePath: options.filePath,
      sanitizeHtmlComments: true,
    });
    plainText = sanitizedPlain.text;
    textFindings.push(...sanitizedPlain.findings);
    findings.push(...textFindings);
  }

  const attachments = (parsed.attachments ?? []).map((attachment) => ({
    filename: sanitizeForDisplay(attachment.filename ?? 'attachment', 120),
    contentType: attachment.contentType,
    size: attachment.size,
  }));

  const bodyText =
    htmlText.trim().length > 0
      ? htmlText
      : plainText.trim().length > 0
        ? plainText
        : '';

  return {
    text: bodyText,
    findings,
    subject: subject.value || undefined,
    from: from.value || undefined,
    to: to.value || undefined,
    date,
    attachments,
    partFindings: {
      html: htmlFindings,
      text: textFindings,
      headers: [...subject.findings, ...from.findings, ...to.findings],
    },
  };
}

export function buildEmailUntrustedContent(
  result: EmailSanitizeResult,
  provenance: string,
  rawSha256: string,
): string {
  const headerLines: string[] = [];
  if (result.from) headerLines.push(`From: ${result.from}`);
  if (result.to) headerLines.push(`To: ${result.to}`);
  if (result.subject) headerLines.push(`Subject: ${result.subject}`);
  if (result.date) headerLines.push(`Date: ${result.date}`);
  if (result.attachments.length > 0) {
    const attachmentNames = result.attachments
      .map((attachment) => attachment.filename)
      .join(', ');
    headerLines.push(
      `Attachments omitted (${result.attachments.length}): ${attachmentNames}`,
    );
  }
  const content = [...headerLines, '', result.text].join('\n').trim();
  return wrapUntrustedContent({
    kind: 'email',
    content,
    provenance,
    sha256: rawSha256,
  });
}

export function emailRawSha256(raw: string): string {
  return createHash('sha256').update(raw).digest('hex');
}
