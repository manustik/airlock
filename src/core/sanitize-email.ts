import { createHash } from 'node:crypto';
import { simpleParser } from 'mailparser';
import { SEVERITY_ORDER, type Severity } from '../types.js';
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
  /** Maximum bytes of a text-like attachment to scan in memory. */
  maxAttachmentScanBytes?: number;
}

const DEFAULT_MAX_ATTACHMENT_SCAN_BYTES = 2_000_000;

interface AttachmentRisk {
  kind: string;
  description: string;
  severity: Severity;
  extensions: string[];
  mimePatterns: RegExp[];
}

const ATTACHMENT_RISKS: AttachmentRisk[] = [
  {
    kind: 'executable-script',
    description: 'executable, script or installer attachment',
    severity: 'high',
    extensions: [
      'exe',
      'com',
      'scr',
      'pif',
      'cpl',
      'bat',
      'cmd',
      'ps1',
      'psm1',
      'vbs',
      'vbe',
      'js',
      'jse',
      'wsf',
      'wsh',
      'hta',
      'jar',
      'msi',
      'msp',
      'lnk',
      'reg',
      'dll',
      'sys',
      'app',
      'dmg',
      'pkg',
      'deb',
      'rpm',
      'apk',
      'sh',
      'bash',
      'zsh',
      'py',
      'pl',
      'rb',
      'php',
      'iso',
      'img',
      'vhdx',
    ],
    mimePatterns: [
      /x-msdownload|x-msdos-program|x-executable|x-sh|x-bat|x-msi|x-installer|x-java-archive|java-archive|javascript|ecmascript|x-shockwave-flash|vnd\.microsoft\.portable-executable|powershell/i,
    ],
  },
  {
    kind: 'macro-enabled-office',
    description: 'macro-enabled Office document',
    severity: 'high',
    extensions: ['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm', 'xlam', 'ppam', 'docb'],
    mimePatterns: [/macroenabled/i],
  },
  {
    kind: 'active-web-content',
    description: 'HTML/SVG attachment that can render active or hidden content',
    severity: 'medium',
    extensions: ['html', 'htm', 'xhtml', 'svg', 'mht', 'mhtml'],
    mimePatterns: [/^text\/html$|^application\/xhtml\+xml$|^image\/svg\+xml$|^multipart\/related$/i],
  },
  {
    kind: 'legacy-office',
    description: 'legacy binary Office attachment that may contain macros',
    severity: 'medium',
    extensions: ['doc', 'xls', 'ppt', 'dot', 'xlt', 'pot'],
    mimePatterns: [/^application\/(?:msword|vnd\.ms-excel|vnd\.ms-powerpoint)/i],
  },
  {
    kind: 'archive',
    description: 'archive attachment that may hide files and is not deeply scanned',
    severity: 'medium',
    extensions: ['zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'cab', 'arj', 'lzh'],
    mimePatterns: [
      /^application\/(?:zip|x-zip-compressed|x-rar-compressed|x-7z-compressed|x-tar|gzip|x-gzip|x-bzip2|x-xz|x-compress|cab)$/i,
    ],
  },
];

const TEXT_ATTACHMENT_EXTENSIONS = new Set([
  'txt',
  'text',
  'md',
  'markdown',
  'csv',
  'tsv',
  'json',
  'jsonc',
  'yaml',
  'yml',
  'xml',
  'log',
  'ini',
  'cfg',
  'conf',
  'html',
  'htm',
  'xhtml',
  'svg',
  'mht',
  'mhtml',
  'eml',
  'ics',
  'vcf',
]);

const HTML_ATTACHMENT_EXTENSIONS = new Set(['html', 'htm', 'xhtml', 'svg', 'mht', 'mhtml']);

const TEXT_ATTACHMENT_MIME =
  /^(?:text\/(?:plain|csv|markdown|xml|html)|application\/(?:json|xml|x-yaml|yaml|xhtml\+xml))$/i;

function attachmentExtension(filename: string): string | null {
  const match = /\.([a-z0-9]{1,12})$/i.exec(filename.trim());
  return match?.[1]?.toLowerCase() ?? null;
}

function normalizeMime(contentType: string | undefined): string {
  return (contentType ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
}

function isTextAttachment(extension: string | null, mime: string): boolean {
  if (extension && TEXT_ATTACHMENT_EXTENSIONS.has(extension)) return true;
  return mime.length > 0 && TEXT_ATTACHMENT_MIME.test(mime);
}

function isHtmlAttachment(extension: string | null, mime: string): boolean {
  if (extension && HTML_ATTACHMENT_EXTENSIONS.has(extension)) return true;
  return /^(?:text\/html|application\/xhtml\+xml|image\/svg\+xml|multipart\/related)$/i.test(mime);
}

const EXTENSION_CONTENT_GROUPS: Record<string, string> = {
  exe: "executable",
  com: "executable",
  scr: "executable",
  pif: "executable",
  cpl: "executable",
  bat: "executable",
  cmd: "executable",
  ps1: "executable",
  psm1: "executable",
  vbs: "executable",
  vbe: "executable",
  js: "executable",
  jse: "executable",
  msi: "executable",
  msp: "executable",
  dll: "executable",
  lnk: "executable",
  reg: "executable",
  hta: "executable",
  wsf: "executable",
  wsh: "executable",
  jar: "executable",
  sh: "executable",
  bash: "executable",
  zsh: "executable",
  py: "executable",
  pl: "executable",
  rb: "executable",
  php: "executable",
  apk: "executable",
  appimage: "executable",
  elf: "executable",
  doc: "document",
  docx: "document",
  docm: "document",
  dot: "document",
  dotx: "document",
  dotm: "document",
  rtf: "document",
  odt: "document",
  pages: "document",
  xls: "spreadsheet",
  xlsx: "spreadsheet",
  xlsm: "spreadsheet",
  xlsb: "spreadsheet",
  xlt: "spreadsheet",
  xltx: "spreadsheet",
  xltm: "spreadsheet",
  csv: "spreadsheet",
  tsv: "spreadsheet",
  ods: "spreadsheet",
  numbers: "spreadsheet",
  ppt: "presentation",
  pptx: "presentation",
  pptm: "presentation",
  pot: "presentation",
  potx: "presentation",
  potm: "presentation",
  pps: "presentation",
  ppsx: "presentation",
  ppsm: "presentation",
  odp: "presentation",
  key: "presentation",
  zip: "archive",
  rar: "archive",
  "7z": "archive",
  tar: "archive",
  gz: "archive",
  tgz: "archive",
  bz2: "archive",
  xz: "archive",
  cab: "archive",
  arj: "archive",
  lzh: "archive",
  html: "html",
  htm: "html",
  xhtml: "html",
  mht: "html",
  mhtml: "html",
  svg: "svg",
  png: "image",
  jpg: "image",
  jpeg: "image",
  gif: "image",
  webp: "image",
  bmp: "image",
  tif: "image",
  tiff: "image",
  ico: "image",
  avif: "image",
  heic: "image",
  pdf: "pdf",
  txt: "text",
  text: "text",
  md: "text",
  markdown: "text",
  log: "text",
  rst: "text",
  json: "json",
  jsonl: "json",
  ndjson: "json",
  xml: "xml",
  xsl: "xml",
  xslt: "xml",
  rss: "xml",
  atom: "xml",
  eml: "email",
};

function extensionContentGroup(extension: string | null): string | null {
  return extension ? EXTENSION_CONTENT_GROUPS[extension] ?? null : null;
}

function mimeContentGroup(mime: string): string | null {
  if (!mime) return null;
  if (mime === "text/html" || mime === "application/xhtml+xml") return "html";
  if (mime === "image/svg+xml") return "svg";
  if (mime.startsWith("image/")) return "image";
  if (mime === "application/pdf") return "pdf";
  if (mime === "application/json" || mime.endsWith("+json")) return "json";
  if (mime === "text/csv") return "spreadsheet";
  if (mime === "text/plain" || mime === "text/markdown") return "text";
  if (mime.endsWith("/xml") || mime.endsWith("+xml")) return "xml";
  if (/zip|rar|7z|tar|gzip|bzip2|xz|compress|cab/i.test(mime)) return "archive";
  if (/macroenabled/i.test(mime)) {
    if (/word/i.test(mime)) return "document";
    if (/excel|sheet/i.test(mime)) return "spreadsheet";
    if (/powerpoint|presentation|slide/i.test(mime)) return "presentation";
    return "office";
  }
  if (/msword|wordprocessingml/i.test(mime)) return "document";
  if (/ms-excel|spreadsheetml/i.test(mime)) return "spreadsheet";
  if (/ms-powerpoint|presentationml/i.test(mime)) return "presentation";
  if (
    /x-msdownload|x-msdos-program|x-executable|x-sh|x-bat|x-msi|x-installer|javascript|ecmascript|powershell|java-archive/i.test(
      mime,
    )
  ) {
    return "executable";
  }
  if (mime.startsWith("message/")) return "email";
  return null;
}

const HIGH_RISK_MISMATCH_GROUPS = new Set(["executable", "html", "svg"]);

function annotateAttachmentFinding(finding: Finding, attachment: string): Finding {
  return {
    ...finding,
    metadata: {
      ...(finding.metadata ?? {}),
      attachment,
    },
  };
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

  const attachmentFindings: Finding[] = [];
  const maxAttachmentScanBytes =
    options.maxAttachmentScanBytes ?? DEFAULT_MAX_ATTACHMENT_SCAN_BYTES;
  const attachments = (parsed.attachments ?? []).map((attachment) => {
    const rawFilename = attachment.filename ?? 'attachment';
    const filename = sanitizeForDisplay(rawFilename, 120);
    const contentType =
      typeof attachment.contentType === 'string' ? attachment.contentType : undefined;
    const size = typeof attachment.size === 'number' ? attachment.size : undefined;
    const extension = attachmentExtension(rawFilename);
    const mime = normalizeMime(contentType);
    const matchedRisks = ATTACHMENT_RISKS.filter(
      (risk) =>
        (extension !== null && risk.extensions.includes(extension)) ||
        (mime.length > 0 && risk.mimePatterns.some((pattern) => pattern.test(mime))),
    );
    const extensionGroup = extensionContentGroup(extension);
    const mimeGroup = mimeContentGroup(mime);
    if (
      extension !== null &&
      mime.length > 0 &&
      extensionGroup !== null &&
      mimeGroup !== null &&
      extensionGroup !== mimeGroup
    ) {
      const severity: Severity =
        HIGH_RISK_MISMATCH_GROUPS.has(extensionGroup) ||
        HIGH_RISK_MISMATCH_GROUPS.has(mimeGroup)
          ? 'high'
          : 'medium';
      attachmentFindings.push({
        ruleId: 'AIR-ATTACHMENT-003',
        severity,
        title: 'Attachment filename extension does not match content type',
        message: `Attachment "${filename}" has extension ".${extension}" (${extensionGroup}) but Content-Type "${contentType ?? mime}" (${mimeGroup}). Its filename and declared type disagree, so treat it as suspicious.`,
        category: 'email-attachment',
        evidence: `${filename} (${contentType ?? mime})`,
        remediation:
          'Treat attachments whose filename extension and declared Content-Type disagree as suspicious. Verify with the sender out of band and inspect only in an isolated environment if necessary.',
        metadata: {
          attachment: filename,
          extension,
          ...(contentType ? { contentType } : {}),
          mime,
          extensionGroup,
          mimeGroup,
        },
      });
    }

    const contentBuffer = Buffer.isBuffer(attachment.content)
      ? attachment.content
      : typeof attachment.content === 'string'
        ? Buffer.from(attachment.content)
        : null;
    const textLike = isTextAttachment(extension, mime);
    let contentScanned: boolean | undefined;

    if (textLike && contentBuffer && contentBuffer.length > 0) {
      if (contentBuffer.length > maxAttachmentScanBytes) {
        contentScanned = false;
        attachmentFindings.push({
          ruleId: 'AIR-ATTACHMENT-002',
          severity: 'low',
          title: 'Attachment content skipped (size limit)',
          message: `Attachment "${filename}" (${contentBuffer.length} bytes) exceeds the ${maxAttachmentScanBytes} byte attachment scan limit and was not content-scanned; its content is omitted from sanitized output.`,
          category: 'email-attachment',
          evidence: filename,
          remediation:
            'Inspect oversized attachments only in an isolated environment if the sender is verified out of band.',
          metadata: {
            attachment: filename,
            ...(contentType ? { contentType } : {}),
            size: contentBuffer.length,
            skipped: 'size-limit',
          },
        });
      } else {
        const text = contentBuffer.toString('utf8');
        const scanOptions = {
          target: 'email' as const,
          rules: options.rules,
          ...(options.filePath ? { filePath: options.filePath } : {}),
        };
        const scanned = isHtmlAttachment(extension, mime)
          ? sanitizeHtml(text, scanOptions)
          : sanitizeText(text, { ...scanOptions, sanitizeHtmlComments: true });
        contentScanned = true;
        for (const finding of scanned.findings) {
          attachmentFindings.push(annotateAttachmentFinding(finding, filename));
        }
      }
    } else if (textLike && contentBuffer && contentBuffer.length === 0) {
      contentScanned = true;
    }

    if (matchedRisks.length > 0) {
      const severity = matchedRisks.reduce<Severity>(
        (current, risk) =>
          SEVERITY_ORDER[risk.severity] > SEVERITY_ORDER[current] ? risk.severity : current,
        'info',
      );
      const descriptions = [...new Set(matchedRisks.map((risk) => risk.description))];
      attachmentFindings.push({
        ruleId: 'AIR-ATTACHMENT-001',
        severity,
        title: 'Risky email attachment type',
        message: `Attachment "${filename}" (${contentType ?? 'unknown content type'}${size !== undefined ? `, ${size} bytes` : ''}) is described as: ${descriptions.join('; ')}. Its content is omitted from sanitized output.`,
        category: 'email-attachment',
        evidence: `${filename}${contentType ? ` (${contentType})` : ''}`,
        remediation:
          'Do not open or execute attachments from untrusted email. Verify with the sender out of band and inspect the attachment only in an isolated environment when necessary.',
        metadata: {
          attachment: filename,
          ...(contentType ? { contentType } : {}),
          ...(size !== undefined ? { size } : {}),
          ...(extension ? { extension } : {}),
          riskKinds: matchedRisks.map((risk) => risk.kind),
          ...(contentScanned !== undefined ? { contentScanned } : {}),
        },
      });
    } else if (!textLike && contentBuffer && contentBuffer.length > 0) {
      contentScanned = false;
      attachmentFindings.push({
        ruleId: 'AIR-ATTACHMENT-002',
        severity: 'low',
        title: 'Attachment content not scanned',
        message: `Attachment "${filename}" (${contentType ?? 'unknown content type'}${size !== undefined ? `, ${size} bytes` : ''}) is not text-like, so its content was not scanned; it is omitted from sanitized output.`,
        category: 'email-attachment',
        evidence: `${filename}${contentType ? ` (${contentType})` : ''}`,
        remediation:
          'Open attachments from untrusted email only in an isolated environment after verifying the sender out of band.',
        metadata: {
          attachment: filename,
          ...(contentType ? { contentType } : {}),
          ...(size !== undefined ? { size } : {}),
          ...(extension ? { extension } : {}),
          contentScanned,
        },
      });
    }

    return {
      filename,
      contentType,
      size,
    };
  });
  findings.push(...attachmentFindings);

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
      attachments: attachmentFindings,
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
