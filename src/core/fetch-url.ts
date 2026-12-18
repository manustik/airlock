import { createHash } from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import ipaddr from 'ipaddr.js';
import type { CompiledRule, FetchResult, Finding } from '../types.js';
import { SEVERITY_ORDER, type Severity } from '../types.js';
import { wrapUntrustedContent } from './envelope.js';
import { sanitizeHtml } from './sanitize-html.js';
import { sanitizeText } from './sanitize-text.js';

export class UnsafeUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsafeUrlError';
  }
}

export class FetchContentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FetchContentError';
  }
}

export interface ValidateUrlOptions {
  /** Skip DNS resolution when only checking literal hostnames. Used by tests. */
  skipDns?: boolean;
}

function normalizeHostname(hostname: string): string {
  return hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
}

export function isPrivateOrReservedIp(address: string): boolean {
  const normalized = normalizeHostname(address).split('%')[0] ?? '';
  let parsed: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    parsed = ipaddr.process(normalized);
  } catch {
    return true;
  }
  const range = parsed.range();
  return range !== 'unicast';
}

export async function validatePublicHttpUrl(
  input: string,
  options: ValidateUrlOptions = {},
): Promise<{ url: URL; addresses: string[] }> {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new UnsafeUrlError(`Invalid URL: ${input}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new UnsafeUrlError(
      `Unsupported URL protocol "${url.protocol}". Only http:// and https:// are allowed.`,
    );
  }
  if (url.username || url.password) {
    throw new UnsafeUrlError('URLs with embedded credentials are not allowed.');
  }
  const hostname = normalizeHostname(url.hostname);
  if (!hostname) {
    throw new UnsafeUrlError('URL has an empty hostname.');
  }
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    throw new UnsafeUrlError(`Blocked local hostname: ${hostname}`);
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new UnsafeUrlError(`Blocked private or reserved IP address: ${hostname}`);
    }
    return { url, addresses: [hostname] };
  }

  if (options.skipDns) return { url, addresses: [] };

  let resolved: Array<{ address: string; family: number }>;
  try {
    resolved = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch (error) {
    throw new UnsafeUrlError(
      `Could not resolve hostname ${hostname}: ${(error as Error).message}`,
    );
  }
  if (resolved.length === 0) {
    throw new UnsafeUrlError(`Hostname ${hostname} did not resolve to any address.`);
  }
  for (const entry of resolved) {
    if (isPrivateOrReservedIp(entry.address)) {
      throw new UnsafeUrlError(
        `Blocked hostname ${hostname}: it resolves to private/reserved address ${entry.address}`,
      );
    }
  }
  return { url, addresses: resolved.map((entry) => entry.address) };
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function isSupportedContentType(contentType: string): boolean {
  const mime = contentType.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  if (!mime) return true;
  if (mime.startsWith('text/')) return true;
  return [
    'application/xhtml+xml',
    'application/xml',
    'application/xml-dtd',
    'application/json',
    'application/ld+json',
    'application/rss+xml',
    'application/atom+xml',
    'application/javascript',
    'application/x-javascript',
  ].includes(mime);
}

async function readResponseBytesLimited(
  response: Response,
  maxBytes: number,
): Promise<Buffer> {
  const contentLength = Number(response.headers.get('content-length') ?? '0');
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    throw new FetchContentError(
      `Response is too large (${contentLength} bytes > ${maxBytes} byte limit).`,
    );
  }
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new FetchContentError(
          `Response exceeded the ${maxBytes} byte limit.`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)));
}

export interface FetchUrlOptions {
  rules: CompiledRule[];
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  userAgent?: string;
}

export async function fetchUrlSanitized(
  input: string,
  options: FetchUrlOptions,
): Promise<FetchResult> {
  const timeoutMs = options.timeoutMs ?? 15_000;
  const maxBytes = options.maxBytes ?? 2_000_000;
  const maxRedirects = options.maxRedirects ?? 5;
  const userAgent =
    options.userAgent ?? 'Airlock/0.1 (+https://github.com/manustik/airlock)';

  let currentUrl = input;
  let response: Response | null = null;
  let finalUrl = input;

  for (let redirect = 0; redirect <= maxRedirects; redirect += 1) {
    const validated = await validatePublicHttpUrl(currentUrl);
    finalUrl = validated.url.toString();
    let nextResponse: Response;
    try {
      nextResponse = await fetch(validated.url, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'user-agent': userAgent,
          accept: 'text/html, text/markdown, text/plain;q=0.9, */*;q=0.1',
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      if (error instanceof UnsafeUrlError) throw error;
      throw new FetchContentError(
        `Failed to fetch ${finalUrl}: ${(error as Error).message}`,
      );
    }
    if (REDIRECT_STATUSES.has(nextResponse.status)) {
      const location = nextResponse.headers.get('location');
      await nextResponse.body?.cancel().catch(() => undefined);
      if (!location) {
        throw new FetchContentError(
          `Redirect response from ${finalUrl} did not include a Location header.`,
        );
      }
      if (redirect === maxRedirects) {
        throw new FetchContentError(
          `Too many redirects (> ${maxRedirects}) while fetching ${input}.`,
        );
      }
      currentUrl = new URL(location, validated.url).toString();
      continue;
    }
    response = nextResponse;
    break;
  }

  if (!response) {
    throw new FetchContentError(`No response received while fetching ${input}.`);
  }
  const contentType = (response.headers.get('content-type') ?? '').trim();
  if (!isSupportedContentType(contentType)) {
    await response.body?.cancel().catch(() => undefined);
    throw new FetchContentError(
      `Unsupported content type "${contentType || 'unknown'}". Only text/HTML/Markdown/JSON/XML responses are supported.`,
    );
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new FetchContentError(
      `HTTP ${response.status} ${response.statusText || ''} from ${finalUrl}`.trim(),
    );
  }

  const buffer = await readResponseBytesLimited(response, maxBytes);
  const raw = new TextDecoder('utf-8', { fatal: false }).decode(buffer);
  const sha256 = createHash('sha256').update(buffer).digest('hex');
  const mime = contentType.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  const looksHtml =
    mime.includes('html') ||
    /^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b)/i.test(raw);

  let sanitized: { text: string; findings: Finding[] };
  if (looksHtml) {
    sanitized = sanitizeHtml(raw, {
      target: 'url',
      rules: options.rules,
    });
  } else {
    sanitized = sanitizeText(raw, {
      target: 'url',
      rules: options.rules,
    });
  }

  return {
    url: input,
    finalUrl,
    status: response.status,
    contentType: contentType || 'text/plain',
    sha256,
    rawBytes: buffer.byteLength,
    text: sanitized.text,
    findings: sanitized.findings,
  };
}

function highestFindingSeverity(findings: Finding[]): Severity | 'none' {
  return findings.reduce<Severity | 'none'>((best, finding) => {
    if (best === 'none' || SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]) {
      return finding.severity;
    }
    return best;
  }, 'none');
}

export function buildUrlUntrustedContent(result: FetchResult): string {
  const highest = highestFindingSeverity(result.findings);
  const findingsSummary = result.findings.length
    ? `${result.findings.length} finding(s), highest severity: ${highest}`
    : 'none';
  return wrapUntrustedContent({
    kind: 'url',
    content: result.text,
    provenance: result.finalUrl,
    sha256: result.sha256,
    findingsSummary,
  });
}
