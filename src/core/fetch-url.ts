import { createHash } from 'node:crypto';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net, { type LookupFunction } from 'node:net';
import ipaddr from 'ipaddr.js';
import type { CompiledRule, FetchResult, Finding } from '../types.js';
import { SEVERITY_ORDER, type Severity } from '../types.js';
import { wrapUntrustedContent } from './envelope.js';
import {
  loadPlaywrightRenderer,
  sanitizeHtmlWithDomDiff,
  type DomRenderer,
} from './dom-visibility.js';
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

/**
 * Build a DNS lookup callback that always returns the already validated IP.
 * Passing it to http(s).request closes the DNS-rebinding window between
 * validation and connection establishment: the socket cannot resolve a
 * different address after the URL check.
 */
export function createPinnedLookup(addresses: string[]): LookupFunction {
  if (addresses.length === 0) {
    throw new UnsafeUrlError('Cannot create a pinned lookup without a validated address.');
  }
  const validated = addresses
    .map((address) => ({
      address: normalizeHostname(address).split('%')[0] ?? '',
      family: net.isIP(normalizeHostname(address).split('%')[0] ?? ''),
    }))
    .filter((entry) => entry.family === 4 || entry.family === 6);
  if (validated.length === 0) {
    throw new UnsafeUrlError('Cannot create a pinned lookup without a valid IP address.');
  }
  return (_hostname, options, callback) => {
    const requestedFamily =
      typeof options.family === 'number' ? options.family : 0;
    const chosen =
      validated.find(
        (entry) => requestedFamily === 0 || entry.family === requestedFamily,
      ) ?? validated[0]!;
    if (options.all) {
      callback(null, [{ address: chosen.address, family: chosen.family }]);
    } else {
      callback(null, chosen.address, chosen.family);
    }
  };
}

export interface PinnedRequestOptions {
  timeoutMs: number;
  headers: Record<string, string>;
}

export interface PinnedResponse {
  status: number;
  statusMessage: string;
  headers: http.IncomingHttpHeaders;
  stream: http.IncomingMessage;
}

/**
 * Perform a single HTTP(S) GET while connecting only to the validated address.
 * TLS SNI and certificate verification still use the original URL hostname.
 */
export function requestPinned(
  target: URL,
  addresses: string[],
  options: PinnedRequestOptions,
): Promise<PinnedResponse> {
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    return Promise.reject(
      new UnsafeUrlError(`Unsupported URL protocol "${target.protocol}".`),
    );
  }
  const lookup = createPinnedLookup(addresses);
  const hostname = normalizeHostname(target.hostname);
  const transport = target.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const request = transport.request(
      {
        protocol: target.protocol,
        hostname,
        ...(target.port ? { port: Number(target.port) } : {}),
        path: `${target.pathname}${target.search}`,
        method: 'GET',
        headers: {
          ...options.headers,
          host: target.host,
          'accept-encoding': 'identity',
        },
        lookup,
        ...(target.protocol === 'https:' && net.isIP(hostname) === 0
          ? { servername: hostname }
          : {}),
      },
      (response) => {
        response.setTimeout(options.timeoutMs, () => {
          response.destroy(new Error(`Request timed out after ${options.timeoutMs} ms`));
        });
        resolve({
          status: response.statusCode ?? 0,
          statusMessage: response.statusMessage ?? '',
          headers: response.headers,
          stream: response,
        });
      },
    );
    request.setTimeout(options.timeoutMs, () => {
      request.destroy(new Error(`Request timed out after ${options.timeoutMs} ms`));
    });
    request.on('error', reject);
    request.end();
  });
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function headerValue(
  headers: http.IncomingHttpHeaders,
  name: string,
): string | undefined {
  const value = headers[name];
  if (Array.isArray(value)) return value[0];
  return value;
}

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
  response: http.IncomingMessage,
  maxBytes: number,
): Promise<Buffer> {
  const contentLength = Number(headerValue(response.headers, 'content-length') ?? '0');
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    response.destroy();
    throw new FetchContentError(
      `Response is too large (${contentLength} bytes > ${maxBytes} byte limit).`,
    );
  }
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const chunk of response) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
      total += buffer.byteLength;
      if (total > maxBytes) {
        response.destroy();
        throw new FetchContentError(
          `Response exceeded the ${maxBytes} byte limit.`,
        );
      }
      chunks.push(buffer);
    }
  } finally {
    response.destroy();
  }
  return Buffer.concat(chunks);
}

export interface FetchUrlOptions {
  rules: CompiledRule[];
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  userAgent?: string;
  /** Apply optional headless rendered-text comparison when Playwright is available. */
  domVisibilityDiff?: boolean;
  /** Injectable renderer for tests or callers that already own a browser. */
  domRenderer?: DomRenderer | null;
  domTimeoutMs?: number;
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
  let response: PinnedResponse | null = null;
  let finalUrl = input;

  for (let redirect = 0; redirect <= maxRedirects; redirect += 1) {
    const validated = await validatePublicHttpUrl(currentUrl);
    finalUrl = validated.url.toString();
    let nextResponse: PinnedResponse;
    try {
      nextResponse = await requestPinned(validated.url, validated.addresses, {
        timeoutMs,
        headers: {
          'user-agent': userAgent,
          accept: 'text/html, text/markdown, text/plain;q=0.9, */*;q=0.1',
        },
      });
    } catch (error) {
      if (error instanceof UnsafeUrlError) throw error;
      throw new FetchContentError(
        `Failed to fetch ${finalUrl}: ${(error as Error).message}`,
      );
    }
    if (REDIRECT_STATUSES.has(nextResponse.status)) {
      const location = headerValue(nextResponse.headers, 'location');
      nextResponse.stream.destroy();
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
  const contentType = (headerValue(response.headers, 'content-type') ?? '').trim();
  if (!isSupportedContentType(contentType)) {
    response.stream.destroy();
    throw new FetchContentError(
      `Unsupported content type "${contentType || 'unknown'}". Only text/HTML/Markdown/JSON/XML responses are supported.`,
    );
  }
  if (response.status < 200 || response.status >= 300) {
    response.stream.destroy();
    throw new FetchContentError(
      `HTTP ${response.status} ${response.statusMessage || ''} from ${finalUrl}`.trim(),
    );
  }

  const buffer = await readResponseBytesLimited(response.stream, maxBytes);
  const raw = new TextDecoder('utf-8', { fatal: false }).decode(buffer);
  const sha256 = createHash('sha256').update(buffer).digest('hex');
  const mime = contentType.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  const looksHtml =
    mime.includes('html') ||
    /^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b)/i.test(raw);

  let sanitized: { text: string; findings: Finding[] };
  const warnings: string[] = [];
  if (looksHtml) {
    if (options.domVisibilityDiff) {
      const renderer =
        options.domRenderer === null
          ? null
          : options.domRenderer ?? (await loadPlaywrightRenderer());
      if (!renderer) {
        warnings.push(
          'DOM visibility diff requested but Playwright/Chromium is unavailable; using heuristic HTML sanitization.',
        );
        sanitized = sanitizeHtml(raw, {
          target: 'url',
          rules: options.rules,
        });
      } else {
        const outcome = await sanitizeHtmlWithDomDiff(
          raw,
          { target: 'url', rules: options.rules },
          renderer,
          options.domTimeoutMs ?? timeoutMs,
        );
        sanitized = outcome.result;
        warnings.push(...outcome.warnings);
      }
    } else {
      sanitized = sanitizeHtml(raw, {
        target: 'url',
        rules: options.rules,
      });
    }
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
    ...(warnings.length > 0 ? { warnings } : {}),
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
