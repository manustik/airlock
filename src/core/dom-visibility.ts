import type { Finding, SanitizeResult, Severity } from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { sanitizeHtml, type SanitizeHtmlOptions } from './sanitize-html.js';
import { sanitizeText } from './sanitize-text.js';
import { sanitizeForDisplay } from './text-utils.js';

export interface DomRenderer {
  renderHtml(html: string, timeoutMs: number): Promise<string>;
}

export interface DomVisibilityOutcome {
  result: SanitizeResult;
  warnings: string[];
  hiddenSegments: string[];
  engine: string | null;
}

interface PlaywrightPage {
  setContent(
    html: string,
    options?: { waitUntil?: string; timeout?: number },
  ): Promise<void>;
  evaluate<T>(fn: () => T): Promise<T>;
  route?(
    url: string,
    handler: (route: { abort(): Promise<void> }) => Promise<void> | void,
  ): Promise<void>;
  close?(): Promise<void>;
}

interface PlaywrightBrowser {
  newPage(options?: Record<string, unknown>): Promise<PlaywrightPage>;
  close(): Promise<void>;
}

interface PlaywrightChromium {
  launch(options?: Record<string, unknown>): Promise<PlaywrightBrowser>;
}

interface PlaywrightModule {
  chromium?: PlaywrightChromium;
  default?: { chromium?: PlaywrightChromium };
}

function normalizeText(value: string): string {
  return value
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function highestSeverity(findings: Finding[]): Severity {
  return findings.reduce<Severity>(
    (best, finding) =>
      SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]
        ? finding.severity
        : best,
    'medium',
  );
}

function stripLocations(findings: Finding[]): Finding[] {
  return findings.map((finding) => {
    const clone = { ...finding };
    delete clone.line;
    delete clone.column;
    return clone;
  });
}

/**
 * Optional Playwright/Chromium renderer used by the DOM visibility diff mode.
 * The module is loaded dynamically so the default heuristic sanitizer and the
 * CLI work without installing a browser stack. Returns null when Playwright
 * (or its Chromium browser) is unavailable.
 */
export async function loadPlaywrightRenderer(
  moduleSpecifier = process.env.AIRLOCK_PLAYWRIGHT_MODULE || 'playwright',
): Promise<DomRenderer | null> {
  let imported: PlaywrightModule;
  try {
    imported = (await import(moduleSpecifier)) as PlaywrightModule;
  } catch {
    return null;
  }
  const chromium = imported.chromium ?? imported.default?.chromium;
  if (!chromium) return null;
  return {
    async renderHtml(html: string, timeoutMs: number): Promise<string> {
      const browser = await chromium.launch({
        headless: true,
        args: ['--no-sandbox', '--disable-dev-shm-usage'],
        timeout: timeoutMs,
      });
      try {
        const page = await browser.newPage({ javaScriptEnabled: false });
        if (page.route) {
          await page.route('**/*', (route) => route.abort());
        }
        await page.setContent(html, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
        return await page.evaluate(() => document.body?.innerText ?? '');
      } finally {
        await browser.close().catch(() => undefined);
      }
    },
  };
}

/**
 * Compare the heuristic sanitizer's visible text with the text a headless
 * browser actually renders. Lines that the heuristic kept but the browser
 * did not render are parser-only hidden content: surface any suspicious
 * findings and quarantine those lines from the sanitized output.
 */
export async function sanitizeHtmlWithDomDiff(
  html: string,
  options: SanitizeHtmlOptions,
  renderer: DomRenderer,
  timeoutMs = 15_000,
): Promise<DomVisibilityOutcome> {
  const heuristic = sanitizeHtml(html, options);
  let renderedText: string;
  let engine: string | null;
  try {
    renderedText = await renderer.renderHtml(html, timeoutMs);
    engine = renderer.constructor?.name || 'custom';
  } catch (error) {
    return {
      result: heuristic,
      warnings: [
        `DOM visibility diff fell back to heuristic HTML sanitization: ${(error as Error).message}`,
      ],
      hiddenSegments: [],
      engine: null,
    };
  }

  const normalizedRendered = normalizeText(renderedText);
  const hiddenSegments: string[] = [];
  const keptLines: string[] = [];
  for (const rawLine of heuristic.text.split('\n')) {
    const line = rawLine.trim();
    const core = line
      .replace(/^#{1,6}\s+/, '')
      .replace(/^[-*]\s+/, '')
      .trim();
    const normalizedCore = normalizeText(core);
    if (
      normalizedCore.length >= 8 &&
      !normalizedRendered.includes(normalizedCore)
    ) {
      hiddenSegments.push(core);
    } else {
      keptLines.push(rawLine);
    }
  }

  if (hiddenSegments.length === 0) {
    return { result: heuristic, warnings: [], hiddenSegments, engine };
  }

  const hiddenText = hiddenSegments.join('\n');
  const analysis = sanitizeText(hiddenText, {
    target: options.target,
    rules: options.rules,
    filePath: options.filePath,
    sanitizeHtmlComments: false,
  });
  const severity = highestSeverity(analysis.findings);
  const generic: Finding = {
    ruleId: 'AIR-HIDDEN-DOM-DIFF',
    severity,
    title: 'Parser-only hidden HTML content',
    message:
      'Visible-text heuristics kept content that the headless browser did not render. Hidden HTML content can carry instructions that only parsers and AI agents see.',
    category: 'hidden-content',
    evidence: sanitizeForDisplay(hiddenText, 180),
    remediation:
      'Remove hidden DOM content before passing web or email HTML to an AI model, and treat remaining content as untrusted data only.',
    metadata: {
      hiddenSegments: hiddenSegments.length,
      engine: engine ?? 'custom',
      reasons: ['rendered visibility diff'],
    },
  };
  if (options.filePath) generic.file = options.filePath;
  const findings: Finding[] = [
    ...heuristic.findings,
    generic,
    ...stripLocations(analysis.findings),
  ];
  const text = keptLines
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return {
    result: { text, findings },
    warnings: [],
    hiddenSegments,
    engine,
  };
}
