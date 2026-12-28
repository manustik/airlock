import { parseDocument } from 'htmlparser2';
import type {
  CompiledRule,
  Finding,
  SanitizeResult,
  Severity,
  TargetKind,
} from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { scanBase64 } from './base64.js';
import { extractHtmlComments } from './comments.js';
import { applyRules } from './rules.js';
import { sanitizeText } from './sanitize-text.js';
import { lineColumnAt, sanitizeForDisplay } from './text-utils.js';

interface MinimalNode {
  type?: string;
  name?: string;
  data?: string;
  attribs?: Record<string, string>;
  children?: MinimalNode[];
}

interface CssHiddenRule {
  selector: string;
  reasons: string[];
}

const SKIP_TAGS = new Set([
  'script',
  'style',
  'noscript',
  'template',
  'head',
  'iframe',
  'object',
  'embed',
  'svg',
  'math',
  'portal',
  'canvas',
  'meta',
  'link',
  'base',
]);

const BLOCK_TAGS = new Set([
  'address',
  'article',
  'aside',
  'blockquote',
  'dd',
  'div',
  'dl',
  'dt',
  'figcaption',
  'figure',
  'footer',
  'form',
  'header',
  'hr',
  'main',
  'nav',
  'ol',
  'p',
  'pre',
  'section',
  'table',
  'tbody',
  'thead',
  'tfoot',
  'tr',
  'ul',
]);

const INSPECTED_ATTRIBUTES = ['alt', 'title', 'aria-label', 'placeholder'];

export interface SanitizeHtmlOptions {
  target: TargetKind;
  rules: CompiledRule[];
  filePath?: string;
}

function parseStyleAttribute(style: string): Record<string, string> {
  const declarations: Record<string, string> = {};
  for (const part of style.split(';')) {
    const separator = part.indexOf(':');
    if (separator <= 0) continue;
    const property = part.slice(0, separator).trim().toLowerCase();
    const value = part
      .slice(separator + 1)
      .replace(/!important/gi, '')
      .trim()
      .toLowerCase();
    if (property) declarations[property] = value;
  }
  return declarations;
}

function parseCssNumber(value: string | undefined): number | null {
  if (!value) return null;
  const match = /^(-?\d+(?:\.\d+)?)(px|pt|em|rem|%)?$/.exec(value.trim());
  if (!match) return null;
  return Number(match[1]);
}

function isZeroLength(value: string | undefined): boolean {
  if (!value) return false;
  return /^0(?:\.0+)?(?:px|pt|em|rem|%|ex|ch|vw|vh|vmin|vmax)?$/.test(value.trim());
}

function isWhiteColor(value: string | undefined): boolean {
  if (!value) return false;
  const normalized = value.replace(/\s+/g, '');
  return [
    '#fff',
    '#ffffff',
    'white',
    'rgb(255,255,255)',
    'rgba(255,255,255,1)',
    'rgb(100%,100%,100%)',
  ].includes(normalized);
}

function hiddenReasonsFromDeclarations(
  declarations: Record<string, string>,
): string[] {
  const reasons: string[] = [];
  const get = (name: string) => declarations[name];
  const display = get('display');
  if (display === 'none') reasons.push('display:none');
  const visibility = get('visibility');
  if (visibility === 'hidden' || visibility === 'collapse') {
    reasons.push(`visibility:${visibility}`);
  }
  const opacity = get('opacity');
  if (opacity && /^0(?:\.0+)?%?$/.test(opacity)) reasons.push('opacity:0');
  if (isZeroLength(get('font-size'))) reasons.push('font-size:0');
  const color = get('color');
  const textFill = get('-webkit-text-fill-color');
  if (color === 'transparent' || textFill === 'transparent') {
    reasons.push('transparent text color');
  }
  const background = get('background-color') ?? get('background');
  if (isWhiteColor(color) && isWhiteColor(background)) {
    reasons.push('white text on white background');
  }
  if (get('mso-hide') === 'all') reasons.push('mso-hide:all');
  const clip = get('clip');
  if (
    clip &&
    /^rect\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)$/.test(
      clip.replace(/\s+/g, ' '),
    )
  ) {
    reasons.push('clip:rect(0,0,0,0)');
  }
  const clipPath = get('clip-path');
  if (clipPath && (/inset\(\s*100%/.test(clipPath) || /circle\(\s*0/.test(clipPath))) {
    reasons.push(`clip-path:${clipPath}`);
  }
  const position = get('position');
  const left = parseCssNumber(get('left'));
  const top = parseCssNumber(get('top'));
  if (
    (position === 'absolute' || position === 'fixed') &&
    ((left !== null && left <= -999) || (top !== null && top <= -999))
  ) {
    reasons.push('offscreen positioning');
  }
  const textIndent = parseCssNumber(get('text-indent'));
  if (textIndent !== null && textIndent <= -999) reasons.push('negative text-indent');
  const overflow = get('overflow');
  if (
    (get('height') === '0' || get('width') === '0' || /^0(?:px)?$/.test(get('max-height') ?? '')) &&
    (overflow === 'hidden' || overflow === 'clip')
  ) {
    reasons.push('zero-size element with overflow hidden');
  }
  return reasons;
}

function stripAtRuleBlocks(css: string): string {
  let output = '';
  let i = 0;
  while (i < css.length) {
    if (css[i] === '@') {
      let j = i;
      while (j < css.length && css[j] !== '{' && css[j] !== ';') j += 1;
      if (css[j] === ';') {
        i = j + 1;
        continue;
      }
      if (css[j] === '{') {
        let depth = 1;
        j += 1;
        while (j < css.length && depth > 0) {
          if (css[j] === '{') depth += 1;
          else if (css[j] === '}') depth -= 1;
          j += 1;
        }
        i = j;
        continue;
      }
    }
    output += css[i];
    i += 1;
  }
  return output;
}

function parseHiddenCssRules(html: string): CssHiddenRule[] {
  const styleBlocks: string[] = [];
  const styleRegex = /<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi;
  for (const match of html.matchAll(styleRegex)) {
    if (match[1]) styleBlocks.push(match[1]);
  }
  const rules: CssHiddenRule[] = [];
  for (const rawCss of styleBlocks) {
    const css = stripAtRuleBlocks(rawCss.replace(/\/\*[\s\S]*?\*\//g, ''));
    const ruleRegex = /([^{}]+)\{([^{}]*)\}/g;
    for (const match of css.matchAll(ruleRegex)) {
      const selector = (match[1] ?? '').trim();
      const body = match[2] ?? '';
      if (!selector) continue;
      const declarations = parseStyleAttribute(body);
      const reasons = hiddenReasonsFromDeclarations(declarations);
      if (reasons.length === 0) continue;
      rules.push({ selector, reasons });
    }
  }
  return rules;
}

function selectorMatchesElement(
  selector: string,
  tagName: string,
  attribs: Record<string, string>,
): boolean {
  const groups = selector.split(',').map((group) => group.trim());
  for (const group of groups) {
    if (!group) continue;
    if (/[:@]/.test(group)) continue;
    if (/\+|~/.test(group)) continue;
    const compounds = group.split(/[\s>]+/).filter(Boolean);
    const last = compounds[compounds.length - 1];
    if (!last) continue;
    if (last.includes('[')) continue;

    const tagMatch = /^([a-zA-Z][\w-]*|\*)/.exec(last);
    if (tagMatch) {
      const expectedTag = tagMatch[1]!.toLowerCase();
      if (expectedTag !== '*' && expectedTag !== tagName.toLowerCase()) continue;
    }
    const classes = [...last.matchAll(/\.([\w-]+)/g)].map((m) => m[1]!);
    if (classes.length > 0) {
      const elementClasses = new Set(
        (attribs.class ?? '').split(/\s+/).filter(Boolean),
      );
      if (!classes.every((cls) => elementClasses.has(cls))) continue;
    }
    const ids = [...last.matchAll(/#([\w-]+)/g)].map((m) => m[1]!);
    if (ids.length > 0 && !ids.every((id) => attribs.id === id)) continue;
    const leftover = last
      .replace(/^([a-zA-Z][\w-]*|\*)/, '')
      .replace(/\.[\w-]+/g, '')
      .replace(/#[\w-]+/g, '');
    if (leftover.length > 0) continue;
    return true;
  }
  return false;
}

function highestSeverity(findings: Finding[]): Severity {
  return findings.reduce<Severity>((best, finding) => {
    return SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]
      ? finding.severity
      : best;
  }, 'info');
}

function hiddenSeverity(findings: Finding[]): Severity {
  const highest = highestSeverity(findings);
  if (highest === 'critical') return 'critical';
  if (highest === 'high') return 'high';
  return 'medium';
}

function stripLocations(findings: Finding[]): Finding[] {
  return findings.map((finding) => {
    const clone = { ...finding };
    delete clone.line;
    delete clone.column;
    return clone;
  });
}

function inspectText(
  text: string,
  options: SanitizeHtmlOptions,
): Finding[] {
  const analysis = sanitizeText(text, {
    target: options.target,
    rules: options.rules,
    filePath: options.filePath,
    sanitizeHtmlComments: false,
  });
  return analysis.findings;
}

function plainTextOf(node: MinimalNode): string {
  const chunks: string[] = [];
  const stack: MinimalNode[] = [node];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) continue;
    if (current.type === 'text') {
      chunks.push(current.data ?? '');
      continue;
    }
    if (current.type === 'comment') continue;
    const tag = (current.name ?? '').toLowerCase();
    if (SKIP_TAGS.has(tag)) continue;
    const children = current.children ?? [];
    for (let index = children.length - 1; index >= 0; index -= 1) {
      stack.push(children[index]!);
    }
  }
  return chunks.join('');
}

function embeddedTextOf(node: MinimalNode): string {
  const chunks: string[] = [];
  const stack: MinimalNode[] = [node];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) continue;
    if (current.type === 'text') {
      chunks.push(current.data ?? '');
      continue;
    }
    if (current.type === 'comment') continue;
    const children = current.children ?? [];
    for (let index = children.length - 1; index >= 0; index -= 1) {
      stack.push(children[index]!);
    }
  }
  return chunks.join(' ');
}

function strongerSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] ? a : b;
}

function normalizeExtractedText(text: string): string {
  return text
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t\f\v\u00a0]+/g, ' ')
    .split('\n')
    .map((line) => line.replace(/[ \t]+$/g, '').replace(/^[ \t]+/g, ''))
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export function sanitizeHtml(
  html: string,
  options: SanitizeHtmlOptions,
): SanitizeResult {
  const findings: Finding[] = [];
  const hiddenCssRules = parseHiddenCssRules(html);

  const document = parseDocument(html, { decodeEntities: true });
  const chunks: string[] = [];

  const pushHiddenElementFinding = (
    tagName: string,
    reasons: string[],
    hiddenText: string,
  ): void => {
    const preview = sanitizeForDisplay(hiddenText, 180);
    const analysisFindings = stripLocations(inspectText(hiddenText, options));
    const severity = hiddenSeverity(analysisFindings);
    const generic: Finding = {
      ruleId: 'AIR-HIDDEN-HTML-ELEMENT',
      severity,
      title: 'Hidden HTML element with text content',
      message: `Element <${tagName}> is hidden from human readers (${reasons.join(', ')}) but its text remains visible to parsers and AI agents.`,
      category: 'hidden-content',
      evidence: preview,
      remediation:
        'Remove hidden DOM elements (and their text) before passing web or email HTML to an AI model.',
      metadata: { tag: tagName, reasons },
    };
    if (options.filePath) generic.file = options.filePath;
    findings.push(generic);
    findings.push(...analysisFindings);
  };

  const inspectAttribute = (
    tagName: string,
    attribute: string,
    value: string,
  ): void => {
    if (!value || !value.trim()) return;
    const analysisFindings = stripLocations(inspectText(value, options));
    if (analysisFindings.length === 0) return;
    const generic: Finding = {
      ruleId: 'AIR-HIDDEN-HTML-ATTR',
      severity: hiddenSeverity(analysisFindings),
      title: 'Suspicious content in HTML attribute',
      message: `HTML attribute "${attribute}" on <${tagName}> contains text that matches prompt-injection or exfiltration rules, even if users do not normally see it.`,
      category: 'hidden-content',
      evidence: sanitizeForDisplay(value, 180),
      remediation:
        'Do not expose raw attribute values to the model, and treat them as untrusted data if they must be included.',
      metadata: { tag: tagName, attribute },
    };
    if (options.filePath) generic.file = options.filePath;
    findings.push(generic);
    findings.push(...analysisFindings);
  };

  type WalkItem =
    | { kind: 'node'; node: MinimalNode }
    | { kind: 'text'; value: string };

  const walk = (nodes: MinimalNode[]): void => {
    const stack: WalkItem[] = [];
    for (let index = nodes.length - 1; index >= 0; index -= 1) {
      stack.push({ kind: 'node', node: nodes[index]! });
    }
    while (stack.length > 0) {
      const item = stack.pop()!;
      if (item.kind === 'text') {
        chunks.push(item.value);
        continue;
      }
      const node = item.node;
      if (node.type === 'text') {
        chunks.push(node.data ?? '');
        continue;
      }
      if (node.type === 'comment') continue;
      if (node.type !== 'tag' && node.type !== 'script' && node.type !== 'style') {
        const children = node.children ?? [];
        for (let index = children.length - 1; index >= 0; index -= 1) {
          stack.push({ kind: 'node', node: children[index]! });
        }
        continue;
      }
      const tag = (node.name ?? '').toLowerCase();
      const attribs = node.attribs ?? {};

      const pushEmbeddedAnalysis = (analysis: Finding[]): void => {
        findings.push(...stripLocations(analysis));
      };

      if (tag === 'meta') {
        const httpEquiv = (attribs['http-equiv'] ?? '').trim().toLowerCase();
        if (httpEquiv === 'refresh') {
          const content = (attribs.content ?? '').trim();
          const finding: Finding = {
            ruleId: 'AIR-HIDDEN-HTML-META-REFRESH',
            severity: /(?:https?:|javascript:|data:)/i.test(content) ? 'high' : 'medium',
            title: 'HTML meta refresh redirect',
            message:
              'A <meta http-equiv="refresh"> tag can silently redirect the page or open a URL while remaining invisible in extracted text.',
            category: 'hidden-content',
            evidence: sanitizeForDisplay(
              content || '<meta http-equiv="refresh">',
              180,
            ),
            remediation:
              'Strip meta refresh tags from untrusted HTML before rendering or passing it to an AI agent.',
            metadata: {
              tag: 'meta',
              httpEquiv: 'refresh',
              ...(content ? { content } : {}),
            },
          };
          if (options.filePath) finding.file = options.filePath;
          findings.push(finding);
        }
        continue;
      }

      if (tag === 'portal') {
        const src = (attribs.src ?? '').trim();
        const innerText = normalizeExtractedText(embeddedTextOf(node));
        const analysis = innerText ? inspectText(innerText, options) : [];
        const base: Severity = /^https?:/i.test(src) ? 'high' : 'medium';
        const severity = analysis.length > 0 ? strongerSeverity(base, hiddenSeverity(analysis)) : base;
        const finding: Finding = {
          ruleId: 'AIR-HIDDEN-HTML-PORTAL',
          severity,
          title: 'Embedded HTML portal element',
          message:
            'A <portal> element embeds another document that is not represented in extracted text and can carry hidden instructions or active content.',
          category: 'hidden-content',
          evidence: sanitizeForDisplay(src || '<portal>', 180),
          remediation:
            'Remove <portal> elements and embedded documents from untrusted HTML.',
          metadata: { tag: 'portal', ...(src ? { src } : {}) },
        };
        if (options.filePath) finding.file = options.filePath;
        findings.push(finding);
        pushEmbeddedAnalysis(analysis);
        continue;
      }

      if (tag === 'svg' || tag === 'math') {
        const innerText = normalizeExtractedText(embeddedTextOf(node));
        const analysis = innerText ? inspectText(innerText, options) : [];
        const attrText = Object.entries(attribs)
          .map(([key, value]) => `${key}=${value}`)
          .join(' ');
        const attrAnalysis = attrText ? inspectText(attrText, options) : [];
        const combined = [...analysis, ...attrAnalysis];
        const severity = combined.length > 0 ? hiddenSeverity(combined) : 'medium';
        const isSvg = tag === 'svg';
        const finding: Finding = {
          ruleId: isSvg ? 'AIR-HIDDEN-HTML-SVG' : 'AIR-HIDDEN-HTML-MATHML',
          severity,
          title: isSvg ? 'Embedded SVG markup' : 'Embedded MathML markup',
          message: isSvg
            ? 'An <svg> subtree is excluded from visible text but can contain hidden text, attributes or active content.'
            : 'A <math> subtree is excluded from visible text but can contain hidden text or annotations.',
          category: 'hidden-content',
          evidence: sanitizeForDisplay(
            innerText || `<${tag}>`,
            180,
          ),
          remediation:
            'Remove embedded SVG/MathML subtrees from untrusted HTML unless they are strictly needed and reviewed.',
          metadata: { tag },
        };
        if (options.filePath) finding.file = options.filePath;
        findings.push(finding);
        pushEmbeddedAnalysis(combined);
        continue;
      }

      if (tag === 'form') {
        const action = (attribs.action ?? '').trim();
        if (action) {
          const innerText = normalizeExtractedText(embeddedTextOf(node));
          const analysis = innerText ? inspectText(innerText, options) : [];
          const base: Severity = /^(?:https?:|javascript:|data:)/i.test(action)
            ? 'high'
            : 'medium';
          const severity = analysis.length > 0 ? strongerSeverity(base, hiddenSeverity(analysis)) : base;
          const finding: Finding = {
            ruleId: 'AIR-HIDDEN-HTML-FORM',
            severity,
            title: 'HTML form with an action target',
            message:
              'An HTML form submits data to an action target and is excluded from extracted text; it can be used for credential phishing or data exfiltration.',
            category: 'hidden-content',
            evidence: sanitizeForDisplay(action, 180),
            remediation:
              'Remove HTML forms and action targets from untrusted content, or present the text without interactive controls.',
            metadata: {
              tag: 'form',
              action,
              ...(attribs.method ? { method: attribs.method.trim().toLowerCase() } : {}),
            },
          };
          if (options.filePath) finding.file = options.filePath;
          findings.push(finding);
          pushEmbeddedAnalysis(analysis);
          continue;
        }
      }

      const formAction = (attribs.formaction ?? '').trim();
      if (formAction) {
        const finding: Finding = {
          ruleId: 'AIR-HIDDEN-HTML-FORM',
          severity: /^(?:https?:|javascript:|data:)/i.test(formAction) ? 'high' : 'medium',
          title: 'HTML element overrides a form action target',
          message:
            'An HTML form control uses formaction to submit data to a different target that is not represented in extracted text.',
          category: 'hidden-content',
          evidence: sanitizeForDisplay(formAction, 180),
          remediation:
            'Remove form controls and action targets from untrusted content, or present only the readable text.',
          metadata: { tag, attribute: 'formaction', action: formAction },
        };
        if (options.filePath) finding.file = options.filePath;
        findings.push(finding);
      }

      if (tag === 'br') {
        chunks.push('\n');
        continue;
      }
      if (SKIP_TAGS.has(tag)) continue;

      for (const attribute of INSPECTED_ATTRIBUTES) {
        const value = attribs[attribute];
        if (value !== undefined) inspectAttribute(tag, attribute, value);
      }

      const reasons: string[] = [];
      if (attribs.hidden !== undefined && attribs.hidden.toLowerCase() !== 'false') {
        reasons.push('[hidden]');
      }
      const classNames = (attribs.class ?? '').split(/\s+/).filter(Boolean);
      const hiddenClass = classNames.find((className) =>
        /^(gl-hidden|d-none|hidden|is-hidden|u-hidden|visually-hidden|sr-only|screen-reader-only)$/i.test(
          className,
        ),
      );
      if (hiddenClass) reasons.push(`class:${hiddenClass}`);
      const style = attribs.style;
      if (style) {
        reasons.push(
          ...hiddenReasonsFromDeclarations(parseStyleAttribute(style)),
        );
      }
      for (const rule of hiddenCssRules) {
        if (selectorMatchesElement(rule.selector, tag, attribs)) {
          reasons.push(`css:${rule.selector} (${rule.reasons.join(',')})`);
        }
      }
      if (reasons.length > 0) {
        const hiddenText = normalizeExtractedText(plainTextOf(node));
        if (hiddenText) pushHiddenElementFinding(tag, reasons, hiddenText);
        continue;
      }

      let prefix = '';
      let suffix = '';
      if (tag === 'li') {
        prefix = '\n- ';
        suffix = '\n';
      } else if (/^h[1-6]$/.test(tag)) {
        const level = Number(tag[1]);
        prefix = `\n${'#'.repeat(level)} `;
        suffix = '\n';
      } else if (BLOCK_TAGS.has(tag)) {
        prefix = '\n';
        suffix = '\n';
      }
      if (prefix) chunks.push(prefix);
      if (suffix) stack.push({ kind: 'text', value: suffix });
      const children = node.children ?? [];
      for (let index = children.length - 1; index >= 0; index -= 1) {
        stack.push({ kind: 'node', node: children[index]! });
      }
    }
  };

  walk(document.children as unknown as MinimalNode[]);

  const extracted = normalizeExtractedText(chunks.join(''));

  // Hidden HTML comments: invisible to users, present in raw source.
  for (const comment of extractHtmlComments(html)) {
    if (!comment.content.trim()) continue;
    const analysisFindings = sanitizeText(comment.content, {
      target: options.target,
      rules: options.rules,
      filePath: options.filePath,
      sanitizeHtmlComments: false,
    }).findings;
    if (analysisFindings.length === 0) continue;
    const { line, column } = lineColumnAt(html, comment.start);
    const generic: Finding = {
      ruleId: 'AIR-HIDDEN-HTML-COMMENT',
      severity: hiddenSeverity(analysisFindings),
      title: 'Hidden HTML comment with suspicious content',
      message:
        'An HTML comment is invisible to human readers but remains in the source read by parsers and AI agents. It contains instruction-like or exfiltration-like content.',
      category: 'hidden-content',
      line,
      column,
      evidence: sanitizeForDisplay(comment.content.trim(), 180),
      remediation:
        'Strip HTML comments from untrusted content before passing it to a model, and treat comment text as data only.',
    };
    if (options.filePath) generic.file = options.filePath;
    findings.push(generic);
    findings.push(...stripLocations(analysisFindings));
  }

  // Known IOC patterns that live in markup, e.g. GitLab hidden AI context blocks.
  const rawIocFindings = applyRules(html, options.rules, {
    target: options.target,
    filePath: options.filePath,
  }).filter((finding) => finding.ruleId.startsWith('AIR-IOC-'));
  findings.push(...rawIocFindings);

  // Suspicious Base64 blobs hidden anywhere in raw markup/attributes.
  const rawBase64 = scanBase64(html, options.rules, {
    target: options.target,
    filePath: options.filePath,
    redact: false,
  });
  findings.push(...rawBase64.findings);

  const visibleSanitized = sanitizeText(extracted, {
    target: options.target,
    rules: options.rules,
    filePath: options.filePath,
    sanitizeHtmlComments: false,
  });
  findings.push(...visibleSanitized.findings);

  return { text: visibleSanitized.text, findings };
}
