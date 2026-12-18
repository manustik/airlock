export type {
  CompiledRule,
  EmailSanitizeResult,
  FetchResult,
  Finding,
  OutputFormat,
  RepoScanResult,
  RuleDefinition,
  SanitizeResult,
  ScanReport,
  Severity,
  TargetKind,
} from './types.js';
export { SEVERITY_ORDER } from './types.js';
export {
  createReport,
  createTextReport,
  countBySeverity,
  dedupeFindings,
  formatHumanReport,
  formatJsonReport,
  formatMarkdownReport,
  formatReport,
  formatSarifReport,
  maxSeverity,
  meetsThreshold,
  sortFindings,
} from './core/report.js';
export { loadRules, applyRules, builtinRulesDir } from './core/rules.js';
export { sanitizeText, analyzeTextForSuspicion } from './core/sanitize-text.js';
export { sanitizeHtml } from './core/sanitize-html.js';
export {
  sanitizeEmail,
  buildEmailUntrustedContent,
  emailRawSha256,
} from './core/sanitize-email.js';
export {
  fetchUrlSanitized,
  validatePublicHttpUrl,
  isPrivateOrReservedIp,
  buildUrlUntrustedContent,
  UnsafeUrlError,
  FetchContentError,
} from './core/fetch-url.js';
export { scanRepo } from './core/scan-repo.js';
export { wrapUntrustedContent } from './core/envelope.js';
export { stripHiddenUnicode, hiddenUnicodeCount } from './core/unicode.js';
export { formatFindingsForModel } from './core/summary.js';
export { TOOL_NAME, TOOL_VERSION } from './version.js';
