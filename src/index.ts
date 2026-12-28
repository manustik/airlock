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
export {
  sanitizeText,
  analyzeTextForSuspicion,
  type SanitizeTextOptions,
} from './core/sanitize-text.js';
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
  createPinnedLookup,
  requestPinned,
  buildUrlUntrustedContent,
  UnsafeUrlError,
  FetchContentError,
} from './core/fetch-url.js';
export { scanRepo } from './core/scan-repo.js';
export { wrapUntrustedContent } from './core/envelope.js';
export { stripHiddenUnicode, hiddenUnicodeCount } from './core/unicode.js';
export {
  parseConfigObject,
  loadConfig,
  emptyConfig,
  applyRuleOverrides,
  isFindingIgnored,
  isPathIgnored,
  type AirlockConfig,
  type ConfigIgnoreRule,
} from './core/config.js';
export {
  parsePolicyObject,
  loadPolicy,
  applyPolicyToRunOptions,
  type AirlockRunPolicy,
  type LoadedRunPolicy,
  type PolicyProfile,
  type PolicyRuntime,
  type RunPolicyInputs,
} from './core/policy.js';
export { scanEncodedPayloads } from './core/encodings.js';
export {
  loadPlaywrightRenderer,
  sanitizeHtmlWithDomDiff,
  type DomRenderer,
  type DomVisibilityOutcome,
} from './core/dom-visibility.js';
export {
  generateAgentSbom,
  readBaselineFile,
  diffAgainstBaseline,
  createBaselineFindings,
  getGitChangedFiles,
  type AgentSbom,
  type AgentSbomEntry,
  type BaselineDiff,
} from './core/sbom.js';
export {
  appendAuditEvent,
  readAuditLog,
  verifyAuditLog,
  computeAuditHash,
  collectAuditRuns,
  buildAuditRunList,
  type AuditEvent,
  type AuditVerification,
  type AuditRunSummary,
  type AuditRunList,
} from './core/audit.js';
export {
  runAgent,
  prepareRunWorkspace,
  detectContainerRuntime,
  formatRunPlanJson,
  type RunAgentOptions,
  type RunAgentResult,
  type RunProfile,
  type SandboxPlan,
  type QuarantineRecord,
  isExcludedFromSandbox,
} from './core/runner.js';
export {
  snapshotAgentConfig,
  diffConfigSnapshots,
  startConfigWatcher,
  hasConfigChanges,
  type ConfigChangeSummary,
  type ConfigWatcherOptions,
} from './core/config-watch.js';
export { GIT_GUARD_SCRIPT } from './core/git-guard.js';
export { EGRESS_PROXY_SCRIPT } from './core/egress-proxy.js';
export { formatFindingsForModel } from './core/summary.js';
export {
  scanIncident,
  INCIDENT_RUNBOOK,
  INCIDENT_TOKEN_WARNING,
  type IncidentScanOptions,
  type IncidentScanResult,
} from './core/incident.js';
export {
  canonicalRuleBundlePayload,
  signRuleBundle,
  verifySignedRuleBundle,
  installSignedRuleBundle,
  type RuleBundlePayload,
  type SignedRuleBundle,
  type RuleBundleVerification,
} from './core/rule-feed.js';
export {
  runCorpusBenchmark,
  type CorpusBenchmarkResult,
  type CorpusManifest,
} from './core/corpus.js';
export { TOOL_NAME, TOOL_VERSION } from './version.js';
