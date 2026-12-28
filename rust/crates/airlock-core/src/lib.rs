//! Core primitives for the phased Rust migration of Airlock.
//!
//! The TypeScript implementation remains the reference until each module has
//! parity tests and is wired into the Rust CLI. Keep modules small, pure and
//! deterministic so their output can be compared field-by-field with the
//! existing TypeScript implementation.

pub mod audit;
pub mod base64;
pub mod comments;
pub mod config;
pub mod dom_visibility;
pub mod encodings;
pub mod envelope;
pub mod error;
pub mod fetch_url;
pub mod incident;
pub mod jsonc;
mod paths;
pub mod policy;
pub mod report;
pub mod rule_feed;
pub mod rules;
pub mod sanitize_email;
pub mod sanitize_html;
pub mod sanitize_text;
pub mod sbom;
pub mod scan_repo;
pub mod text_utils;
pub mod types;
pub mod unicode;

pub use audit::{
    append_audit_event, compute_audit_hash, read_audit_log, verify_audit_log, AuditEvent,
    AuditVerification,
};
pub use base64::{scan_base64, ScanBase64Options};
pub use comments::{extract_html_comments, strip_ranges, HtmlCommentSpan};
pub use config::{
    empty_config, is_finding_ignored, is_path_ignored, load_config, parse_config_object,
    AirlockConfig, ConfigIgnoreRule, RuleOverrides,
};
pub use dom_visibility::{sanitize_html_with_dom_diff, DomRenderer, DomVisibilityOutcome};
pub use encodings::{scan_encoded_payloads, ScanEncodedOptions};
pub use envelope::{wrap_untrusted_content, WrapUntrustedContentOptions};
pub use error::{Error, Result};
pub use fetch_url::{
    build_url_untrusted_content, fetch_url_sanitized, is_private_or_reserved_ip,
    validate_public_http_url, validate_public_http_url_with_options, FetchError, FetchResult,
    FetchUrlOptions, ValidatedUrl,
};
pub use incident::{
    scan_incident, IncidentScanOptions, IncidentScanResult, INCIDENT_RUNBOOK,
    INCIDENT_TOKEN_WARNING,
};
pub use jsonc::parse_jsonc;
pub use policy::{
    apply_policy_to_run_options, load_policy, parse_policy_object, validate_allowed_domains,
    validate_allowed_remotes, AirlockRunPolicy, LoadedRunPolicy, NetworkMode, PolicyEnv, PolicyGit,
    PolicyLimits, PolicyNetwork, PolicyProfile, PolicyRuntime, RunPolicyInputs,
};
pub use report::{
    count_by_severity, create_report, create_text_report, dedupe_findings,
    format_findings_for_model, format_human_report, format_json_report, format_markdown_report,
    format_report, format_sarif_report, max_severity, meets_threshold, sort_findings,
    CreateReportOptions, FailThreshold, OutputFormat, ReportCounts, ReportTool, ScanReport,
    ScanStats, ScanTarget,
};
pub use rule_feed::{
    canonical_rule_bundle_payload, install_signed_rule_bundle, sign_rule_bundle,
    verify_signed_rule_bundle, InstalledRuleBundle, RuleBundlePayload, RuleBundleSignature,
    RuleBundleVerification, SignedRuleBundle,
};
pub use rules::{
    apply_rule_overrides, apply_rules, builtin_rules_dir, find_redaction_spans,
    has_injection_match, load_builtin_rules, load_rules, redact_spans, CompiledRule,
    LoadRulesOptions, RuleRedactionSpan,
};
pub use sanitize_email::{
    build_email_untrusted_content, email_raw_sha256, sanitize_email, SanitizeEmailOptions,
};
pub use sanitize_html::{sanitize_html, SanitizeHtmlOptions};
pub use sanitize_text::{analyze_text_for_suspicion, sanitize_text, SanitizeTextOptions};
pub use sbom::{
    create_baseline_findings, diff_against_baseline, generate_agent_sbom, get_git_changed_files,
    read_baseline_file, sha256_hex, AgentSbom, AgentSbomEntry, AgentSbomTool, BaselineChange,
    BaselineDiff, TOOL_NAME, TOOL_VERSION,
};
pub use scan_repo::{
    classify_file, collect_agent_files, parse_json_config, scan_repo, ClassifiedFile, FileKind,
    RepoScanResult, ScanRepoOptions, WalkedFile,
};
pub use text_utils::{line_column_at, sanitize_for_display, truncate_chars, LineColumn};
pub use types::{
    AttachmentInfo, EmailPartFindings, EmailSanitizeResult, Finding, Risk, SanitizeResult,
    Severity, SeverityCounts, TargetKind,
};
pub use unicode::{hidden_unicode_count, strip_hidden_unicode, SanitizeUnicodeOptions};
