//! Core primitives for the phased Rust migration of Airlock.
//!
//! The TypeScript implementation remains the reference until each module has
//! parity tests and is wired into the Rust CLI. Keep modules small, pure and
//! deterministic so their output can be compared field-by-field with the
//! existing TypeScript implementation.

pub mod base64;
pub mod comments;
pub mod dom_visibility;
pub mod encodings;
pub mod envelope;
pub mod error;
pub mod rules;
pub mod sanitize_email;
pub mod sanitize_html;
pub mod sanitize_text;
pub mod text_utils;
pub mod types;
pub mod unicode;

pub use base64::{scan_base64, ScanBase64Options};
pub use comments::{extract_html_comments, strip_ranges, HtmlCommentSpan};
pub use dom_visibility::{sanitize_html_with_dom_diff, DomRenderer, DomVisibilityOutcome};
pub use encodings::{scan_encoded_payloads, ScanEncodedOptions};
pub use envelope::{wrap_untrusted_content, WrapUntrustedContentOptions};
pub use error::{Error, Result};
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
pub use text_utils::{line_column_at, sanitize_for_display, truncate_chars, LineColumn};
pub use types::{
    AttachmentInfo, EmailPartFindings, EmailSanitizeResult, Finding, SanitizeResult, Severity,
    TargetKind,
};
pub use unicode::{hidden_unicode_count, strip_hidden_unicode, SanitizeUnicodeOptions};
