//! Core primitives for the phased Rust migration of Airlock.
//!
//! The TypeScript implementation remains the reference until each module has
//! parity tests and is wired into the Rust CLI. Keep modules small, pure and
//! deterministic so their output can be compared field-by-field with the
//! existing TypeScript implementation.

pub mod text_utils;
pub mod types;
pub mod unicode;

pub use text_utils::{line_column_at, sanitize_for_display, truncate_chars, LineColumn};
pub use types::{Finding, SanitizeResult, Severity, TargetKind};
pub use unicode::{hidden_unicode_count, strip_hidden_unicode, SanitizeUnicodeOptions};
