# Airlock Rust workspace

Rust implementation of Airlock, migrated in phases from the TypeScript codebase in `../src`. See [`../docs/rust-migration.md`](../docs/rust-migration.md) for the plan, parity strategy and status.

Implemented in `airlock-core` so far:

- Phase 0: shared types (`Severity`, `TargetKind`, `Finding`, `SanitizeResult`), line/column and display utilities, hidden Unicode stripping/reporting.
- Phase 1: YAML rule loading/validation and matching/redaction, HTML comment stripping, Base64 and encoded-payload detection/redaction (hex, JS escapes, HTML entities, CSS escapes, quoted-printable, URL percent, bounded nesting), and the full `sanitize_text` pipeline.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

The Node implementation remains authoritative until each Rust module reaches parity with the shared fixtures and normalized outputs.
