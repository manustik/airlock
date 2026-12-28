# Airlock Rust workspace

Rust implementation of Airlock, migrated in phases from the TypeScript codebase in `../src`. See [`../docs/rust-migration.md`](../docs/rust-migration.md) for the plan, parity strategy and status.

Implemented in `airlock-core` so far:

- Phase 0: shared types (`Severity`, `TargetKind`, `Finding`, `SanitizeResult`), line/column and display utilities, hidden Unicode stripping/reporting.
- Phase 1: YAML rule loading/validation and matching/redaction, HTML comment stripping, Base64 and encoded-payload detection/redaction (hex, JS escapes, HTML entities, CSS escapes, quoted-printable, URL percent, bounded nesting), and the full `sanitize_text` pipeline.
- Phase 2: `sanitize_html` (html5ever DOM walk + CSS/attribute/comment heuristics), optional DOM visibility diff (`DomRenderer` trait), `sanitize_email` (mail-parser MIME parsing, bodies + header scanning, attachment risk typing and in-memory text/HTML attachment scanning), untrusted-content envelope and SHA-256 helpers.
- Phase 3: `scan_repo` repository/agent-surface scanner (agent file classification, JSONC config parsing, hook/MCP/VS Code task/Cursor rule/skill/plugin detectors, large-script and external-reference analysis, config ignores/limits), `config` loading and rule overrides, run policy parsing/application, Agent SBOM/baseline/diff/git-diff helpers, incident scan (repo/home markers and `.git/config` remotes), and Ed25519 signed rule bundle canonicalization/sign/verify/install.
- Phase 4: `airlock-cli` crate with a `clap` binary named `airlock` (`scan text|email|repo`, `sbom`, `incident scan`, `rules verify|install`, `audit verify|show`), report formatting in JSON/text/Markdown/SARIF with thresholds and content envelopes, and hash-chained audit log helpers.
- Phase 5a: `fetch_url` SSRF-safe URL validation/fetching (private/reserved IP blocking, DNS validation, pinned HTTP/HTTPS connections with rustls, redirect revalidation, size/type limits, sanitization and envelopes) and `scan url`/`fetch` CLI commands.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo run -p airlock-cli -- --help
```

The Node implementation remains authoritative until each Rust module reaches parity with the shared fixtures and normalized outputs.
