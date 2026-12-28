# Rust migration plan

Airlock is migrating from the TypeScript/Node.js implementation to a Rust workspace. The migration is **phased and parity-driven**: the TypeScript implementation stays authoritative until each Rust module matches it on the same fixtures and normalized outputs, then the CLI/MCP surface switches over and the Node package is retired.

## Why Rust

- A single self-contained binary for a security tool (no Node.js runtime required on the host for scanning/MCP/audit, fewer runtime supply-chain dependencies).
- Memory-safe implementation of parsers, regex/rule matching and the egress proxy.
- Predictable performance and bounded-memory scanning for hostile inputs; access to linear-time regex engines and safe concurrency.
- Better fit for a long-running proxy/sidecar and future gVisor/microVM orchestration.

The compatibility contract is the existing CLI commands, JSON/SARIF/Markdown output, YAML rule files, audit JSONL format and security behavior.

## Workspace layout

```text
rust/
  Cargo.toml
  Cargo.lock
  crates/
    airlock-core/        Shared types, rules, sanitizers, repository surfaces, SBOM, incident, rule-feed, policy, reports and audit
    airlock-cli/         clap-based CLI binary (`airlock`) for the ported core surfaces (including scan url/fetch)
    airlock-runner/      Safe Runner, network fetching/egress proxy and MCP server (planned)
```

`airlock-core` is a pure library with no Node/native dependencies; `airlock-cli` contains the binary so the core can be tested and reused by the CLI, MCP server and future integrations.

## Phases

| Phase | Scope | Status |
| --- | --- | --- |
| 0. Foundation | Cargo workspace, `airlock-core` types/text/Unicode primitives, unit tests, `rust` CI job, migration plan | Done |
| 1. Rules & text pipeline | YAML rule loading/validation, rule matcher/redaction, Base64/encoded payloads, comments, `sanitize_text` with parity tests against TS fixtures | Done |
| 2. HTML & email | html5ever/htmlparser-equivalent sanitizer, DOM heuristics, email/attachment parsing and scanning; corpus benchmark parity | Done |
| 3. Repository surfaces | `scan_repo` detectors, SBOM/baseline/diff, incident scan, signed rule bundles, config/policy | Done |
| 4. CLI compatibility | `clap` CLI, JSON/text/Markdown/SARIF reports, `scan text|email|repo`, `sbom`, `rules verify|install`, `incident scan`, `audit verify|show`; `scan url`/`fetch` and runner/MCP commands move to Phase 5 | Done (core surfaces) |
| 5. Runner & MCP | URL fetching/SSRF protections, Docker/Podman orchestration, Safe Runner policies, Rust egress proxy, MCP server, GitHub Action wrapper, published binary | In progress (5a URL fetching done) |
| 6. Cutover | Replace npm entry point with Rust binary distribution, keep compatibility tests, archive TypeScript implementation | Planned |

## Rule compatibility note

To keep one shared YAML rule format that works in both the Node/JavaScript matcher and Rust's linear-time `regex` crate, all bundled rules are lookaround-free:

- The multilingual rules were rewritten without `(?<![\p{L}])` / `(?![\p{L}])` assertions; the existing multilingual injection and benign fixtures validate both matchers.
- New rules should avoid lookaround and backreferences so they compile in both engines. Rust's `regex` engine is linear-time; rules that cannot be expressed without lookaround need an explicit design discussion rather than silently falling back to a backtracking engine.
- Rust parses YAML with the maintained `yaml_serde` crate (replacing the deprecated `serde_yaml`).

Phase 1 status: shared YAML loading/validation, matcher/redaction, HTML comments, hidden Base64/encoded-payload detection, and `sanitize_text` parity are implemented in `airlock-core` (34 Rust tests including multilingual/Unit 42 fixture parity and large-whitespace robustness). No backtracking regex engine dependency remains.

Phase 2 status: `sanitize_html` (html5ever DOM walk, CSS/selector hidden heuristics, attribute/comment/raw-IOC/raw-Base64 scanning, text normalization), the optional DOM visibility diff (`DomRenderer` trait + `sanitize_html_with_dom_diff`), `sanitize_email` (mail-parser MIME parsing, HTML/plain bodies, attachment risk typing and in-memory text/HTML attachment scanning, `build_email_untrusted_content`, SHA-256) are implemented. The shared corpus fixtures (HTML, email, multilingual, text attacks and benign samples; repository fixture deferred to Phase 3) plus DOM/email unit tests pass: 42 unit + 5 parity tests. The browser/Playwright renderer implementation itself remains a Phase 5 wiring task; the Rust core accepts any synchronous renderer implementation.

Phase 3 status: repository surfaces are implemented in `airlock-core`: `scan_repo` (agent file classification and deterministic walk, JSONC config parsing, hook/MCP/VS Code task/Cursor rule/skill frontmatter/plugin manifest/plugin script detectors, large local script detection, external URL risk analysis with credentials redaction, explicit config ignores/limits and `only_files` filtering), `config` parsing/loading and rule overrides, declarative run policy parsing/loading/application (`policy`), Agent SBOM generation plus baseline read/diff/findings and git diff file listing (`sbom`), incident scan of repo/home markers and `.git/config` known-bad remotes (`incident`), and Ed25519 signed rule bundle canonicalization/sign/verify/install with PKCS#8/SPKI PEM keys (`rule_feed`). The deferred benign repository fixture now runs in corpus parity. Added `ed25519-dalek` and `url`; enabled `serde_json` `preserve_order` for TypeScript-compatible key traversal; added a bounded tolerant JSONC parser (comments, trailing/extra commas, missing commas/braces and string recovery) matching the JS parser's partial-recovery behavior. Unit, parity and 22 Phase 3 integration tests pass; fixture scanner/SBOM/incident output as well as Ed25519 signatures were cross-checked against the TypeScript implementation in both directions.

Phase 4 status (core CLI surfaces): added the `airlock-cli` crate with a `clap` binary named `airlock` implementing `scan text`, `scan email`, `scan repo` (config, baseline, `--diff`, limits and content envelopes), `sbom` (`--output`), `incident scan`, `rules verify|install` and `audit verify|show`. `airlock-core` gained `report` (JSON/text/Markdown/SARIF formatting, deterministic SARIF fingerprints, sorting/dedupe, thresholds and trusted model summaries) and `audit` (hash-chained JSONL append/read/verify). Report text/Markdown output and JSON/SARIF structures match TypeScript on cross-checked fixtures, and audit logs verify across Node↔Rust in both directions. Tests: 66 unit + 5 parity + 22 Phase 3 integration + 7 CLI integration tests (100 total). URL fetching (`scan url`/`fetch`), runner/MCP commands and binary packaging remain in Phases 5–6.

Phase 5a status (SSRF-safe URL fetching): `airlock-core::fetch_url` implements HTTP(S) URL validation with embedded-credential/localhost blocking, private/reserved IPv4/IPv6 range detection (including IPv4-mapped/translating/NAT64/6to4/Teredo and documentation ranges), DNS resolution validation, direct pinned TCP connections to validated addresses with rustls certificate verification for HTTPS, redirect revalidation, content-type and size limits, HTML/text sanitization and untrusted-content envelopes. `airlock scan url` and `airlock fetch` are wired in the Rust CLI with formats/thresholds/content/warnings and fail-closed errors. Fetched `https://example.com` matches TypeScript on final URL, content type, SHA-256 and sanitized content/envelope; core tests cover IP classification, validation, chunked decoding, a local pinned HTTP request and sanitization/envelope construction. Remaining Phase 5b: Docker/Podman Safe Runner orchestration, Rust egress proxy, MCP server, GitHub Action wrapper and binary packaging.

## Parity strategy

- **Golden fixtures:** generate expected normalized JSON from the TypeScript implementation for representative inputs (text, HTML, email, repo trees) and assert Rust output equals it.
- **Property tests:** no panics, bounded time/memory and deterministic ordering on large/malformed inputs and random Unicode.
- **Dual CI:** `check` (Node/TypeScript) and `rust` jobs both run while the migration is in progress.
- **No behavior downgrade:** a module is only wired into the CLI after parity tests and security rules (redaction, fail-closed config/policy, audit integrity) pass.

## Local commands

```bash
cd rust
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

On Windows without Visual Studio C++ Build Tools, install the GNU Rust toolchain (`rustup toolchain install stable-x86_64-pc-windows-gnu` and `rustup default stable-x86_64-pc-windows-gnu`) plus a MinGW-w64 binutils/gcc distribution (for example WinLibs) on `PATH` so its `as.exe` is available to the self-contained linker; Linux CI uses the standard stable toolchain.
