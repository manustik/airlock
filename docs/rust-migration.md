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
    airlock-core/        Shared types, text utilities, Unicode, rules, sanitizers (current focus)
    airlock-cli/         clap-based CLI, output formatters (planned)
    airlock-scanner/     Repo scanner, SBOM, incident and rule-feed (planned)
    airlock-runner/      Safe Runner, policy, audit, proxy and MCP (planned)
```

`airlock-core` is a pure library with no Node/native dependencies; binaries will live in separate crates so the core can be tested and reused by the CLI, MCP server and future integrations.

## Phases

| Phase | Scope | Status |
| --- | --- | --- |
| 0. Foundation | Cargo workspace, `airlock-core` types/text/Unicode primitives, unit tests, `rust` CI job, migration plan | Done |
| 1. Rules & text pipeline | YAML rule loading/validation, rule matcher/redaction, Base64/encoded payloads, comments, `sanitize_text` with parity tests against TS fixtures | Done |
| 2. HTML & email | html5ever/htmlparser-equivalent sanitizer, DOM heuristics, email/attachment parsing and scanning; corpus benchmark parity | Next |
| 3. Repository surfaces | `scan_repo` detectors, SBOM/baseline/diff, incident scan, signed rule bundles, config/policy | Planned |
| 4. CLI compatibility | `clap` CLI and JSON/text/Markdown/SARIF outputs, `scan`/`sbom`/`rules`/`incident`/`audit`/`fetch` commands, published binary | Planned |
| 5. Runner & MCP | Docker/Podman orchestration, Safe Runner policies/audit, Rust egress proxy, MCP server, GitHub Action wrapper | Planned |
| 6. Cutover | Replace npm entry point with Rust binary distribution, keep compatibility tests, archive TypeScript implementation | Planned |

## Rule compatibility note

The bundled multilingual rules currently use JavaScript lookbehind/lookahead assertions (`(?<![\p{L}])`, `(?![\p{L}])`). Rust's linear-time `regex` crate intentionally does not support lookaround. During Phase 1, the Rust matcher uses `fancy-regex` (which delegates ordinary patterns to `regex`) with an explicit per-match backtracking limit of 1,000,000 so the existing shared YAML rules work unchanged and parity tests can cover every rule against the attack/benign corpus.

Before cutting over the CLI/rule engine we should still:

1. Rewrite the lookaround patterns to lookaround-free forms (for example explicit Unicode boundaries) while keeping one shared YAML rule format that works in both matchers.
2. Prefer compiling every rule with the linear-time `regex` crate once lookarounds are gone, and document any rule that still needs the compatibility engine.
3. Keep parity and ReDoS/robustness tests passing for every rule and encoded-payload path.

Phase 1 status: shared YAML loading/validation, matcher/redaction, HTML comments, hidden Base64/encoded-payload detection, and `sanitize_text` parity are implemented in `airlock-core` (30 Rust tests including multilingual/Unit 42 fixture parity and large-whitespace robustness).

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

On Windows without Visual Studio C++ Build Tools, install the GNU Rust toolchain (`rustup toolchain install stable-x86_64-pc-windows-gnu` and `rustup default stable-x86_64-pc-windows-gnu`) to build/test locally; Linux CI uses the standard stable toolchain.
