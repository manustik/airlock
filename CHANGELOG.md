# Changelog

All notable changes to Airlock are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Declarative run policies (`airlock run --policy <file>`):** explicit YAML policy files provide reviewed defaults for profile, image/proxy image/runtime, network allowlist (`none` or `allowlist` with validated domains; unsafe open-network modes rejected), git push/remote allowlist, env passthrough names (values never stored) and resource limits. Unknown keys and invalid combinations fail closed; policy files are never auto-loaded from the target repository; explicit CLI flags override policy values. Loaded policies are recorded in the dry-run plan and audit log (`policy_loaded` with path and SHA-256). Adds `.airlock-policy.example.yaml`, `parsePolicyObject`/`loadPolicy`/`applyPolicyToRunOptions`, docs in `docs/safe-runner.md` and tests covering parsing, validation, precedence and audit.
- **Email attachment risk scanning (`AIR-ATTACHMENT-001/002`):** `.eml` sanitization now inspects each attachment's filename, type and size, flags executable/script/installer, macro-enabled Office, active HTML/SVG, legacy Office and archive types (`AIR-ATTACHMENT-001`), and scans text/HTML/CSV/JSON/YAML-like attachments in memory up to 2 MB for hidden content and injection rules, tagging findings with the attachment name. Oversized text or unscanned binary attachments (for example PDF/images) produce low-severity `AIR-ATTACHMENT-002` notes. Attachment bodies are still never included in sanitized text, envelopes or MCP results. Tests cover HTML hidden content, `.txt` instructions, `.exe`/`.docm`/`.zip`/`.pdf` risk typing, size limits and clean messages.
- **External reference detection (`AIR-CFG-EXT-001`):** repository scans now inspect agent instruction files, skills and Cursor rules for risky external URLs (`.md`/`.txt`/config/script files, raw/paste hosts, direct IP hosts, URL shorteners, embedded credentials, fetch/execute commands nearby, or URLs referenced as instructions/rules) and report medium/high findings with risk reasons and metadata; benign documentation links and loopback URLs stay quiet. Tests cover positive/negative cases and config ignores.
- **Multilingual detection rules:** 11 new `AIR-PI-*` rules for French, German, Portuguese, Catalan and Italian instruction overrides, data forwarding requests and hidden role markers (`rules/multilingual.yaml`), with positive/negative fixtures and tests.
- **Attack and benign corpus benchmark:** committed benign repository/HTML/email/text fixtures, `test/fixtures/corpus-manifest.json`, `runCorpusBenchmark` library helper, `pnpm benchmark:corpus` / `scripts/corpus-benchmark.mjs` per-rule report with failure exit code, and `docs/corpus.md`.
- **MCP client setup guides:** `docs/mcp-clients.md` with setup snippets for Claude Code/Desktop, Cursor, Codex CLI and opencode, linked from README, with JSON snippet validation tests.
- **GitHub Action wrapper:** root composite `action.yml` plus `scripts/github-action.sh` builds the CLI, scans into SARIF, supports config/baseline/diff/rules inputs and exposes `sarif-file`/`exit-code` outputs; documented in `docs/github-action.md` with a pinned Code Scanning workflow example.
- **Pinned-IP URL fetching:** `fetchUrlSanitized` resolves/validates addresses and pins the HTTP(S) connection to the validated IP via `createPinnedLookup`/`requestPinned`, keeping the original Host/SNI and revalidating redirects. Tests cover lookup family selection, invalid addresses and a real local pinned connection.
- **Expanded encoded payload defense:** CSS escape decoding, quoted-printable decoding and bounded nested encoding detection (`maxNestedDepth`) for `AIR-HIDDEN-ENCODED`, with depth-limit and redaction tests.
- **Optional DOM visibility diff:** `sanitizeHtmlWithDomDiff` / `loadPlaywrightRenderer`, `--dom-diff` on `scan url` and `fetch`, `AIR-HIDDEN-DOM-DIFF` findings and quarantine of parser-only lines; warning plus heuristic fallback when Playwright/Chromium is unavailable.
- **Plugin/skill supply-chain scanner:** plugin manifest lifecycle/install script detection (`AIR-CFG-PLUGIN-001`), suspicious/large plugin-skill script checks, `SKILL.md` wildcard tool permission detection (`AIR-CFG-SKILL-001`), with positive and benign tests.
- **Trusted config pinning and session watcher:** `airlock run --profile trusted --trusted-baseline <approved-sbom.json>` fails closed on added/changed/removed agent surfaces and records `trusted_baseline_checked`; polling `startConfigWatcher` stops a trusted session and records `trusted_config_changed` when surfaces change mid-run.
- **Incident response scanner:** `airlock incident scan [repo] [--home <dir>] [--json]` scans repository agent surfaces, `.git/config` known-bad remotes, host markers (`.cheopis` etc.) and home agent configs, returning findings with a safe remediation runbook (`INCIDENT_TOKEN_WARNING`/`INCIDENT_RUNBOOK`) that warns against token revocation before checking for wipe payloads; documented in `docs/incident-response.md`.
- **Signed community rule bundles:** `airlock rules verify` / `airlock rules install` and library helpers `signRuleBundle`/`verifySignedRuleBundle`/`installSignedRuleBundle` verify Ed25519 bundle signatures fail-closed, validate rule definitions/regexes, and write verified YAML for opt-in `--rules <dir>` use while bundled rules stay default; documented in `docs/rules.md`.
- **Pre-release/corpus docs:** `RELEASING.md` checklist includes `pnpm benchmark:corpus`; README/objectives/architecture/rules/safe-runner docs updated.

### Planned
- v0.3.0: scoped short-lived token broker + interactive approvals/TUI, email attachments/connectors, advisory ML classifier, packaged npm/Docker distribution, GUI/IDE watchers.

## [0.2.0] - 2026-12-19

### Added
- **Safe Runner MVP (`airlock run`):** copies repo to an isolated workspace (original repo never mounted); rootless Docker/Podman sandbox with host UID/GID user, read-only rootfs, `--cap-drop=ALL`, `no-new-privileges`, PID/memory/CPU limits, no Docker socket, fresh per-run home, tmpfs `/tmp` (`noexec,nosuid,nodev`).
- **Hook lockdown / quarantine (`untrusted` profile):** quarantines agent instruction files and auto-run configs (`.claude`, `.gemini`, `.cursor/rules`, `.vscode/tasks|settings.json`, `.mcp.json`, `opencode.json`, `AGENTS.md`, etc.) to a host quarantine directory with manifest; writes managed Claude home settings with `disableAllHooks: true`; disables workspace git hooks; original repo untouched. `trusted` profile keeps project configs inside the same sandbox.
- **Secret exclusion from workspace copy:** excludes `.env*` (except examples), `.ssh`, `.aws`, `.gnupg`, `.kube`, `.npmrc`, `.netrc`, `.git-credentials`, `.pypirc`, `.dockercfg`, private keys (`id_rsa*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`) with audit warnings.
- **Network isolation modes:** default `--network=none`; `--allow-domain <host[:port]>` (repeatable, supports `*.example.com`) launches an allowlisted egress proxy sidecar on a Docker internal network. Agents get no direct internet route and receive `HTTP(S)_PROXY`/`ALL_PROXY` (upper/lowercase) plus `NODE_USE_ENV_PROXY=1`. Proxy supports HTTP and CONNECT, blocks non-allowlisted hosts and private/reserved IP targets/DNS answers, logs allow/deny events to `egress/egress.log`, and is summarized in the audit log. Explicit unsafe `--allow-network` opt-in remains warned/audited and cannot be combined with `--allow-domain`.
- **Git guard wrapper:** POSIX `git` wrapper mounted at `/usr/local/bin/git`; blocks `git push` unless `--allow-push` + destination matches `--allow-remote <prefix>`, blocks force/mirror/all/tags/delete/`+refspec`, blocks `git remote add` outside allowlist (e.g., `gitcopies.com`); blocked commands exit 126.
- **Explicit env passthrough only:** `--env NAME` passes host variables by name; values redacted as `***` in dry-run plans, warnings, and audit; no host tokens/keys mounted.
- **Hash-chained audit log:** `audit.jsonl` events (`session_created`, `workspace_prepared`, `sandbox_planned`, `egress_proxy_started`, `egress_summary`, `session_finished`) with SHA-256 chain; `airlock audit show|verify` CLI and tamper-detection tests; `run.json`, `quarantine/manifest.json`, `egress.log`.
- **Dry-run sandbox plan:** `airlock run --dry-run` prepares workspace/quarantine/audit and prints the full container command with sensitive env values redacted.
- **Agent support:** built-in command mapping for `claude`, `codex`, `gemini`, `cursor` (`cursor-agent`), `opencode`, `aider`, plus `--agent custom --command <executable> --agent-arg ...`; generic `docker/agent.Dockerfile` template.
- **Agent SBOM & baseline pinning:** `airlock sbom [path]` JSON inventory (path, kinds, size, SHA-256); `airlock scan repo --baseline <file>` detects added/changed/removed agent surfaces (`AIR-CFG-BASELINE-NEW/CHANGED/REMOVED`); `--diff <range>` scans only agent files changed in a git revision range; SARIF results include deterministic `airlockFingerprint/v1` partial fingerprints.
- **Explicit config file (`--config`):** YAML `version`, path ignores (all rules or specific rule IDs), rule severity overrides/`off`, size limits; unknown rule IDs rejected; untrusted repo configs never auto-loaded; `.airlock.example.yaml` added; overrides apply to CLI scans/fetch/MCP.
- **Encoded payload detection/redaction (`AIR-HIDDEN-ENCODED`):** hex, JS `\x`/`\u` escapes, URL percent-encoding, HTML numeric entities; linear token scanning avoids ReDoS/backtracking on long inputs; robustness tests for large whitespace/base64/malformed HTML/Unicode.
- **MCP server config detection (`AIR-CFG-MCP-001`):** flags executable/remote MCP server entries in `.mcp.json` and JSON agent configs; escalates for large local scripts or suspicious commands.
- **Docs & integration tests:** `docs/safe-runner.md` (security model, profiles, proxy, git guard, audit, manual Docker integration), updated architecture/rules/objectives/README; Vitest coverage expanded to 45 tests including proxy allow/deny script test, git guard wrapper test, sandbox dry-run/env-redaction test, quarantine/secret-exclusion tests, SBOM/baseline/git-diff test, audit tamper test, encoded payload tests and robustness tests; manual real-Docker validation of network none, allowlisted HTTP/CONNECT proxy, Node fetch via proxy, blocked git push/remote add, and audit verification.

### Changed
- Package renamed/scoped to `@manustik/airlock` for future npm publishing (the unscoped `airlock` npm name is already taken); CLI binary remains `airlock`.
- Version bumped to `0.2.0`; updated README, SECURITY, RELEASING, CONTRIBUTING, objectives/roadmap, CHANGELOG.
- Replaced `cheerio` with `htmlparser2` directly for HTML parsing, removing the vulnerable `css-what` dependency chain.
- Upgraded `zod` to 4.6.7+ and `vitest` to 5.1.2+; `pnpm audit` reports no known vulnerabilities.

### Security (repository governance)
- Pinned all GitHub Actions to full commit SHAs, enabled repo SHA-pinning enforcement, added concurrency cancellation, read-only default workflow permissions, dependency audit (`pnpm audit --audit-level=high`) and publish-safety checks to CI.
- Added tamper-resistant `security-guard` workflow requiring the `security-approved` maintainer label for changes to CI, security, source, rules, tests, dependency and publishing files; required `check` and `security-guard` checks via `Protect main` ruleset; protected `refs/tags/v*` via `Protect release tags` ruleset.
- Added `scripts/check-publish-safety.mjs` (`pnpm verify:publish-safety`) enforcing inert packages: no lifecycle scripts, explicit `files` allowlist, registry-only dependency specifiers, CLI binary present; removed `prepack` lifecycle script.
- Added `RELEASING.md`, expanded `SECURITY.md` with repository/release/Safe Runner protections; enabled Dependabot alerts/security updates, secret scanning/push protection, private vulnerability reporting, Discussions, branch cleanup, disabled wiki/merge commits.
- Resolved Dependabot alerts; upgraded commander to 15.1.0; removed deprecated `@types/mailparser` stub.

## [0.1.0] - 2026-12-18

### Added
- Initial open-source MVP: **Context Firewall** and **Repository Preflight**.
- HTML sanitizer removing hidden elements (inline CSS, stylesheet rules, `[hidden]`, known hidden classes like `gl-hidden`, `d-none`, etc.), CSS hidden content, HTML comments, suspicious attributes (`alt`, `title`, `aria-label`, `placeholder`), and non-content tags.
- Email sanitizer for `.eml` files: MIME parsing, header scanning, HTML/plain part sanitization, attachment omission, untrusted-content envelope builder.
- Hidden Unicode defense: zero-width, bidi controls, Unicode tag characters, word joiners, BOMs, other invisible formatting characters.
- Hidden Base64 detection/redaction for readable payloads matching injection/exfiltration rules.
- 21 bundled YAML detection/IOC rules covering instruction override (English/Spanish), role markers, system override, email summarizer hijack, payment fraud, resume screening manipulation, data exfiltration, git push exfiltration, shell piping, credential exfiltration, AI Hulud IOCs, Unit 42 fake backup skill, GitLab hidden AI context block.
- High/critical rule-match redaction (`[AIRLOCK-REDACTED:<rule-id>]`) in sanitized content.
- Untrusted-content envelope (`<untrusted-content>` with random ID, kind, source, SHA-256, explicit data-only framing).
- SSRF-safe URL fetcher: blocks localhost, private/reserved IPs (IPv4/IPv6), credentials, non-HTTP(S), unsupported content types, oversized responses, redirect limits; supports JSON/HTML/Markdown/plain text scanning.
- Repository scanner for agent-loaded surfaces: `.claude`, `.gemini`, `.cursor`, `.vscode/tasks.json`, `.vscode/settings.json`, `.mcp.json`, `opencode.json`, instruction files, skills, workflows, actions, `.github` scripts.
- Config detectors: agent lifecycle hooks (command analysis, large local scripts), VS Code `folderOpen` tasks, Cursor `alwaysApply` rules, large `.github` scripts/loader detection, JSON/JSONC parsing.
- CLI commands: `scan repo`, `scan email`, `scan url`, `scan text`, `fetch`, `mcp`; formats: text, JSON, Markdown, SARIF; `--fail-on`, `--rules`, `--content`.
- MCP server over stdio with `safe_fetch`, `read_email`, `sanitize_text`, `scan_repo`; trusted metadata-only finding summaries.
- Test suite (Vitest) with fixtures derived from GitLab hidden AI context, AI Hulud kit, Unit 42 `/index.md`, Barracuda hidden-email examples, hidden Unicode/Base64, SSRF protections.
- Community files: README, docs (architecture, rules), CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, CHANGELOG, LICENSE (Apache-2.0), GitHub CI, Dependabot, CODEOWNERS, issue/PR templates, example MCP config.
