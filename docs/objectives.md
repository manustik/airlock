# Airlock development objectives

**Status:** living document · **Last updated:** 2026-12-20 · **Current release:** v0.2.0 (v0.2.x hardening in progress)

This document turns the threats analyzed in [`docs/architecture.md`](architecture.md#background) into concrete, testable development objectives for the Airlock open-source project.

## Vision

Make AI coding agents safe to use against untrusted content by default: every web page, email, repository, and configuration file is treated as **data**, never instructions; every high-impact agent action is mediated by permissions, isolation, and human oversight.

Airlock should be the open, local-first security harness that any developer can put around their agent — regardless of which agent or IDE they use — with a strong bias toward:

- **Open source and local-first:** no mandatory cloud service, telemetry off by default, auditable rules and code.
- **Defense in depth:** content sanitization is combined with sandboxing, least privilege, egress control, and approvals, never relied on alone.
- **Agent-agnostic integration:** CLI, MCP, and adapters for the most popular coding agents and editors.
- **Community-extensible detections:** YAML rules, fixtures, and signed threat-intelligence updates anyone can contribute and test.
- **Actionable output:** clear findings, remediation guidance, and CI-friendly formats (SARIF, JSON, exit codes).

## North-star outcomes

1. An agent cannot be silently hijacked into executing hidden instructions from a web page, email, or repository configuration when running under Airlock's recommended profile.
2. Opening an untrusted repository in Claude Code, Codex, Gemini CLI, Cursor, or a similar agent cannot execute unknown hooks, tasks, rules, or large loaders without explicit consent.
3. An agent cannot push code to an unknown remote, exfiltrate repositories/credentials through the network, or read host credentials without policy approval.
4. A new attack vector from public research can be turned into a tested detection rule/fixture in the community repository quickly and with low false-positive noise.
5. Users can see exactly what content and actions were consumed or attempted (audit trail) and remediate incidents from documented runbooks.

## Current baseline — v0.2.0 (shipped 2026-12-19)

v0.1.0 (2026-12-18) shipped the Context Firewall, repository preflight scanner, MCP server, 21 YAML rules, tests/fixtures and the security/CI baseline.

v0.2.0 adds:

- **Safe Runner MVP:** `airlock run` with Docker/Podman sandbox (host UID/GID, read-only rootfs, cap-drop ALL, no-new-privileges, PID/memory/CPU limits, fresh home, workspace copy), hook lockdown/quarantine for untrusted profile, secret-file exclusion, default network none, allowlisted egress proxy sidecar (`--allow-domain`, HTTP/CONNECT, private/reserved IP blocking, allow/deny logs), git guard wrapper (`--allow-push` + `--allow-remote`, force/mirror/tags/delete blocked, remote add blocked), explicit env passthrough only with redaction, hash-chained audit log (`airlock audit show|verify`), `--dry-run`.
- **Agent SBOM & baseline pinning:** `airlock sbom`, `scan repo --baseline`, `scan repo --diff`, SARIF partial fingerprints.
- **Context Firewall hardening:** encoded payload detection/redaction (hex, JS hex/unicode escapes, URL percent, HTML numeric entities), explicit `--config` YAML (ignores/severity overrides/limits; no auto-loading from untrusted repos), MCP server config detection, robustness/ReDoS and proxy/git-guard tests (45 tests), dependency removal/hardening.
- **Repository governance:** `v0.1.0` GitHub Release/tag, protected `main` ruleset + tag ruleset with required `check` and `security-guard` checks, `security-approved` label, vulnerable dependency cleanup (`pnpm audit` clean), publish-safety guard, `docs/safe-runner.md`, `docker/agent.Dockerfile`, updated SECURITY/RELEASING/CONTRIBUTING/CHANGELOG.

v0.2.x hardening adds multilingual rules (`AIR-PI-009..019`), 11 additional rules, benign/corpus benchmark (`pnpm benchmark:corpus`), MCP client guides, GitHub Action wrapper, pinned-IP URL fetching, CSS/quoted-printable/nested encodings, optional DOM visibility diff, plugin/skill scanner (`AIR-CFG-PLUGIN-001`, `AIR-CFG-SKILL-001`), external instruction URL/reference detection (`AIR-CFG-EXT-001`), email attachment risk detection and in-memory text attachment scanning (`AIR-ATTACHMENT-001/002`), declarative run policy files (`--policy`), the phased Rust migration (`rust/` workspace with `airlock-core`: types/text/Unicode, YAML rules/matching/redaction, Base64/encoded payloads/comments and `sanitize_text` parity, HTML sanitizer + DOM visibility diff hook + email/attachment sanitization, repository scanner/SBOM/incident/signed rule bundles/config/policy parity, report formats and hash-chained audit logs; plus `airlock-cli` with the `airlock` binary covering `scan text|email|repo`, `sbom`, `incident scan`, `rules` and `audit`; CI `rust` job), trusted-profile baseline pinning with a session config watcher (`trusted_baseline_checked`, `trusted_config_changed`), `airlock incident scan` with safe runbook and Ed25519 signed rule bundles (`airlock rules verify/install`).

### Implementation status by objective

| Objective | Status at v0.2.x |
| --- | --- |
| O1 Context Firewall hardening | **Mostly done:** encodings (incl. CSS/quoted-printable/nested), config, MCP detection, robustness tests, SARIF fingerprints, optional headless DOM visibility diff, pinned-IP fetch and attack/benign corpus benchmark done; attachment/PDF scanning and optional ML classifier remain |
| O2 Repository Preflight & Agent SBOM | **Mostly done:** SBOM, baseline, `--diff`, MCP/server detection, SARIF fingerprints, plugin/skill scanner, trusted config watcher, GitHub Action wrapper and external instruction URL indicators (`AIR-CFG-EXT-001`) done; optional Sigstore verification, host-API commit anomalies and pre-commit docs remain |
| O3 Safe Runner | **MVP + partial hardening:** sandbox, quarantine/hook lockdown, network none, allowlisted proxy, git guard, audit, env redaction, dry-run, secret exclusion, trusted config pinning/watcher and explicit declarative run policy files (`--policy`, fail-closed validation, audited `policy_loaded`) done; scoped token broker, interactive approvals/TUI, lethal-trifecta policy, GUI watcher, gVisor/microVM drivers and adapter smoke tests remain |
| O4 Detection & response | Partial (multilingual rules, benign corpus benchmark, plugin/skill scanner, `airlock incident scan` + runbook and Ed25519 signed rule bundles done; advisory ML classifier and richer external indicators remain) |
| O5 Email & attachments | Partial (`.eml` sanitization, attachment risk typing `AIR-ATTACHMENT-001`, in-memory text/HTML/CSV/JSON attachment scanning up to 2 MB and omitted attachment bodies done; PDF/Office/image/OCR content scanning, archive limits and mailbox connectors remain) |
| O6 Ecosystem & distribution | Partial (docs, releases, CI, scoped package name, MCP client guides and GitHub Action ready; npm publish pending maintainer login/2FA, Docker/Homebrew/GUI integrations pending) |
| O7 Community & governance | **Active:** CI, security guard, docs, templates, labels, releases, corpus benchmark; milestone board follow-up and npm release pending |

---

## Objective 1 — Harden the Context Firewall (v0.1.x)

**Why:** the first line of defense must accurately strip hidden/obfuscated content without breaking useful content or producing noisy false positives. Current HTML visibility detection is heuristic (DOM/CSS parsing, no layout engine), and attachment/encoding coverage is limited.

### Scope / deliverables

- **DOM visibility diff:** render untrusted HTML in a headless Chromium/Playwright sandbox (or a lighter optional package) and compare visible rendered text against raw DOM text; flag/quarantine content only visible to parsers.
- **HTML sanitizer improvements:** computed-style cascade for external/embedded `<style>`, pseudo-element content detection, responsive/mobile-hiding caveats, SVG/MathML edge cases, meta refresh/form action review.
- **Encoding coverage:** decode/detect additional hidden encodings (hex, HTML entity variants, URL encoding, JavaScript escapes, quoted-printable, CSS escapes, RTL/bidi spoofing); recursively inspect nested encoded payloads with depth/size limits.
- **Email coverage:** handle multipart/alternative correctly across edge cases, list/scan attachment metadata, support `.msg`/MIME variants where practical; clearly mark omitted attachment risks.
- **Safe URL fetch hardening:** optional pinned-IP connection to eliminate DNS-rebinding gap, proxy-friendly mode, content-type charset handling, rate/size tests, clearer error taxonomy.
- **Rule quality:** add an `airlock` corpus + benchmark harness with positive/negative fixtures; document false-positive expectations and add an ignore/config mechanism (`.airlock.yaml`) for intentional documentation/examples.
- **Config/ignore file:** `.airlock.yaml` support for rule severity overrides, ignored paths/rules, and policy profiles; avoid silent global bypasses (require explicit, reviewable config).

### Acceptance criteria

- All bundled attack fixtures are detected with expected rule IDs/severities; all benign fixtures remain below their expected thresholds.
- A headless DOM visibility test reproduces at least the hidden GitLab block and CSS/attribute/comment examples; fallback heuristic mode remains available when Chromium is unavailable.
- No attacker-controlled finding evidence, message, or metadata enters trusted model summaries (regression tests cover every MCP tool).
- Sanitized output never contains stripped hidden elements/comments/invisible Unicode/redacted Base64 payloads in tests.
- `pnpm test`, typecheck, build, and self-scan pass in CI; new behavior is documented in `docs/rules.md`/README and covered by fixtures.
- Large-file/ReDoS regression tests pass within a defined time budget (e.g., > 1 MB whitespace-heavy fixture).

---

## Objective 2 — Repository Preflight & Agent SBOM (v0.2)

**Why:** AI Hulud showed that agent configuration files are executable code loaded automatically when a repository opens. v0.1.0 detects many patterns, but does not yet pin approvals, inventory every agent surface, or protect against config changes after initial clone.

### Scope / deliverables

- **Agent SBOM:** generate a manifest of instructions, hooks, settings, tasks, rules, MCP servers, skills, plugins, workflows, actions, referenced scripts, network destinations, and hashes.
- **Config pinning / baseline:** let users approve hashes for trusted repositories; flag new/changed agent config after `git pull`/branch switch; CI mode fails on unreviewed changes.
- **Expanded surface coverage:** `.mcp.json`/MCP server commands and URLs, Cursor/Claude skills and plugins, `opencode.json` server configs, GitHub Actions permissions/unpinned actions, `.claude/commands`/agents, `AGENTS.md` hierarchies.
- **Diff-aware scanning:** `airlock scan repo --diff <base>..<head>` scans only agent surfaces changed in a PR; annotate GitHub code scanning via SARIF with stable fingerprints.
- **MCP/plugin/skill scanner:** static inspection of declared MCP servers/commands/URLs, skill content, plugin manifests, install scripts, and suspicious instruction patterns; optional Sigstore/cosign verification for signed artifacts.
- **External indicators:** optional checks for suspicious push-time vs commit-date anomalies (where host API data is available), unpinned external instruction URLs, and remote references from agent configs.
- **SARIF/CI polish:** GitHub Action wrapper (or documented workflow), pre-commit/hook usage, clear SARIF fingerprints/help links, `--baseline` support to accept existing findings deliberately.
- **Performance:** typical repo scan in < 2 seconds excluding explicitly requested deep content scanning; skip rules/doc fixtures by default with documented behavior.

### Acceptance criteria

- `airlock scan repo .` emits an Agent SBOM in JSON (documented schema) listing every scanned agent surface with type, path, and hash.
- Pinning workflow: approve a clean repo baseline; modifying a hook/task/rule causes a high/critical finding or policy failure; unchanged repo remains clean.
- `--diff` scans only changed agent files and returns correct findings in tests.
- MCP server with suspicious command/large local script > 1 MB is detected and reported with rule metadata.
- CI/SARIF tests validate valid SARIF 2.1.0 structure, rule metadata, locations, and fingerprints.
- New rules/detectors have positive/negative tests and docs.

---

## Objective 3 — Safe Runner: sandboxed, least-privilege agent execution (v0.2, highest impact)

**Why:** sanitization cannot stop all semantic prompt injections. The only durable boundary is capability control: run agents without host credentials, without unrestricted network/filesystem access, and with human approval for high-impact actions.

### 3.1 Sandbox runtime

- `airlock run --agent <name> --repo <path> [--profile untrusted|trusted]`.
- Rootless Podman/Docker driver (primary), optional gVisor/microVM driver; rootfs read-only, non-root user, `no-new-privileges`, seccomp, CPU/memory/PID limits, no host Docker socket, workspace copy-on-write/overlay, ephemeral home, no host SSH/cloud/wallet/agent files.
- Prefer Linux-first; document macOS (container/Colima) and Windows WSL support; graceful error when runtime missing.

### 3.2 Hook lockdown & config neutralization

- Default untrusted profile: disable all hooks (`disableAllHooks: true` where supported), neutralize/remove project-level `.claude`/`.gemini`/`.cursor`/`.vscode` auto-run config in the workspace copy, block auto-approval rules.
- Trusted profile: allow approved, pinned configs by hash; any change requires rescan/re-approval.
- Watcher: detect agent config changes during a session and pause/deny execution until reviewed.

### 3.3 Egress proxy & network policy

- Sandbox has no direct internet; all HTTP(S) traffic goes through an allowlisted L7 egress proxy with explicit domain policy (package registries, model endpoints, configured documentation domains).
- Optional transparent HTML sanitizing proxy with per-sandbox CA for agents that fetch pages with `curl`; block direct raw HTML where policy requires.
- DNS/socket restrictions, no raw TCP/UDP egress by default, proxy authentication to block bypass.
- Log denied/attempted egress with host/port/process for audit and approvals.

### 3.4 Git guard & scoped token broker

- `git` wrapper/guard validates remote URL, branch, tags, force-push, mirror pushes; blocks pushes to unknown remotes such as `gitcopies.com`; requires approval by policy for pushes.
- Token broker stores host tokens outside the sandbox and injects scoped, short-lived credentials via proxy/askpass; agent never reads real GitHub/cloud tokens.
- Configurable policy for package installs and secret access (default deny/ask in untrusted profile).

### 3.5 Policy, approvals & audit

- Declarative policy (YAML or CEL/Rego) with profiles; default-deny high-impact actions: push, email send/forward, payments, package install, hook exec, secret read, external POST, filesystem writes outside workspace.
- Approval CLI/TUI showing command, policy reason, and untrusted-content provenance; scoped allow-once/session/repo decisions.
- Hash-chained JSONL audit log (`airlock audit list/show/export`) capturing tool calls, config changes, file writes, egress, approvals; optional OpenTelemetry/SIEM export later.
- Lethal-trifecta session marking: consumed untrusted content + private data + outbound channel triggers approval.

### 3.6 Agent adapters

- First adapters: Claude Code, Codex CLI, Gemini CLI; then Cursor CLI, opencode, Aider.
- Document known gaps for GUI editors (Cursor/VS Code) with a watcher/preflight-only mode in v0.3.

### Acceptance criteria

- An untrusted fixture repo containing AI Hulud hooks/tasks/rules/large loader cannot execute the loader when launched via `airlock run`; tests assert command blocked/neutralized and no host files touched.
- Inside sandbox, host `~/.ssh`, cloud env vars, Docker socket, and agent config files are absent; network to non-allowlisted host fails; push to unknown remote fails; push to configured remote requires configured approval.
- Tokens are injected only for allowed destination + repo scope; logs/audit never contain raw token values.
- Approval prompt denies by default (non-interactive/CI fails closed), approvals are audited, audit log tamper-evident in tests.
- `airlock run` works on Linux CI with Podman or Docker; docs show macOS/WSL requirements and security model.
- Threat model/architecture docs updated; tests cover policy, proxy, git guard, hook lockdown, and adapter smoke paths.

---

## Objective 4 — Detection, incident response & advanced defenses (v0.3)

**Why:** known IOCs and regexes are necessary but not sufficient. Incident response and plugin/skill supply-chain security are needed as the ecosystem evolves.

### Scope / deliverables

- **Incident scanner:** `airlock incident scan` for AI Hulud and similar IOCs across repositories/hosts (marker repos, injected workflow steps, large `.github/setup.js`, `~/.cheopis`, commit markers) with safe remediation runbook that warns not to revoke tokens before inspecting for wipe payloads.
- **Optional ML classifier sidecar:** small local ONNX/llama.cpp model as advisory signal for instruction-vs-data classification; never the sole control; opt-in and offline.
- **Plugin/skill/MCP supply-chain scanner:** static inspection + manifest reputation/flags + Sigstore/cosign verification; install-time and CI integration.
- **Signed rules/IOC feed:** signed community rule bundles, reproducible builds/checksums, opt-in update command; offline bundled rules remain default.
- **Expanded attack coverage:** prompt injection in PDFs/images/OCR, browser extension/DOM-diff mode, indirect injection in tool outputs (`git log`, issue text, docs), Spanish/other-language rules, encoded/paraphrased override detection.
- **Policy profiles & templates:** recommended profiles for solo developers, CI pipelines, and security-sensitive orgs; integration examples for GitHub/GitLab.

### Acceptance criteria

- Incident scan detects all AI Hulud fixture markers in a synthetic infected home/repo and outputs a prioritized runbook; no destructive remediation is executed automatically.
- ML classifier is optional, local-only, has a documented evaluation set/precision/recall tradeoff, and cannot override hard policy blocks.
- Signed rule feed verifies signatures/fail-closed on tamper; tests cover signature verification and bundled fallback.
- Plugin/skill/MCP scanner tests cover malicious hooks/configs/skills and benign manifests.
- New attack fixtures and tests exist for every new detector; docs/CHANGELOG updated.

---

## Objective 5 — Email & attachment security (v0.3)

**Why:** dual-target phishing combines human social engineering with AI-targeted hidden content; v0.1.0 sanitizes `.eml` files but does not scan attachments or provide live mailbox connectors.

### Scope / deliverables

- **Safe email MCP/connector:** read-only IMAP/Gmail/Outlook bridge (or local `.eml`/maildir watcher) that sanitizes before content reaches the model; blocks remote images/tracking by default, exposes attachments only as quarantined metadata and requires approval to open.
- **Attachment scanning:** PDFs, Office docs, images/OCR, archives (nested limits), hidden text extraction, embedded instruction detection; content wrapped as untrusted data.
- **Dual-target detection:** detect mismatch between visible lure and hidden AI payloads; link/anchor mismatch heuristics; out-of-band warning in reports.
- **Privacy controls:** local-only processing, redaction options for PII/secrets in findings/audit, documented retention.
- **Draft/send actions:** any email forward/reply/send or payment change requires explicit approval and shows hidden-content provenance.

### Acceptance criteria

- Sanitizing `.eml` remains; attachments are never injected raw into model context; tests cover malicious hidden text in PDF/image/office fixtures.
- Connector is read-only by default; any write/send action fails closed without approval and is audited.
- Privacy tests ensure no raw email bodies/credentials leak into logs by default; docs describe data flow and permissions.

---

## Objective 6 — Ecosystem, distribution & integrations (v0.3+)

**Why:** security tooling only works if it is easy to adopt and integrate into existing workflows.

### Scope / deliverables

- **Packaging:** publish npm package (`airlock` / scoped if needed), Docker image for CLI/MCP, Homebrew/apt/curl installer docs, reproducible builds.
- **Integrations:** GitHub Action (marketplace-ready), GitLab CI component, pre-commit hook, MCP registry listing, IDE/GUI watcher for Cursor/VS Code.
- **MCP ecosystem:** tools/resources for policy status, safe fetch/email/repo scanning, approval prompts; compatibility tests across MCP clients.
- **Web/API mode (optional):** local HTTP API/sidecar for teams; no mandatory cloud.
- **i18n:** English + Spanish documentation/rule patterns (community-driven), localized CLI messages if feasible.
- **Adoption assets:** quickstart videos/GIFs, threat-model one-pager, migration guides from raw agent usage, examples for common stacks (Node, Python, monorepos).

### Acceptance criteria

- Clean install from documented package path; `airlock --version` and `airlock mcp` work; reproducible install instructions tested in CI.
- GitHub Action runs `scan repo` and uploads SARIF; example repo shows failure on a malicious agent config fixture and pass on clean repo.
- MCP client compatibility smoke tests pass for at least Claude Code/Desktop and one other client.
- Docs cover installation, threat model, privacy/data flow, limitations, and troubleshooting.

---

## Objective 7 — Community, quality & governance (continuous)

**Why:** an open-source security project depends on trust, transparent process, and contributions that do not weaken the security model.

### Scope / deliverables

- Maintain a public roadmap (`docs/objectives.md`), milestone board, labeled `good first issue`/`help wanted` tasks, and regular release notes.
- Community detection-rule pipeline: contribution template, validation CI, fixtures, corpus benchmark, maintainers review for false positives/ReDoS/malicious samples.
- Security program: private vulnerability reporting, coordinated disclosure, supported versions, release signing/checksums, dependency review (Dependabot + `pnpm audit`/lockfile review), branch protection.
- Documentation quality: architecture, rules, threat model, incident runbooks, API/CLI/MCP reference, examples, `CONTRIBUTING`, `SECURITY`, `CODE_OF_CONDUCT`.
- Quality gates: `pnpm typecheck`, `pnpm test` (unit + integration + corpus), `pnpm build`, self-scan, CLI/MCP smoke tests, cross-platform CI matrix when practical.
- Release cadence: patch releases for security/rule fixes; minor for features; semantic versioning; deprecation policy for CLI/library/MCP schema.

### Acceptance criteria

- Every release has passing CI, changelog entry, tagged version, and documented upgrade notes when relevant.
- Rule/fixture PRs require positive/negative tests and pass corpus benchmark; malicious/inert sample policy is clear.
- Security reports have an acknowledged private channel and documented response targets.
- At least one first-time contributor path is documented and a maintainer review checklist exists.

---

## Milestones

| Milestone | Target | Primary objectives |
| --- | --- | --- |
| **v0.1.0** — shipped 2026-12-18 | Done | Context Firewall MVP, repository preflight, MCP server, CI/community baseline |
| **v0.2.0** — shipped 2026-12-19 | Done (MVP) | Safe Runner MVP (sandbox, quarantine/hook lockdown, allowlisted egress proxy, git guard, audit), Agent SBOM/baseline/`--diff`, encoded payload defense, config, MCP detection, governance hardening |
| **v0.2.x** — hardening | Next | O1 DOM visibility diff + pinned-IP fetch + corpus benchmark; O2 plugin/skill/Sigstore scanner + config watcher + GitHub Action; O3 token broker + interactive approvals/TUI + trusted config pinning + gVisor driver |
| **v0.3.0** — Detection & response | Following | O4 incident scanner/ML/signed rules, O5 email attachments/connectors, O6 packaging/integrations, O7 |
| **v1.0.0** — production-ready | After security review | Stable CLI/library/MCP schemas, documented security review, cross-platform support, multiple agent adapters, signed rules, published packages |

## Prioritization & sequencing

1. **P0 — Safe Runner core (O3.1–O3.4):** highest security impact; prevents unknown hooks, credential theft, repository exfiltration, and arbitrary network access.
2. **P0 — O1 hardening in parallel:** DOM visibility diff, config/corpus, encoding coverage, to improve preflight and email/web detection while Safe Runner is built.
3. **P1 — O2 Agent SBOM + config pinning:** needed for safe trusted profiles and CI adoption.
4. **P1 — O3.5–O3.6 approvals/audit/adapters:** required before Safe Runner is recommended broadly.
5. **P2 — O4/O5/O6:** incident response, attachments/connectors, packaging/integrations, GUI watcher.
6. **Continuous — O7:** community, docs, tests, releases, security program.

## Cross-cutting requirements

- **Security:** fail closed by default; never echo attacker-controlled evidence into trusted summaries; secrets never logged; least privilege; explicit threat model for every new subsystem.
- **Privacy/local-first:** no telemetry by default; no mandatory cloud; clear data-flow docs.
- **Compatibility:** Node.js >= 22; Linux-first sandbox with documented macOS/WSL paths; preserve CLI/JSON/SARIF/MCP compatibility with deprecation policy.
- **Reliability/performance:** deterministic tests; bounded regexes/payload sizes; timeouts for network/rendering; avoid catastrophic backtracking (test large fixtures).
- **Documentation:** every rule/detector has docs + fixture + remediation; every new command/tool has examples and failure modes.
- **Inclusive community:** good first issues, code of conduct, contributor recognition; no gatekeeping on security research good-faith reports.

## Risks & mitigations

| Risk | Mitigation |
| --- | --- |
| Prompt injection cannot be fully solved by filtering; new semantic/bypass variants appear | Combine sanitization with sandbox/capability controls; document limitations honestly; maintain adversarial corpus and layered policy |
| Regex rules produce false positives or ReDoS | Bounded patterns, negative fixtures, corpus benchmark, large-input tests, config overrides/ignore with review |
| Email/HTML sanitizers break legitimate content | Test suites with benign samples; preserve visible content; report findings separately; allow opt-in policy tuning |
| Sandbox runtime portability (rootless containers, macOS/Windows) | Linux-first with clear docs; driver abstraction; fail gracefully with preflight guidance; CI smoke tests |
| Secret leakage in audit/logs or evidence | Never log raw tokens; redaction helpers; tests for MCP trusted summaries and logs |
| Supply-chain risk in Airlock dependencies/actions | Minimal dependencies, lockfile review, Dependabot, pinned actions/SHAs, signed releases, security policy |
| Scope creep (scanner + sandbox + email + UI + feed) | Milestones/prioritization in this document; ship MVP slices with acceptance criteria; community ownership per component |
| Contributor bandwidth / maintenance load | Good-first-issue roadmap, clear module boundaries, docs, issue templates, rule contribution automation |
| Malicious fixtures/PRs | Inert/no-executable-sample policy, review, CI sandboxing, security advisories |
| DNS rebinding/SSRF residual risk in URL fetcher | Document limitation, optional pinned-IP connection in O1, defense-in-depth network policies in Safe Runner |

## Definition of Done (for objectives, epics, and PRs)

A feature/change is done when:

1. It has tests (positive + negative + regression where applicable) and passes CI.
2. Security-sensitive behavior is documented in the threat model/architecture docs, with limitations called out.
3. User-facing docs/CLI help/MCP tool descriptions are updated; `CHANGELOG.md` is updated for notable changes.
4. No attacker-controlled content can escape the untrusted envelope or leak into trusted summaries/logs without sanitization.
5. Errors fail safely with actionable messages; defaults are conservative (deny/ask/redact).
6. Performance/regex/large-input bounds are considered and tested.
7. The change is linked to an objective/milestone above and has a maintainer review.

## How to contribute to these objectives

- Pick an issue labeled `good first issue` / `help wanted` or open an issue referencing the objective ID (e.g., `O1`, `O3.2`).
- For detection rules/fixtures, follow [`docs/rules.md`](rules.md) and use the rule proposal issue template.
- For Phase 2 Safe Runner work, discuss the design in an issue first (sandbox driver, proxy policies, git guard, token broker, approvals/audit) to keep the security model coherent.
- Read [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`SECURITY.md`](../SECURITY.md), and [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md) before opening a PR.

---

*This roadmap is a guide, not a contract: priorities may change based on new threats, community contributions, and security findings. Propose updates via an issue or PR.*
