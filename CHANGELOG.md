# Changelog

All notable changes to Airlock are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- Replaced `cheerio` with `htmlparser2` directly for DOM parsing, removing the vulnerable `css-what` dependency chain.
- Upgraded `zod` to 4.6.7+ (patched memory-exhaustion advisory) and `vitest` to 5.1.2+ (patched transitive advisories); `pnpm audit` is clean.
- Pinned all GitHub Actions to full commit SHAs, added concurrency cancellation, read-only permissions, dependency audit (`pnpm audit --audit-level=high`) and publish-safety checks to CI.
- Added tamper-resistant `security-guard` workflow requiring the `security-approved` maintainer label for changes to CI, security, source, rules, tests, dependency and publishing files.
- Added `scripts/check-publish-safety.mjs` (`pnpm verify:publish-safety`) enforcing inert packages: no lifecycle scripts, explicit `files` allowlist, registry-only dependency specifiers, CLI binary present; removed `prepack` lifecycle script.
- Added `RELEASING.md`, expanded `SECURITY.md` with repository/release protections, and configured repository rulesets for `main` and release tags, Dependabot alerts/security updates, secret scanning hardening, SHA-pinned Actions enforcement, Discussions, branch cleanup, and disabled wiki/merge commits.
- Upgraded Dependabot configuration with `dependencies` labels and grouped minor/patch and GitHub Actions updates.

### Planned
- Phase 2 Safe Runner: sandboxed agent execution, hook lockdown, allowlisted egress proxy, Git remote guard, scoped token broker, approvals, audit log.
- Phase 3 Detection & response: headless DOM visibility diff, incident scanner/runbooks, plugin/skill/MCP scanner, signed rules feed.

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
