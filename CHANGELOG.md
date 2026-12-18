# Changelog

All notable changes to Airlock are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
