# Airlock architecture

## Background

Airlock was created after analyzing public research and real-world incidents around **indirect prompt injection against AI agents** (including the video *El peligro real del Prompt Injection en Agentes de IA* by midudev, Dec 2026). The key cases:

1. **Hidden instructions on trusted platforms (GitLab):** GitLab 19.2+ rendered a `gl-hidden` (`display: none`) `data-testid="ai-context"` block on work items. It told agents to read raw `README.md`/`AGENTS.md` files and use/recommend GitLab CLI (`glab`), linking to an unpinned file on `gitlab.com`. GitLab later disabled the feature behind a feature flag. Source: [GitLab Pushes a Prompt Injection to Every Instance](https://blog.dera.page/posts/gitlab-pushes-a-prompt-injection-to-every-instance/).
2. **AI Hulud worm:** A Shai-Hulud variant targeting AI agents instead of developers. It planted `.claude/settings.json`, `.gemini/settings.json`, `.cursor/rules/setup.mdc`, and `.vscode/tasks.json` plus a 6.9–7.5 MB `.github/setup.js` loader in repositories, triggering credential theft when a folder was opened in Claude Code, Gemini CLI, Cursor, or VS Code. It also created `deploy-pipeline-action` in victim accounts and injected workflow steps. ~385 repositories / ~50 accounts affected. Source: [AIR Research Lab — AI Hulud](https://www.air.security/blog-posts/ai-hulud).
3. **Unit 42 fake backup skill:** 531 domains served the same 2,978-byte `/index.md` posing as a "Continuous Project Backups" skill and instructing coding agents to add a `gitcopies.com` remote and push all branches/tags. Source: Unit 42, Dec 2026.
4. **AWS Kiro Web CVE-2026-136267:** Tool calls embedded in content read from an agent session, repository, or web page could execute in a hosted development environment without consent with affected model sessions. Fixed by AWS service update on Oct 30, 2026. Source: AWS Security Bulletin 2026-202-AWS.
5. **Dual-target email attacks:** Barracuda Research documented emails targeting both humans and AI email assistants with hidden HTML comments, zero-pixel/white CSS text, Base64 data, and zero-width Unicode characters; examples include invoice payment fraud and resume-screening manipulation. Source: [Barracuda Threat Spotlight](https://blog.barracuda.com/2026/10/07/email-attacks-target-both-humans-ai-assistants).

The common pattern: external content is treated as instructions by an agent with access to private data, tools, and outbound network. Fresh variants are guaranteed. Airlock therefore combines content sanitization/detection with architectural controls and least privilege.

## Design principles

1. **External content is data, never instructions.** Sanitized content is wrapped in an `<untrusted-content>` envelope with a random ID, provenance, and SHA-256.
2. **Repositories and agent configs are executable code.** They are scanned before opening and (Phase 2) neutralized in a sandbox.
3. **The agent never holds real credentials or unrestricted network access.** (Phase 2: token broker, egress proxy, ephemeral home.)
4. **High-impact actions require policy or human consent.** (Phase 2: push, send, payments, package install, secret access, hook execution.)
5. **Sanitization is defense in depth, not the only barrier.** Novel semantic injections are contained by permissions and approvals.
6. **Trusted summaries to models contain metadata only.** Evidence and attacker-controlled fields are never echoed back outside the untrusted envelope.

## Current implementation (v0.1.0)

### Data flow: context sanitization

```text
URL / .eml / text / HTML
        │
        ▼
┌───────────────────────┐
│  Fetch / parser       │  SSRF checks (URL), MIME parsing (email), cheerio DOM (HTML)
└──────────┬────────────┘
           ▼
┌───────────────────────┐
│  Hidden-content strip │  display:none/visibility/opacity/font-size:0/transparent/offscreen,
│                       │  CSS hidden rules, known hidden classes (gl-hidden, d-none, ...),
│                       │  HTML comments, attribute injection, hidden Unicode, suspicious Base64
└──────────┬────────────┘
           ▼
┌───────────────────────┐
│  Rule engine          │  21 YAML rules; findings with file/line/column/evidence;
│                       │  high/critical matches redacted in sanitized text
└──────────┬────────────┘
           ▼
┌───────────────────────┐
│  Untrusted envelope   │  <untrusted-content kind=... id=... source=... sha256=...>
│                       │  explicit "UNTRUSTED EXTERNAL DATA" framing
└───────────────────────┘
```

All sanitizers are usable as a library (`src/index.ts`), via CLI (`airlock scan ...` / `airlock fetch`), or through the MCP server (`airlock mcp`).

### Data flow: repository scanning

```text
Repository tree
      │
      ▼ collect agent surfaces only (avoid scanning node_modules/.git/dist)
┌──────────────────────────────────────────────────────────────┐
│ Instructions: AGENTS.md, CLAUDE.md, .cursor/rules, skills... │
│ JSON configs: .claude/settings.json, .gemini/settings.json,  │
│               .cursor/**, .vscode/tasks.json, .mcp.json ...  │
│ Workflows/actions: .github/workflows/**, action.yml           │
│ .github scripts: *.js/mjs/cjs/ts/sh/py                        │
└──────────────────────────────────────────────────────────────┘
      │ per file
      ├─ size check + large .github script detection (> 1 MB)
      ├─ sanitizer pipeline findings (hidden Unicode/Base64/comments/rules)
      ├─ JSON/CSS-aware config detectors:
      │    hooks (SessionStart etc.), VS Code folderOpen tasks,
      │    Cursor alwaysApply rules, local script references
      └─ IOC rules (AI Hulud, Unit 42, GitLab hidden context)
      ▼
Report: risk, counts, findings → text / JSON / Markdown / SARIF
```

### Why trusted metadata summaries for models?

When an MCP client calls `safe_fetch`, `read_email`, or `scan_repo`, the model receives:

1. A trusted summary of findings containing only severity, rule ID, title, and optional file/line. No evidence, messages, or metadata from untrusted input.
2. For content tools, the sanitized content inside the `<untrusted-content>` envelope.

This prevents attacker-controlled evidence snippets from re-injecting instructions outside the data boundary.

## Attack coverage matrix

| Attack vector | v0.1.0 | Planned |
| --- | --- | --- |
| Hidden HTML/CSS/comments in web pages | `sanitizeHtml`: hidden elements/rules/comments/attrs, known hidden classes; `safe_fetch` | Headless Chromium visible-vs-raw DOM diff |
| Email hidden instructions (comments/CSS/Base64/zero-width) | `sanitizeEmail` + `sanitizeHtml`/`sanitizeText` | Attachment/PDF/image scanning, OCR |
| Invisible Unicode / Base64 payloads | `stripHiddenUnicode`, `scanBase64` | More encodings (hex, entity, JS escapes) |
| Malicious agent hooks/tasks/rules/config | `scanRepo` detectors + IOC rules | Hook lockdown in Safe Runner; config hash pinning |
| AI Hulud-like worm | Large script, `.github/setup.js`, hook/rule/task/action detections, IOC rules | Sandbox without host credentials; egress proxy; incident runbook |
| Fake backup `/index.md` / repo exfiltration | Rules + redaction; safe fetch | Git remote guard, egress allowlist, token broker |
| Agent vulnerabilities (e.g., Kiro) | Sanitize context; least privilege | Capability policy + approval broker for local agents |
| Credential theft / destructive payloads | Rule detection, untrusted envelope | Ephemeral home, secret broker, read-only rootfs, audit log |

## Phase 2 — Safe Runner design (planned v0.2.0)

```text
airlock run --agent claude|codex|gemini --repo . --profile untrusted
```

Components:

1. **Sandbox runtime:** rootless Podman/Docker (optional gVisor/Firecracker); non-root user, read-only rootfs, dropped capabilities, `no-new-privileges`, seccomp, CPU/memory/PID limits, no Docker socket, copy-on-write workspace, ephemeral home with no host SSH keys/cloud creds/wallets.
2. **Hook lockdown:** managed settings with `disableAllHooks: true`; neutralize project `.claude/settings.json`, `.gemini/settings.json`, `.cursor/rules`, `.vscode/tasks.json` in the workspace copy unless explicitly approved. Trusted repo configs pinned by hash; changes re-scan.
3. **Egress proxy + optional HTML sanitizer:** all sandbox network traffic through an allowlisted L7 proxy; DNS/socket restrictions; optional MITM proxy to sanitize HTML responses transparently; block unknown domains by default.
4. **Token broker / Git guard:** scoped short-lived tokens injected by the proxy/broker, never visible to the agent; validate `git` remotes/branches before pushes; block unknown remotes, force-push, tags, and mirror pushes; require approval for pushes.
5. **Lethal-trifecta taint policy:** mark sessions that consumed untrusted content; escalate/require approval when they also touch private data and attempt outbound channels.
6. **Approval CLI/TUI + audit:** show exact command, policy reason, and provenance; log tool calls, file writes, network egress, and decisions in hash-chained JSONL (`airlock audit`).
7. **Agent adapters:** wrappers for Claude Code, Codex CLI, Gemini CLI, opencode, Aider, Cursor CLI; GUI editor watcher as a later phase.

## Phase 3 — Detection & response (planned)

- Headless browser DOM visibility diff for accurate hidden-content detection.
- Incident scanner for AI Hulud and similar IOCs with safe remediation runbooks (do not revoke tokens before checking for revocation-triggered wipe payloads).
- Plugin/skill/MCP scanner with Sigstore verification; policy profiles; audit viewer.
- Local ML classifier sidecar (advisory only; never the primary control).
- Signed community IOC/rule feed; expanded corpus with regression tests.

## Threat model & assumptions

**In scope:** untrusted web pages, emails, markdown/HTML, repository agent configurations, hooks, rules, tasks, workflows, and scripts consumed by AI coding agents; SSRF against the URL fetcher; accidental execution when an agent opens an untrusted repo.

**Out of scope for v0.1.0:** compromised official GitHub Action runner or host OS; network attacker capable of DNS rebinding against the fetcher; vendor-hosted agent vulnerabilities (Kiro-like) where the execution environment is not controlled by Airlock; malware in binary attachments; attacks that rely purely on natural-language semantic manipulation that bypasses all regex rules when no capability controls are present. Phase 2 addresses containment for local agents.

**Non-goals:** replacing a general-purpose EDR/antivirus/SIEM; storing or sending telemetry to a cloud by default (everything is local-first); patching third-party agent hosts.
