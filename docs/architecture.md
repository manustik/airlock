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

## Current implementation (v0.2.x)

### Data flow: context sanitization

```text
URL / .eml / text / HTML
        │
        ▼
┌───────────────────────┐
│  Fetch / parser       │  SSRF checks (URL), MIME parsing (email), htmlparser2 DOM (HTML)
└──────────┬────────────┘
           ▼
┌───────────────────────┐
│  Hidden-content strip │  display:none/visibility/opacity/font-size:0/transparent/offscreen,
│                       │  CSS hidden rules, known hidden classes (gl-hidden, d-none, ...),
│                       │  HTML comments, attribute injection, hidden Unicode
└──────────┬────────────┘
           ▼
┌───────────────────────┐
│  Encoded payloads     │  suspicious Base64, hex, JS hex/unicode escapes, URL percent,
│                       │  HTML entities, CSS escapes, quoted-printable, bounded nested
│                       │  encodings decoded + checked + redacted
└──────────┬────────────┘
           ▼
┌───────────────────────┐
│  Optional DOM diff    │  --dom-diff with Playwright/Chromium rendered text; fallback
│                       │  warning + heuristic mode when unavailable
└──────────┬────────────┘
           ▼
┌───────────────────────┐
│  Rule engine + config │  32 YAML rules (7 languages); explicit --config overrides/ignores;
│                       │  findings with file/line/column/evidence; high/critical
│                       │  matches redacted in sanitized text
└──────────┬────────────┘
           ▼
┌───────────────────────┐
│  Untrusted envelope   │  <untrusted-content kind=... id=... source=... sha256=...>
│                       │  explicit "UNTRUSTED EXTERNAL DATA" framing
└───────────────────────┘
```

All sanitizers are usable as a library (`src/index.ts`), via CLI (`airlock scan ...` / `airlock fetch`), or through the MCP server (`airlock mcp`).

### Data flow: repository scanning, Agent SBOM and baseline pinning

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
      │ per file (optionally restricted by --diff or config ignores)
      ├─ size check + large .github script detection (> 1 MB)
      ├─ sanitizer pipeline findings (hidden content, encoded payloads, rules)
      ├─ JSON/CSS-aware config detectors:
      │    hooks (SessionStart etc.), VS Code folderOpen tasks,
      │    Cursor alwaysApply rules, MCP server configs, script references
      └─ IOC rules (AI Hulud, Unit 42, GitLab hidden context)
      ▼
Report: risk, counts, findings → text / JSON / Markdown / SARIF (fingerprints)

Agent SBOM (airlock sbom): per-surface path, kinds, size, SHA-256
Baseline comparison (--baseline): added/changed/removed agent surfaces → high/low findings
```

### Data flow: Safe Runner (v0.2.0 MVP)

```text
airlock run --repo . --agent claude|codex|gemini|cursor|opencode|aider|custom
  │
  ├─ detect container runtime (rootless Docker/Podman), fail closed if missing
  ├─ copy repo to <runDir>/workspace (outside repo; excludes secret-like files)
  ├─ untrusted profile: move auto-run configs/instructions to <runDir>/quarantine,
  │    write managed ~/.claude/settings.json with disableAllHooks=true,
  │    disable workspace git hooks (core.hooksPath=/dev/null)
  ├─ mount workspace + fresh home + git-guard wrapper; no host home/creds/socket
  ├─ run read-only, cap-drop=ALL, no-new-privileges, user host UID/GID, limits
  ├─ network: none (default) | internal network + allowlisted egress proxy sidecar
  │    (--allow-domain) | open bridge (--allow-network unsafe opt-in)
  ├─ git guard wrapper: block push/remote add unless allow-push + allow-remote
  ├─ explicit env passthrough only (--env NAME); no values in plan/audit
  └─ hash-chained audit.jsonl + run.json + egress.log → airlock audit verify|show
```

See [`docs/safe-runner.md`](safe-runner.md) for full details.

### Why trusted metadata summaries for models?

When an MCP client calls `safe_fetch`, `read_email`, or `scan_repo`, the model receives:

1. A trusted summary of findings containing only severity, rule ID, title, and optional file/line. No evidence, messages, or metadata from untrusted input.
2. For content tools, the sanitized content inside the `<untrusted-content>` envelope.

This prevents attacker-controlled evidence snippets from re-injecting instructions outside the data boundary.

## Attack coverage matrix

| Attack vector | Implemented (v0.2.0) | Remaining / planned |
| --- | --- | --- |
| Hidden HTML/CSS/comments in web pages | `sanitizeHtml`: hidden elements/rules/comments/attrs, known hidden classes; `safe_fetch` | Headless Chromium visible-vs-raw DOM diff |
| Email hidden instructions (comments/CSS/Base64/zero-width) | `sanitizeEmail` + `sanitizeHtml`/`sanitizeText` + encoded payload detection | Attachment/PDF/image scanning, OCR |
| Invisible Unicode / encoded payloads | `stripHiddenUnicode`, `scanBase64`, `scanEncodedPayloads` (hex, JS escapes, URL percent, HTML entities) | More obfuscation/corpus coverage; ML classifier advisory |
| Malicious agent hooks/tasks/rules/config | `scanRepo` detectors + IOC rules; Safe Runner quarantine/hook lockdown; config baseline pinning | Interactive approval UI; config signing |
| AI Hulud-like worm | Large script/hook/rule/task/action detections; Safe Runner sandbox without host creds, read-only rootfs, network none/proxy, secret exclusion, git guard, audit | Incident runbook scanner; token broker |
| Fake backup `/index.md` / repo exfiltration | Rules + redaction; safe fetch; allowlisted egress proxy (blocks unknown/private targets); git guard blocks unknown remotes (e.g., `gitcopies.com`) | Proxy body DLP/TLS inspection; scoped token broker |
| Agent vulnerabilities (e.g., Kiro) | Sanitize context; least privilege; Safe Runner for local agents you control | Vendor-hosted containment is outside Airlock; org policy templates |
| Credential theft / destructive payloads | Rule detection, untrusted envelope; Safe Runner excludes `.env`/keys from workspace, fresh home, no host sockets, explicit `--env` only, read-only rootfs, audit log | Dedicated secret/token broker; interactive approvals |

## Safe Runner (implemented MVP in v0.2.0)

Implemented in `src/core/runner.ts`, `egress-proxy.ts`, `git-guard.ts`, and `audit.ts`:

- **Sandbox runtime:** Docker/Podman CLI driver; host UID/GID user, read-only rootfs, `--cap-drop=ALL`, `no-new-privileges`, PID/memory/CPU limits, no Docker socket, `--init`, tmpfs `/tmp` (`noexec,nosuid,nodev`), fresh per-run home bind mount, workspace copy mount, no host home/SSH/cloud credentials.
- **Workspace hygiene:** copies repo to a run directory outside the repo; excludes secret-like paths (`.env*` except examples, `.ssh`, `.aws`, `.npmrc`, `.netrc`, `.git-credentials`, private keys); disables workspace git hooks.
- **Hook lockdown/quarantine (untrusted profile):** moves instruction files and JSON agent configs (`.claude`, `.gemini`, `.cursor`, `.vscode`, `.mcp.json`, `AGENTS.md`, etc.) to a host quarantine directory with manifest; writes managed Claude home settings with `disableAllHooks: true`; original repo untouched.
- **Network isolation:** default `--network=none`; `--allow-domain <host[:port]>` starts an allowlisted forward proxy sidecar (Node script embedded in `egress-proxy.ts`) on an internal Docker network. The agent container has no direct internet route, gets proxy env vars and `NODE_USE_ENV_PROXY=1`, and the proxy enforces host/port allowlists (including `*.domain` wildcards) and blocks private/reserved IPs and DNS answers resolving to them. HTTP and CONNECT are supported; allow/deny events are written to `egress/egress.log` and summarized in the audit log. `--allow-network` is an explicit unsafe opt-in.
- **Git guard:** POSIX wrapper mounted at `/usr/local/bin/git`; blocks pushes unless `--allow-push` and destination matches `--allow-remote`, blocks force/mirror/all/tags/delete/`+refspec`, and blocks `git remote add` outside allowlist.
- **Credentials:** explicit `--env NAME` passthrough only; values redacted from plan/audit; no token broker yet (planned).
- **Trusted config pinning/watcher:** `--profile trusted --trusted-baseline <sbom>` fails closed on agent surface changes and audits `trusted_baseline_checked`; a polling watcher stops the session and audits `trusted_config_changed` if agent files change while it runs.
- **Audit:** hash-chained JSONL (`session_created`, `workspace_prepared`, `trusted_baseline_checked`, `trusted_config_changed`, `sandbox_planned`, `egress_proxy_started`, `egress_summary`, `session_finished`) verifiable with `airlock audit verify`; `run.json`, `quarantine/manifest.json`, `egress.log`.
- **Agent support:** named commands for `claude`, `codex`, `gemini`, `cursor-agent`, `opencode`, `aider`, plus `--agent custom --command` override; bring an agent image (see `docker/agent.Dockerfile`).

## Phase 3 — Detection & response (planned)

- Headless browser DOM visibility diff for accurate hidden-content detection.
- Scoped short-lived token broker + interactive approval CLI/TUI; lethal-trifecta taint policy; policy profiles.
- Incident scanner for AI Hulud and similar IOCs with safe remediation runbooks (do not revoke tokens before checking for revocation-triggered wipe payloads).
- Plugin/skill/MCP scanner with Sigstore verification; signed community IOC/rule feed.
- Local ML classifier sidecar (advisory only; never the primary control).
- Email attachments/connectors (PDF/image/OCR), packaged npm/Docker distribution, GUI/IDE editor watchers.

## Threat model & assumptions

**In scope:** untrusted web pages, emails, markdown/HTML, repository agent configurations, hooks, rules, tasks, workflows, and scripts consumed by AI coding agents; SSRF against the URL fetcher; accidental execution and credential/network exfiltration when an agent opens an untrusted repo or processes untrusted content; agent-facing configuration tampering.

**Out of scope for v0.2.x:** compromised official GitHub Action runner or host OS; network attacker capable of DNS rebinding against `fetchUrlSanitized` (the fetcher validates and pins the connection, and the Safe Runner proxy resolves/connects to validated addresses); vendor-hosted agent vulnerabilities (Kiro-like) where the execution environment is not controlled by Airlock; malware in binary attachments; arbitrary malicious processes that deliberately bypass PATH wrappers and invoke `/usr/bin/git` directly when network is explicitly opened; TLS body DLP (proxy enforces host/port allowlists only); attacks relying purely on natural-language semantic manipulation when no capability controls are enabled.

**Non-goals:** replacing a general-purpose EDR/antivirus/SIEM; storing or sending telemetry to a cloud by default (everything is local-first); patching third-party agent hosts.
