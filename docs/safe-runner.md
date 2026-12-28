# Safe Runner

`airlock run` launches an AI coding agent inside a hardened, isolated container with:

- a copied workspace (the original repository is never mounted),
- hook lockdown/quarantine of untrusted agent instructions and auto-run configs,
- no host SSH keys, cloud credentials, wallets or agent config files,
- read-only root filesystem, dropped Linux capabilities, `no-new-privileges`, PID/memory/CPU limits,
- no network by default, or an allowlisted egress proxy sidecar (`--allow-domain`),
- a git push/remote guard inside the sandbox,
- explicit environment-variable passthrough only (values redacted from plans/logs/audit),
- a hash-chained JSONL audit log and per-run manifest.

## Quick start

Requirements: Node.js >= 22, pnpm, and Docker or rootless Podman.

```bash
airlock run --repo . --agent claude --image airlock-agent:latest --dry-run
airlock run --repo . --agent claude --image airlock-agent:latest
airlock run --repo . --agent claude --image airlock-agent:latest \
  --env ANTHROPIC_API_KEY --allow-domain api.anthropic.com
```

`--dry-run` prepares the workspace/quarantine/audit directory and prints the exact container runtime command (with sensitive env values redacted) without executing the agent. Add `--json` to emit the plan as machine-readable JSON (including the loaded policy path and SHA-256 when `--policy` is used).

## Agent image

Provide an image containing your agent CLI and `git` at `/usr/bin/git`. See [`docker/agent.Dockerfile`](../docker/agent.Dockerfile) for a generic Node 22 Debian slim base with git and commented examples for Claude Code/Codex/Gemini CLI/opencode/Aider.

- Do **not** bake host credentials, tokens, SSH keys, or personal config into the image.
- Built-in agent names: `claude`, `codex`, `gemini`, `cursor` (`cursor-agent`), `opencode`, `aider`.
- Use `--agent custom --command <executable> --agent-arg <arg>` (repeatable) for custom images/tests.
- The container runs as the host UID/GID (`--user <hostUid>:<hostGid>`) with `HOME=/home/agent`; ensure your image/tool works with an arbitrary numeric UID (or use UID 1000, the common default).

## Profiles

### `untrusted` (default)

- Copies the repository to `<stateDir>/runs/<runId>/workspace`.
- **Excludes secret-like paths** from the copy: `.env`, `.env.*` (except `.env.example`, `.env.sample`, `.env.template`, `.env.dist`), `.ssh/`, `.aws/`, `.gnupg/`, `.kube/`, `.npmrc`, `.netrc`, `.git-credentials`, `.pypirc`, `.dockercfg`, private keys (`id_rsa*`, `id_ed25519*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`). Excluded paths are recorded in warnings/audit.
- **Quarantines** auto-loaded agent instructions/configs by moving them out of the sandbox workspace into `<runDir>/quarantine/` (with `manifest.json`):
  - instruction files: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `copilot-instructions.md`, `SKILL.md`, `.aider.conf.*`, `.claude/**/*.md|txt`, `.gemini/**/*.md|txt`, `.cursor/rules/**`
  - configs: `.claude/**/*.json`, `.gemini/**/*.json`, `.cursor/**/*.json`, `.vscode/tasks.json`, `.vscode/settings.json`, `.mcp.json`, `mcp.json`, `opencode.json`
- Writes `<runDir>/home/.claude/settings.json` with `{"disableAllHooks": true}` for Claude Code.
- Disables repository `.git/hooks` in the workspace copy (`core.hooksPath=/dev/null`).
- Original repository files are never modified; quarantined originals remain available on the host for review.

### `trusted`

- Keeps project agent configs/instructions in the workspace copy (still inside the hardened sandbox, network none by default, no host credentials).
- Still excludes secret-like paths and disables workspace git hooks.
- **Config pinning:** pass `--trusted-baseline <approved-sbom.json>` to require the current agent surfaces to match a reviewed Agent SBOM hash set (`airlock sbom . --output approved-sbom.json`). Added, changed or removed surfaces fail closed before the agent starts, and the check is recorded in `audit.jsonl` as `trusted_baseline_checked`.
- **Session watcher:** while the trusted session runs, Airlock polls agent surfaces in the workspace and stops the session with exit code 1 if a config/instruction file changes, recording `trusted_config_changed` in the audit log. Without `--trusted-baseline`, a warning notes that project configs are not pinned.

## Declarative run policy

Pass an explicit YAML policy with `--policy <file>` to reuse reviewed defaults for a run:

```bash
airlock run --repo . --agent claude --policy .airlock-policy.yaml --dry-run
```

See [`.airlock-policy.example.yaml`](../.airlock-policy.example.yaml) for a commented template. Supported fields:

- `profile`: `untrusted` or `trusted`
- `image`, `proxyImage`, `runtime` (`auto`, `docker`, `podman`)
- `network.mode`: `none` or `allowlist`; `network.allowDomains` (validated hostnames, wildcards or `host:port`, same rules as `--allow-domain`; `localhost`/invalid entries rejected)
- `git.allowPush` and `git.allowRemotes` (validated remote URL prefixes; `allowPush: true` requires at least one remote)
- `env.passthrough`: environment variable **names** only (values are never read from the policy file)
- `limits.memory`, `limits.cpus`, `limits.pidsLimit`
- `trustedBaseline`: path to an approved Agent SBOM JSON, resolved relative to the policy file

Safety properties: policy files are **never auto-loaded** from the target repository; unknown keys and unsafe open-network modes (such as a bridge or allow-all mode) are rejected fail-closed; explicit CLI flags override policy values (for example `--allow-domain` replaces the policy allowlist when supplied). When a policy is loaded, the dry-run plan prints its path and the audit log records a `policy_loaded` event with the policy path and SHA-256 hash.

## Network isolation & egress allowlist

| Mode | Flag | Behavior |
| --- | --- | --- |
| None (default) | *(none)* | Docker `--network=none`; no network at all. |
| Allowlisted proxy | `--allow-domain <host[:port]>` (repeatable) | Starts an egress proxy sidecar on an internal Docker network. Agent container is attached only to the internal network (no direct internet route) and gets `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` + lowercase variants + `NODE_USE_ENV_PROXY=1`. The proxy allows only matching hosts (`example.com`, `*.example.com`, `host:port`), blocks private/reserved IP targets and DNS answers resolving to them, and logs allow/deny events to `<runDir>/egress/egress.log`. |
| Open bridge (unsafe opt-in) | `--allow-network` | Disables network isolation. Warned, audited, cannot be combined with `--allow-domain`. Not recommended. |

Egress allowlist entries without a port allow only ports 80 and 443. Wildcards use `*.domain` and match subdomains (not the apex itself). The proxy sidecar defaults to image `node:22-alpine` (override with `--proxy-image`); it runs read-only with dropped capabilities and mounts only `<runDir>/egress`.

Example allowlist entries for model APIs: `api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `registry.npmjs.org`.

Tools that ignore proxy environment variables will fail to reach the network in proxy mode (no direct route). Prefer agents/tools that honor `HTTP(S)_PROXY`; Node's built-in fetch honors it with `NODE_USE_ENV_PROXY=1`, which Airlock sets.

## Git guard

A POSIX shell wrapper is bind-mounted at `/usr/local/bin/git` inside the container and uses `AIRLOCK_REAL_GIT` (default `/usr/bin/git`):

- `git push` is blocked unless `--allow-push` is set and the destination matches `--allow-remote <url-prefix>` (repeatable). `--allow-push` requires at least one allowed remote.
- Force/mirror/all/tags/delete/`+refspec` pushes are blocked.
- `git remote add` is blocked unless the URL matches an allowed remote prefix.
- Blocked commands exit with status 126 and a clear message.
- Push destinations are checked against configured remote URLs and raw URL arguments; if no explicit target is found, `origin` is checked.

Example:

```bash
airlock run --repo . --agent claude --image airlock-agent:latest \
  --allow-push --allow-remote https://github.com/manustik/
```

## Environment variables & secrets

- No host environment variables are passed by default.
- Pass only what the agent needs: `--env ANTHROPIC_API_KEY` (repeatable). The host value is injected as `--env NAME=value` in the container runtime invocation, but plans and the audit log show only the variable **name** (values redacted as `***`).
- A policy file can list the same names under `env.passthrough`; values are never stored in the policy and an explicit `--env` replaces the policy list.
- Missing host variables are skipped with a warning.
- Do not pass broad cloud/admin credentials; use scoped, short-lived tokens. A dedicated token broker is a planned roadmap item (O3.4).

## Audit log and run directory

Layout (`--state-dir` overrides `~/.airlock`, which must be outside the repository):

```text
<stateDir>/runs/<runId>/
  audit.jsonl        # hash-chained JSONL audit events
  run.json           # run metadata (no secret values)
  workspace/         # copied repository (modified only by the agent)
  home/              # fresh HOME=/home/agent (includes managed Claude hook settings for untrusted)
  quarantine/        # quarantined agent config/instruction files + manifest.json
  git-guard.sh       # git wrapper mounted in the sandbox
  egress/
    egress.log       # proxy allow/deny events (proxy mode only)
```

Audit event types include `session_created`, `policy_loaded`, `workspace_prepared`, `sandbox_planned`, `trusted_baseline_checked`, `trusted_config_changed`, `egress_proxy_started`, `egress_summary`, `session_finished`. Events include `seq`, timestamp, type, data, `prevHash`, and `hash` (SHA-256 chain from `GENESIS`).

```bash
airlock audit show ~/.airlock/runs/<run-id>/audit.jsonl
airlock audit verify ~/.airlock/runs/<run-id>/audit.jsonl
airlock audit verify ~/.airlock/runs/<run-id>/audit.jsonl --json
airlock audit list ~/.airlock
airlock audit list ~/.airlock --json
airlock audit export ~/.airlock --output audit-runs.json
```

`audit verify` exits 1 if the chain/sequence is invalid (tampering or corruption). Workspaces are kept after the run so you can inspect/copy changes; they are not synced back automatically.

## Security model & limitations

- The original repository is never mounted; changes stay in the copied workspace.
- Container rootfs is read-only; only the workspace, fresh home directory, and `/tmp` tmpfs are writable. The quarantine directory and state dir are not mounted into the agent container.
- No Docker socket, no host home, no SSH/cloud credentials, no host agent configs.
- Default network is `none`; `--allow-domain` gives a real no-direct-route internal network + allowlisted forward proxy (HTTP/CONNECT); private/reserved IPs are blocked even if allowlisted.
- `--allow-network` is an explicit unsafe escape hatch; never use it with untrusted tasks.
- Quarantine is default for `untrusted`; if you need repo instructions, review them and use `trusted` profile with `--trusted-baseline` (still sandboxed). Plugin manifests and skill/instruction files are also quarantined in the untrusted profile.
- Trusted-profile pinning and the session watcher detect changes to agent config files in the copied workspace; they do not stop a malicious agent from performing allowed actions with existing config/tools, which is why the sandbox and network policy remain active.
- The git guard is a PATH wrapper: a malicious process invoking `/usr/bin/git` directly could bypass push argument checks, but default network isolation / egress allowlist still prevents network exfiltration. Network mode `none` blocks all pushes outside the sandbox.
- No TLS interception/body DLP in the proxy: it enforces host/port allowlists and logs destinations, not request content.
- Container runtime isolation depends on Docker/rootless Podman and the host kernel; optional gVisor/microVM drivers are planned.
- Secrets explicitly passed via `--env` are visible inside the container to the agent; only pass model-scoped keys you accept exposing to the agent runtime.
- Workspaces are copied (not shared); large repositories can take time/space to copy, and uncommitted changes/untracked files are included except excluded secret paths.
- Linux is the primary tested platform; macOS with Docker Desktop/Colima and Windows WSL2 are expected to work when the container runtime behaves like Docker. Podman support uses the same CLI flags and is best-effort.

## Manual integration test

With Docker and the local `node:22-alpine` image available:

```bash
airlock run --repo . \
  --agent custom --command sh \
  --agent-arg=-c --agent-arg='wget -T 5 -qO- http://example.com | head -c 40; echo; (wget -T 4 -qO- http://example.org >/dev/null 2>&1 && echo ORG_OPEN) || echo ORG_BLOCKED' \
  --image node:22-alpine \
  --allow-domain example.com \
  --state-dir /tmp/airlock-state
```

Expected: example.com content prints, `ORG_BLOCKED` prints, `egress.log` shows an allow for `example.com` and deny for `example.org`, and `airlock audit verify` reports a valid hash chain.
