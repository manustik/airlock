# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.x (current MVP) | ✅ |
| 0.1.x | Best effort / upgrade recommended |
| Older / unpublished forks | ❌ |

Airlock is a security tool, and we take reports about Airlock itself seriously.

## Reporting a vulnerability in Airlock

**Please do not open a public GitHub issue, discussion, or pull request for security vulnerabilities.**

Use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab (<https://github.com/manustik/airlock/security>).
2. Click **Report a vulnerability** (GitHub Security Advisories).
3. Include:
   - affected version/commit and component (CLI, MCP server, sanitizer, scanner, rules),
   - reproduction steps or a minimal proof of concept,
   - impact and realistic attack scenario,
   - any suggested fix or mitigation.

Please give us reasonable time to investigate and release a fix before public disclosure. We aim to acknowledge reports within a few working days and agree on a disclosure timeline (usually up to 90 days). Credit is given in the advisory and release notes unless you prefer to stay anonymous.

## Scope

In scope:

- Prompt-injection sanitizer/detector bypasses (e.g., hidden HTML/CSS/email/Unicode/Base64 content that reaches sanitized output as trusted content).
- SSRF or denial-of-service bugs in `safe_fetch` / `fetchUrlSanitized`.
- Repository scanner bypasses (hooks/tasks/rules/large scripts missed or misclassified).
- MCP server vulnerabilities (e.g., attacker content escaping the untrusted envelope or leaking evidence into trusted summaries).
- Rule-loading bugs, path traversal, or unsafe behavior in CLI/library code.
- Safe Runner sandbox/egress proxy/git guard/audit log vulnerabilities (e.g., network or filesystem isolation bypass, allowlist bypass, private-IP proxy bypass, push guard bypass, audit chain tampering, secret leakage in plans/audit/logs).
- Vulnerabilities in our default fixtures/CI configuration and published package contents.

Out of scope / known limitations (see README):

- Third-party agents, IDEs, or hosted services themselves (report those to their vendors).
- Novel semantic prompt injections that bypass regex rules when no capability controls are in place — the current MVP does not claim to solve prompt injection completely.
- DNS rebinding against the URL fetcher (documented limitation; resolution is validated before fetch but not IP-pinned).
- Regex false positives on legitimate documentation containing attack examples.
- The inert test fixtures under `test/fixtures/` (they are not real malware and are never executed).

## How the repository and releases are protected

### Repository governance

- `main` is protected by active repository rulesets:
  - changes go through a pull request, require the `check` and `security-guard` status checks, require an up-to-date branch and resolved review conversations, and dismiss stale reviews on new pushes;
  - force pushes and branch deletion are blocked;
  - merge commits are disabled; squash and rebase merges are allowed, and head branches are deleted automatically.
- Release tags matching `refs/tags/v*` are protected against deletion and updates.
- Only the maintainer (@manustik) has write access; external contributors work from forks. The single maintainer retains an explicit admin bypass on the `main` ruleset for maintenance pushes; external contributors cannot bypass rules and must use pull requests with the required checks. CODEOWNERS assigns `@manustik` as owner of the repository.
- GitHub Discussions is enabled for questions and ideas; the wiki is disabled so documentation lives in reviewed files.
- Secret scanning, push protection, non-provider pattern detection, validity checks and private vulnerability reporting are enabled. Dependabot alerts, automated security fixes and weekly Dependabot PRs for npm and GitHub Actions are enabled.

### GitHub Actions

- Default workflow permissions are **read-only**; Actions cannot create or approve pull requests. Every workflow declares its own least-privilege `permissions`.
- Every third-party action used by workflows is pinned to a full commit SHA, and repository-level "require SHA pinning" enforcement is enabled.
- Pull request workflows run from forks without repository secrets; no workflow uses `pull_request_target`. CI runs typecheck, tests, build, dependency audit, publish-safety checks and the repository self-scan. No workflow checks out or executes pull request code in a privileged context.
- A **base-branch security guard** (`.github/workflows/security-guard.yml`, required status check `security-guard`) runs with `workflow_run` from the protected default branch after `CI` finishes on a pull request, so a PR cannot change the guard for itself. It never checks out or executes pull request code, has no third-party actions and no repository secrets; it uses the API with read-only permissions (plus `checks: write` only to publish its own `security-guard` check run on the PR head commit). It reads the PR's changed file list and labels and fails if the PR touches `.github/**`, `scripts/**`, `rules/**`, `src/**`, `test/**`, `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `tsconfig.json`, `vitest.config.ts`, `SECURITY.md`, `RELEASING.md` or `.npmrc` until the maintainer has reviewed those changes and added the `security-approved` label. External contributors cannot add labels. After adding the label, the maintainer re-runs the Security guard workflow (`gh run rerun <run-id>`) to publish the passing check.
- Dependency audit (`pnpm audit --audit-level=high`) runs in CI, and Dependabot PRs need the same review and checks as any other change.
- No workflow publishes to npm or pushes release artifacts. Releases are published manually by the maintainer from a reviewed `main` with npm 2FA; there is no `NPM_TOKEN` in CI.

### Safe Runner (v0.2.0)

- Workspace copies exclude secret-like paths (`.env*` except examples, `.ssh`, `.aws`, `.npmrc`, `.netrc`, `.git-credentials`, private keys) and are not mounted back into the host.
- No host home, SSH keys, cloud credentials, Docker socket, or agent configs are mounted; only explicit `--env NAME` passthrough values are provided and are redacted from plans/audit.
- Default network is `none`; `--allow-domain` uses an internal Docker network with an allowlisted forward proxy sidecar that blocks private/reserved IP targets and DNS answers. `--allow-network` is an explicit unsafe opt-in.
- The git wrapper blocks push/remote changes unless explicitly allowed via `--allow-push`/`--allow-remote`; audit logs are hash-chained and verifiable with `airlock audit verify`.
- Known limitations are documented in `README.md` and `docs/safe-runner.md` (PATH-wrapper git guard can be bypassed by invoking `/usr/bin/git` directly if network is explicitly opened; no scoped token broker or interactive approval UI yet; no TLS body DLP; container isolation depends on Docker/rootless Podman and host kernel).
- DevOps hygiene: `pnpm audit --audit-level=high` runs in CI; agent images must not bake host credentials or tokens; build images from reviewed `docker/agent.Dockerfile` templates and pin agent CLI versions.

### Limits of in-repo CI

Workflows live in this repository, so a pull request can propose changes to them. External contributors cannot merge or push to `main`, and the required `security-guard` check runs from the base branch and requires the `security-approved` label for CI/security/source/rules/test/dependency files. That makes CI tampering an explicit, reviewed maintainer decision rather than a silent bypass. A self-hosted "auto-restore" workflow would not be a real security boundary because anyone able to merge workflow changes could disable it first. On a personal-account repository the rulesets API does not provide organization-level "workflows from another repository" enforcement; if Airlock moves to an organization, requiring a workflow from a separate org-owned repository is a recommended next hardening step.

The ultimate protection is that CI has no publishing rights: even a tampered CI run cannot publish a package or modify protected release tags.

### npm publishing (when applicable)

- Published packages are inert: no `preinstall`, `install`, `postinstall`, `prepare`, `prepack`, `prepublish`, `prepublishOnly`, `postpack` or `postpublish` lifecycle scripts. This is enforced in CI by `scripts/check-publish-safety.mjs` (`pnpm verify:publish-safety`).
- The package uses an explicit `files` allowlist (`dist`, `rules`, `README.md`, `LICENSE`) and registry-only dependency specifiers.
- Releases are built from a clean, reviewed `main`; see [`RELEASING.md`](RELEASING.md).

## Handling test fixtures and malicious samples

Never include live credentials, personal data, or executable malware in issues, PRs, or fixtures. Defang domains/IPs where appropriate and clearly mark samples as inert.

## Safe harbor

We support good-faith security research on Airlock itself. If you act in good faith, avoid privacy violations, data destruction, and disruption of others' systems, and report findings privately, we will not pursue legal action or ask GitHub to take action against your account.

## Incident response reminder

If you believe a machine or repository was compromised by an agent-targeting worm (e.g., AI Hulud):

- Keep affected repositories closed in AI agents.
- On a potentially infected machine, inspect for revocation-triggered destructive payloads **before** rotating/revoking tokens; isolate the host and consult a trusted incident responder.
- Rotate tokens from a clean device, then remove injected workflows/configs and unknown repositories.
