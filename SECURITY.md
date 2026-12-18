# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (current MVP) | ✅ |
| Older / unpublished forks | ❌ |

Airlock is a security tool, and we take reports about Airlock itself seriously.

## Reporting a vulnerability in Airlock

**Please do not open a public GitHub issue, discussion, or pull request for security vulnerabilities.**

Use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** (GitHub Security Advisories).
3. Include:
   - affected version/commit and component (CLI, MCP server, sanitizer, scanner, rules),
   - reproduction steps or a minimal proof of concept,
   - impact and realistic attack scenario,
   - any suggested fix or mitigation.

If private reporting is unavailable, contact the maintainer privately via GitHub (@manustik).

We aim to acknowledge reports within a few working days and coordinate disclosure. Please give us a reasonable chance to fix the issue before public disclosure.

## Scope

In scope:

- Prompt-injection sanitizer/detector bypasses (e.g., hidden HTML/CSS/email/Unicode/Base64 content that reaches sanitized output as trusted content).
- SSRF or denial-of-service bugs in `safe_fetch` / `fetchUrlSanitized`.
- Repository scanner bypasses (hooks/tasks/rules/large scripts missed or misclassified).
- MCP server vulnerabilities (e.g., attacker content escaping the untrusted envelope or leaking evidence into trusted summaries).
- Rule-loading bugs, path traversal, or unsafe behavior in CLI/library code.
- Vulnerabilities in our default fixtures/CI configuration.

Out of scope / known limitations (see README):

- Third-party agents, IDEs, or hosted services themselves (report those to their vendors).
- Novel semantic prompt injections that bypass regex rules when no capability controls are in place — the current MVP does not claim to solve prompt injection completely.
- DNS rebinding against the URL fetcher (documented limitation; resolution is validated before fetch but not IP-pinned).
- Regex false positives on legitimate documentation containing attack examples.
- The inert test fixtures under `test/fixtures/` (they are not real malware and are never executed).

## Handling test fixtures and malicious samples

Never include live credentials, personal data, or executable malware in issues, PRs, or fixtures. Defang domains/IPs where appropriate and clearly mark samples as inert.

## Safe harbor

We support good-faith security research on Airlock itself. If you act in good faith, avoid privacy violations, data destruction, and disruption of others' systems, and report findings privately, we will not pursue legal action or ask GitHub to take action against your account.

## Incident response reminder

If you believe a machine or repository was compromised by an agent-targeting worm (e.g., AI Hulud):

- Keep affected repositories closed in AI agents.
- On a potentially infected machine, inspect for revocation-triggered destructive payloads **before** rotating/revoking tokens; isolate the host and consult a trusted incident responder.
- Rotate tokens from a clean device, then remove injected workflows/configs and unknown repositories.
