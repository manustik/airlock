# Incident response scanner

`airlock incident scan` helps triage suspected AI Hulud or similar agent-worm compromises across a repository and a home directory. It is read-only: it reports findings and a prioritized runbook, and never deletes files, changes git remotes, or revokes credentials automatically.

## Usage

```bash
airlock incident scan .
airlock incident scan /path/to/repo --home /path/to/home
airlock incident scan . --home ~ --json
```

The scanner checks:

- all repository agent surfaces with the normal Airlock detectors/rules (hooks, auto-run tasks/rules, workflows, large `.github` loader scripts, MCP/plugin/skill configs, prompt-injection/IOC rules),
- `.git/config` remotes for known exfiltration domains (for example `gitcopies.com` or AI Hulud C2 hosts),
- host markers such as `.cheopis`, `.cache/cheopis`, `.config/cheopis` and `~/.github/setup.js`,
- agent configuration surfaces under the provided `--home` directory.

It exits `1` when high or critical findings are present and `0` otherwise.

## Safe remediation runbook

The scanner prints this runbook with every result. The most important rule is first:

> **Do not revoke tokens or credentials before inspecting the host for revocation-triggered wipe payloads.** AI Hulud and similar worms may delete or overwrite files when tokens are revoked. Isolate first, preserve evidence, then rotate from a clean device.

1. Isolate the affected machine/repository from the network without deleting files or revoking tokens yet.
2. Inspect for destructive or revocation-triggered wipe payloads (for example `DontRevokeOrItGoesBoom:` markers, dangerous home-directory deletes) and back up or snapshot evidence first.
3. Review recovery shell profiles, agent configs, hooks/tasks/rules, GitHub workflows/actions, git remotes and recent commits for unexpected changes.
4. After the wipe/destructive payload is ruled out or neutralized, revoke and rotate tokens, passwords, SSH keys, npm/cloud credentials and active sessions from a separate clean device.
5. Remove injected hooks, workflows, actions, remotes and loader scripts; restore trusted agent configuration and update approved SBOM baselines.
6. Check GitHub/cloud audit logs for exfiltration repositories or pushes, monitor for follow-up activity, and re-scan after cleanup.
7. If a credential stealer executed, consider restoring the host from a clean image before reconnecting it to trusted services.

## Synthetic test coverage

`test/incident.test.ts` creates temporary repositories/home directories with inert AI Hulud-derived fixtures, a malicious remote line and a `.cheopis` marker. It verifies detection and runbook behavior without executing any fixture, and verifies that clean paths produce no findings.
