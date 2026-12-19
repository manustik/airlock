# Contributing to Airlock

Thanks for helping make AI agents safer! Airlock is an open-source, local-first security project. Contributions of all sizes are welcome: detection rules, test fixtures from public research, sanitizer improvements, CLI/MCP features, documentation, and reviews.

Please read [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and [`SECURITY.md`](SECURITY.md) first.

## Ways to contribute

- **Detection rules + fixtures:** add a YAML rule or code detector for a new prompt-injection/exfiltration pattern or IOC. See [`docs/rules.md`](docs/rules.md).
- **Real-world samples:** add an inert fixture derived from public threat research. Never include live credentials, personal data, or executable malware.
- **Sanitizers:** improve hidden HTML/CSS/email/Unicode/Base64 handling (e.g., browser-DOM visibility diff, attachment/PDF scanning).
- **Safe Runner (Phase 2):** help design sandbox integration, hook lockdown, egress proxy, token broker, and git guard adapters.
- **Docs & tooling:** SARIF/CI examples, MCP client setup guides, release automation.
- **Review:** test pull requests, reproduce issues, and report false positives/false negatives.

Look for issues labeled `good first issue` and `help wanted`.

## Development setup

Requirements: Node.js >= 22 and pnpm.

```bash
git clone https://github.com/manustik/airlock.git
cd airlock
pnpm install
pnpm typecheck
pnpm test
pnpm build
node dist/cli.js scan repo .
```

Useful commands:

```bash
pnpm dev -- scan email test/fixtures/email-hidden.eml
pnpm dev -- scan url https://example.com
pnpm dev -- scan repo .
pnpm dev -- sbom .
pnpm dev -- run --repo . --agent custom --command echo --agent-arg hello --image node:22-alpine --dry-run
pnpm dev -- audit verify ~/.airlock/runs/<run-id>/audit.jsonl
pnpm dev -- mcp
pnpm test:watch
```

Safe Runner/egress proxy changes: tests cover workspace quarantine, sandbox argument planning, git guard wrapper, proxy allow/deny logic, and audit chain verification. If Docker or rootless Podman is available, also run a manual end-to-end sandbox/proxy test as described in [`docs/safe-runner.md`](docs/safe-runner.md#manual-integration-test) before opening a PR.

## Code style

- TypeScript ESM (`NodeNext`), strict mode. Keep changes consistent with existing patterns.
- Keep the CLI/library/MCP layers separated: core logic in `src/core/`, wiring in `src/cli.ts` and `src/mcp/server.ts`.
- Prefer small dependencies; security-sensitive code should use Node built-ins/well-maintained libraries.
- Never print attacker-controlled content to a model or terminal without converting it to a safe display string (`sanitizeForDisplay`) or keeping it inside the untrusted envelope.
- Add comments only when behavior is non-obvious.
- Code, variable names, commit messages, and technical documentation are in **English**.

## Tests

- Add regression tests for every bug fix or feature using Vitest. Tests live in `test/`.
- Add fixtures under `test/fixtures/` (inert samples only).
- For scanner/config changes, create temporary repositories with `fs.mkdtemp` instead of committing live hooks or huge scripts.
- Run `pnpm typecheck && pnpm test && pnpm build` before opening a PR.

## Adding detection rules

See [`docs/rules.md`](docs/rules.md). A rule PR should include:

1. YAML rule (and/or code-detector test).
2. A test fixture and positive/negative tests.
3. Updated rule table in `docs/rules.md` and `CHANGELOG.md`.
4. Note of any known false-positive tradeoffs.

Avoid catastrophic regex backtracking: bound whitespace quantifiers and test rules against large files (the repository tests include a > 1 MB whitespace-heavy loader fixture).

## Pull requests

- Keep PRs focused and describe **why** the change is needed.
- Use conventional commit-style titles when possible (e.g., `feat(rules): detect a new AI Hulud marker`, `fix(html): strip hidden CSS classes`).
- Link related issues (`Fixes #123`).
- Update docs and `CHANGELOG.md` for user-facing changes.
- CI must pass (`typecheck`, `test`, `build`, dependency audit, publish-safety check, CLI smoke test).
- Pull requests touching `.github/**`, `scripts/**`, `rules/**`, `src/**`, `test/**`, dependency manifests/lockfiles, `SECURITY.md`, `RELEASING.md`, or config files are guarded by the `security-guard` check. After the maintainer reviews those sensitive changes, they add the `security-approved` label and re-run the Security guard workflow; this is expected, not a failure of your PR.
- Maintainers review security-sensitive changes carefully; expect follow-up questions.
- Do not add npm lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`, `prepack`, etc.); `pnpm verify:publish-safety` must pass. See [`RELEASING.md`](RELEASING.md).
- The package is scoped as `@manustik/airlock`; the CLI binary remains `airlock`.

## Security issues

Do not report vulnerabilities in Airlock through public issues or PRs. Follow [`SECURITY.md`](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
