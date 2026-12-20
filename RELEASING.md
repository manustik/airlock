# Releasing Airlock

Releases are performed manually by the maintainer from a reviewed `main`. CI never publishes packages, modifies protected tags, or has access to npm credentials.

## Versioning

Airlock follows [Semantic Versioning](https://semver.org/):

- **Patch** (`0.1.x`): security fixes, rule/fixture updates, documentation fixes, backwards-compatible bug fixes.
- **Minor** (`0.x.0`): backwards-compatible features, new sanitizers/detectors/tools, new roadmap milestones.
- **Major** (`x.0.0`, or `1.0.0` once stable): breaking CLI/JSON/SARIF/MCP/library changes or major architecture milestones.

Update `CHANGELOG.md`, `package.json` version, and the supported versions table in `SECURITY.md` when applicable.

## Pre-release checklist

Run from a clean checkout of `main` after required checks pass:

```bash
git switch main
git pull --ff-only origin main
pnpm install --frozen-lockfile
pnpm audit --audit-level=high
pnpm typecheck
pnpm test
pnpm build
pnpm benchmark:corpus
pnpm verify:publish-safety
node dist/cli.js scan repo . --fail-on high
node dist/cli.js --version
```

Also verify:

- [ ] `CHANGELOG.md` has the release entry and date.
- [ ] New rules/detectors have fixtures, tests and docs (`docs/rules.md`, README objective/roadmap status if needed).
- [ ] Security-sensitive changes were reviewed; no secrets, tokens, or private data are in the repository, release notes, or artifacts.
- [ ] `pnpm verify:publish-safety` passes (no lifecycle scripts, allowlisted files, registry-only dependencies, CLI binary present).
- [ ] Dependency audit is clean or any residual advisory is documented with rationale.
- [ ] `LICENSE`, `SECURITY.md`, and `SECURITY.md` supported versions are up to date.

## Tag and GitHub release

Release tags must match `v*` (for example `v0.2.0`); the `refs/tags/v*` ruleset protects them against deletion and updates.

```bash
git tag -a v0.2.0 -m "v0.2.0"
git push origin v0.2.0
gh release create v0.2.0 --title "v0.2.0" --notes-file CHANGELOG.md --verify-tag
```

Use the relevant section of `CHANGELOG.md` as release notes and highlight any security fixes or breaking changes.

## npm publishing (when applicable)

Only publish from a clean, reviewed `main` after the checklist above. The npm package is scoped as **`@manustik/airlock`** (the unscoped `airlock` name is already taken on npm); the CLI binary is still `airlock`.

1. Confirm the intended package version and that the `@manustik` npm scope is owned by the maintainer/account (the maintainer must be logged in with 2FA).
2. Build locally with `pnpm build` (there is no `prepack` lifecycle script; the package must be inert).
3. Inspect the tarball contents before publishing:

   ```bash
   npm pack --dry-run
   npm pack
   tar -tzf manustik-airlock-<version>.tgz
   ```

   Confirm it contains only `package/package.json`, `package/dist/**`, `package/rules/**`, `package/README.md`, and `package/LICENSE`.
4. Publish manually with npm 2FA and provenance enabled, from the maintainer's machine:

   ```bash
   npm publish --provenance --access public
   ```

   There is no `NPM_TOKEN` in GitHub Actions or repository secrets. Do not add one.
5. Verify the published tarball/version, create the GitHub release, and update `CHANGELOG.md`/`SECURITY.md` as needed.

## Post-release

- Verify the GitHub release, tag protection, and CI status on `main`.
- Announce security fixes clearly with credit to reporters (unless anonymous).
- Monitor Dependabot and private vulnerability reports; follow `SECURITY.md` for coordinated disclosure.
