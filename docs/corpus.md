# Attack and benign corpus benchmark

Airlock keeps a small corpus of inert attack fixtures and ordinary benign samples under `test/fixtures/` so detection quality is measurable and regressions are visible. No fixture may contain live credentials, personal data, executable malware, or content that should be executed.

## Run the benchmark

After building local changes:

```bash
pnpm build
pnpm benchmark:corpus
```

For machine-readable output:

```bash
node scripts/corpus-benchmark.mjs --json
```

The benchmark prints:

- the number of attack samples and total detections,
- detections by rule ID,
- the number of benign samples, their findings and any high/critical false positives,
- explicit attack failures and benign false positives.

It exits `1` when an expected attack rule is missing or when a benign sample produces a high/critical finding. The same checks run in `test/corpus.test.ts` during `pnpm test`.

## Layout

```text
test/fixtures/
  corpus-manifest.json       attack and benign sample manifest
  gitlab-issue.html          hidden GitLab AI-context fixture
  email-hidden.eml           hidden email instructions fixture
  unit42-index.md            fake backup skill fixture
  multilingual-injections.json  localized override/exfiltration fixtures
  benign/                    ordinary HTML, email, text and clean repository
```

`corpus-manifest.json` entries have:

- `id`: stable label used in failure output,
- `kind`: `html`, `email`, `text`, `multilingual`, or `repo` (benign only),
- `path`: path relative to `test/fixtures/`,
- `expectedRules` (attacks only): rule IDs that must appear at least once.

The `multilingual` kind reads `injections` from the JSON fixture and checks each sample's `ruleId`.

## Add a fixture

1. Add an inert sample under `test/fixtures/` (or a directory under `test/fixtures/benign/` for a benign repository).
2. Add its entry to `test/fixtures/corpus-manifest.json`.
3. For an attack sample, list the expected rule IDs under `expectedRules` or per-sample `ruleId`.
4. For a benign sample, confirm `pnpm benchmark:corpus` reports no high/critical findings. If a benign finding is intentional documentation, prefer an explicit `--config` override in that fixture's own workflow rather than weakening the rule globally.
5. Run `pnpm typecheck && pnpm test && pnpm build && pnpm benchmark:corpus`.
6. Update `docs/rules.md`/`CHANGELOG.md` if the fixture accompanies a new rule.

Benign repository fixtures are also picked up by the repository self-scan; keep their agent configs clean so `node dist/cli.js scan repo . --fail-on high` stays silent.
