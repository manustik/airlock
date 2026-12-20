# GitHub Action

Airlock ships a composite action at the repository root. It builds the local CLI, runs `scan repo` in SARIF 2.1.0 format, writes the report to a configurable path and exposes the Airlock exit code:

```yaml
- name: Scan agent configuration
  id: airlock
  uses: manustik/airlock@v0.2.0
  with:
    path: .
    sarif-file: airlock.sarif
    fail-on: high
    config: .airlock.yaml
    baseline: approved-sbom.json
    diff: origin/main...HEAD
```

The action is self-contained: it uses only shell steps, installs the pinned pnpm version if needed, builds the CLI from the action checkout and returns the scan exit code. It does not require a prebuilt binary or extra workflow actions.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Repository directory to scan, relative to the workspace or absolute. |
| `sarif-file` | `airlock.sarif` | Where to write the SARIF report, relative to the workspace or absolute. |
| `fail-on` | `high` | Severity threshold that returns exit code 1 (`critical`, `high`, `medium`, `low`, `info`, or `never`). |
| `config` | empty | Optional explicit Airlock YAML config path. Repo configs are never auto-loaded. |
| `baseline` | empty | Optional approved Agent SBOM baseline JSON to flag new/changed/removed agent files. |
| `diff` | empty | Optional git revision range; scans only agent files changed in that range. |
| `rules` | empty | Optional extra rule file or directory; separate multiple paths with commas or newlines. |
| `skip-build` | `false` | Set to `true` only when the action checkout already contains `dist/cli.js`. |

## Outputs

| Output | Description |
| --- | --- |
| `sarif-file` | Absolute path of the generated SARIF report. |
| `exit-code` | Airlock exit code: `0` clean/under threshold, `1` findings reached `fail-on`, `2` error. |

## Code scanning workflow example

Upload the SARIF report with GitHub Code Scanning even when the scan fails the threshold, then fail the job based on the action output:

```yaml
name: Airlock

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  airlock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0

      - name: Scan agent surfaces
        id: airlock
        uses: manustik/airlock@v0.2.0
        continue-on-error: true
        with:
          sarif-file: airlock.sarif
          fail-on: high
          diff: origin/main...HEAD

      - name: Upload SARIF
        if: always() && steps.airlock.outputs.sarif-file != ''
        uses: github/codeql-action/upload-sarif@107d1bed955603d0450c957e04541fd3660ec063 # v3
        with:
          sarif_file: ${{ steps.airlock.outputs.sarif-file }}

      - name: Enforce Airlock result
        if: steps.airlock.outputs.exit-code != '0'
        run: exit 1
```

For pull requests, use `fetch-depth: 0` or fetch the base branch first so `--diff` can resolve git ranges. If you only need a failing check without code scanning, omit the upload step and leave `continue-on-error` unset.

## Notes and limitations

- Treat workflows that run on untrusted pull requests as untrusted code. The action builds its own checkout and only reads the target repository; keep `permissions` minimal and do not pass secrets to the job.
- The action supports `config` and `baseline` paths but never writes to them. Review baseline files before trusting them as approved hashes.
- The action writes SARIF and returns the exit code; it does not upload artifacts or create GitHub checks by itself. Use the workflow example above or your own upload step.
