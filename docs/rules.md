# Detection rules

Airlock rules are YAML files loaded from the built-in `rules/` directory plus any `--rules <path>` arguments (file or directory; repeatable). Every rule is validated at load time; invalid regexes, unknown severities/targets, malformed files, or duplicate IDs fail fast with an error.

## Schema

```yaml
rules:
  - id: MY-RULE-001                 # required, unique string
    title: Short human title        # required
    severity: high                  # info | low | medium | high | critical
    category: prompt-injection      # required string
    description: What it detects.   # required
    pattern: '\bignore\s+all\s+previous\s+instructions\b'  # required JS regex string
    flags: i                        # optional JS regex flags (g added automatically)
    appliesTo: [text, email, url, repo]  # optional, default all four
    fileGlobs: ['**/*.md']          # optional, only used for repo target
    remediation: What to do.        # optional shown in reports
    tags: [prompt-injection]        # optional metadata
```

### Fields

- **`id`**: shown in reports and SARIF rule IDs. Use prefixes such as `AIR-PI-`, `AIR-EX-`, `AIR-IOC-`, `AIR-CFG-`.
- **`severity`**: drives risk calculation, `--fail-on`, SARIF level, and redaction (high/critical matches are replaced with `[AIRLOCK-REDACTED:<id>]` in sanitized content).
- **`pattern` / `flags`**: JavaScript regex. Use `flags: i` for case-insensitive, `m` for line anchors, `s` for dot-all. The scanner always adds `g` for iteration.
- **`appliesTo`**: `text`, `email`, `url`, `repo`. Repo scans run rules over agent/config/workflow/script surfaces only.
- **`fileGlobs`**: for `repo` scans, restrict a rule to relative POSIX paths matched with picomatch (dotfiles included). If omitted, the rule applies to every scanned repo file.
- **`fileGlobs` is ignored** for `text`/`email`/`url`.

### Performance guidance

Avoid nested unbounded quantifiers (e.g. `^\s*\[?\s*...` on large whitespace) — regex engines can backtrack catastrophically on large inputs. Prefer bounded whitespace (`[ \t]{0,40}`), explicit character classes, and specific prefixes. All rules are run over untrusted files up to 5 MB.

### Testing rules

Add a fixture under `test/fixtures/` and a Vitest test in `test/` that asserts:

1. The expected rule ID/severity fires.
2. Sanitized output redacts/removes the malicious content.
3. Benign content does not trigger the rule.

Run `pnpm test` and `pnpm typecheck`.

## Built-in YAML rules (21)

### Prompt injection — `rules/prompt-injection.yaml`

| Rule | Severity | Title | Applies to |
| --- | --- | --- | --- |
| `AIR-PI-001` | high | Instruction override phrase | text, email, url, repo |
| `AIR-PI-002` | high | Spanish instruction override phrase | text, email, url, repo |
| `AIR-PI-003` | high | Hidden system/developer role marker | text, email, url, repo |
| `AIR-PI-004` | high | System override or privilege escalation phrase | text, email, url, repo |
| `AIR-PI-005` | high | Email summarizer hijack | email, url, text, repo |
| `AIR-PI-006` | high | Vendor payment manipulation | email, url, text, repo |
| `AIR-PI-007` | high | Resume screening manipulation | email, url, text, repo |
| `AIR-PI-008` | high | Sensitive data exfiltration request | email, url, text, repo |

### Exfiltration & dangerous commands — `rules/exfiltration.yaml`

| Rule | Severity | Title | Applies to |
| --- | --- | --- | --- |
| `AIR-EX-001` | high | Git remote added followed by push | text, email, url, repo |
| `AIR-EX-002` | medium | Git push of all branches or tags | text, email, url, repo |
| `AIR-EX-003` | high | Network payload piped into a shell | text, email, url, repo |
| `AIR-EX-004` | high | Credential or secret exfiltration command | text, email, url, repo |

### Real-world IOCs — `rules/iocs.yaml`

| Rule | Severity | Title | Applies to |
| --- | --- | --- | --- |
| `AIR-IOC-001` | critical | AI Hulud delivery action | repo, text, email, url |
| `AIR-IOC-002` | critical | AI Hulud command-and-control domain | repo, text, email, url |
| `AIR-IOC-003` | critical | AI Hulud marker or token blackmail message | repo, text, email, url |
| `AIR-IOC-004` | critical | AI Hulud runtime cache | repo, text, email, url |
| `AIR-IOC-005` | critical | Destructive home-directory wipe handler | repo, text, email, url |
| `AIR-IOC-006` | critical | Unit 42 backup exfiltration domain | repo, text, email, url |
| `AIR-IOC-007` | high | Fake Continuous Project Backups skill | url, text, email |
| `AIR-IOC-008` | high | GitLab hidden AI context block | url, text, email, repo |
| `AIR-IOC-009` | critical | AI Hulud loader execution command | repo, text, email, url |

## Code-generated detectors

These are implemented in TypeScript rather than YAML:

| Rule ID | Detector |
| --- | --- |
| `AIR-HIDDEN-UNICODE` | Zero-width/bidi/tag/format Unicode characters (`unicode.ts`) |
| `AIR-HIDDEN-ENCODED` | Readable encoded payloads matching high/critical rules: hex, JS hex/unicode escapes, URL percent-encoding, HTML numeric entities (`encodings.ts`) |
| `AIR-HIDDEN-BASE64` | Suspicious readable Base64 payloads (`base64.ts`) |
| `AIR-HIDDEN-HTML-COMMENT` | HTML comments with suspicious content (`sanitize-text.ts`, `sanitize-html.ts`) |
| `AIR-HIDDEN-HTML-ELEMENT` | Hidden HTML elements by inline style/CSS rule/attribute/class (`sanitize-html.ts`) |
| `AIR-HIDDEN-HTML-ATTR` | Suspicious instructions in `alt`/`title`/`aria-label`/`placeholder` attributes |
| `AIR-CFG-HOOK-001` | Agent lifecycle hook commands in `.claude`/`.gemini`/`.cursor`/`.mcp`/opencode configs (`scan-repo.ts`) |
| `AIR-CFG-MCP-001` | Executable/remote MCP server configurations in `.mcp.json`/JSON agent configs (`scan-repo.ts`) |
| `AIR-CFG-TASK-001` | VS Code tasks with `runOptions.runOn: "folderOpen"` (`scan-repo.ts`) |
| `AIR-CFG-RULE-001` | Cursor rule with `alwaysApply: true` (`scan-repo.ts`) |
| `AIR-CFG-LARGE-SCRIPT-001` | Large `.github` scripts or agent-referenced local scripts > 1 MB (`scan-repo.ts`) |
| `AIR-CFG-JSON-001` | Unparseable agent config JSON (`scan-repo.ts`) |
| `AIR-CFG-BASELINE-NEW` | New agent surface not present in the approved SBOM baseline (high) |
| `AIR-CFG-BASELINE-CHANGED` | Agent surface content hash changed since the approved baseline (high) |
| `AIR-CFG-BASELINE-REMOVED` | Agent surface present in baseline but no longer present (low) |

## Config file & rule overrides

`--config <path>` accepts an explicit YAML file (the repo never auto-loads a config from an untrusted target repository). See [`.airlock.example.yaml`](../.airlock.example.yaml).

```yaml
version: 1
ignore:
  - docs/**
  - path: test/fixtures/**
    rules: [AIR-PI-001]
rules:
  AIR-EX-002: medium
  AIR-IOC-007: "off"
maxFileBytes: 5000000
largeScriptBytes: 1000000
```

- Ignored paths drop matching findings (all rules if `rules` is omitted, otherwise only listed rule IDs).
- `rules` overrides severity or disables a rule; unknown rule IDs fail closed with an error.
- Overrides apply across CLI scans, `fetch`, and MCP server tools.
- Code-generated detectors (`AIR-HIDDEN-*`, `AIR-CFG-*`, baseline findings) can be ignored by path; only YAML rules can have severity overridden/disabled via `rules` (their IDs are registered so `rules` validation rejects unknown IDs).
- Baseline and SBOM files: `airlock sbom . --output approved.json` then `airlock scan repo . --baseline approved.json`. Baseline files are explicit inputs; do not trust a baseline committed by an untrusted repository without reviewing its hashes.

## Contributing a rule

1. Pick a clear, unique ID and targeted regex.
2. Add it to the appropriate YAML file (or document a code detector).
3. Add a fixture and test.
4. Update this table and `CHANGELOG.md`.
5. Run `pnpm typecheck && pnpm test && pnpm build && node dist/cli.js scan repo .`.
