# CI and exit codes

Razin supports CI gating by actionable severity, non-probabilistic review priority,
and scan coverage.

## Exit code controls

```bash
# Fail if any high-severity finding exists
razin scan -r . --fail-on high --no-stdout

# Fail if review priority is 70 or above
razin scan -r . --fail-on-score 70 --no-stdout

# Either condition can fail the job
razin scan -r . --fail-on medium --fail-on-score 50 --no-stdout

# Fail if any package has incomplete coverage, or no package was evaluated
razin scan -r . --require-complete-coverage --no-stdout

# Accept a workspace that may contain no skill
razin scan -r . --allow-empty --fail-on high --no-stdout
```

## Empty scans

A scan that finds no skill exits `1`, with or without fail flags, so that a wrong
`--root` or a wrong glob cannot turn a CI gate green. Razin prints the root and the
skill globs that it searched on stderr, also with `--no-stdout` and in quiet mode. The
terminal verdict is `FAIL`, and the quiet summary record has `scanned_files: 0` and
`gate_failed: true`.

| Run | Exit code for an empty scan | Terminal verdict |
| --- | --- | --- |
| Default, or any `--fail-on` / `--fail-on-score` gate | `1` | `FAIL` |
| `--allow-empty` | `0` | `NOT SCANNED` |
| `--allow-empty --require-complete-coverage` | `1` | `FAIL` |
| `--profile audit` | `0` | `NOT SCANNED` |

- Use `--allow-empty` only where an empty workspace is expected, for example in a
  shared pipeline that also runs on repositories without skills. Razin still warns on
  stderr that nothing was scanned.
- `--allow-empty` does not satisfy `--require-complete-coverage`. That gate asks for
  proof that every package was evaluated, and an empty scan has none.
- A skill that was found but skipped (oversized, unreadable, or a symbolic link) is not
  an empty scan. It is a coverage gap: add `--require-complete-coverage` to fail on it.

## Display filters vs gating

Display filters do not alter scanner execution:

- `--min-severity`
- `--security-only`
- `--summary-only`

Gating behavior:

- `--fail-on` evaluates security findings from the full scan (after rule overrides). Informational capability inventory cannot fail this gate.
- `--fail-on-score` evaluates review priority from full findings. Priority is the strongest actionable signal, not a maliciousness probability, and does not combine correlated detector weights.
- `--fail-on-ai` evaluates the optional [AI review](ai-review.md). It fails on verdicts at or above its level, and on every skill that was not fully reviewed.
- `--require-complete-coverage` evaluates unfiltered workspace coverage. It fails on `incomplete` or `not-evaluated`, even when no security finding is present. It can be combined with the other gates.
- The `audit` profile is always non-blocking, even when fail flags are supplied or no skill is found.

Example:

```bash
# Output only medium/high rows, but still fail if any low security finding exists
razin scan -r . --min-severity medium --fail-on low --no-stdout
```

## Rule overrides and CI

`rule_overrides` in config are policy-level controls and do affect CI thresholds.

```yaml
rule_overrides:
  MCP_REQUIRED:
    max_severity: low
```

With this override, `MCP_REQUIRED` findings are capped before fail checks run.

Rule-disable controls also affect CI because disabled rules do not execute:

```yaml
rule_overrides:
  MCP_REQUIRED:
    enabled: false
```

Equivalent one-run CLI controls:

```bash
razin scan -r . --disable-rule MCP_REQUIRED
razin scan -r . --only-rules SECRET_REF --only-rules OPAQUE_BLOB
```

## Rulepack composition in CI

```bash
# Merge enterprise rules and fail on duplicate IDs
razin scan -r . -R ./enterprise-rules --rules-mode overlay --duplicate-policy error

# Merge enterprise rules and let custom duplicates override bundled rules
razin scan -r . -R ./enterprise-rules --rules-mode overlay --duplicate-policy override
```

## Example GitHub Actions step

```yaml
- name: Run Razin gate
  run: |
    razin scan \
      --root . \
      --output-dir output/ \
      --profile strict \
      --summary-only \
      --fail-on medium \
      --fail-on-score 50
```

## Upload to GitHub code scanning

Give the job these permissions. The last two are needed for private repositories:

```yaml
permissions:
  security-events: write
  contents: read
  actions: read
```

Then scan and upload:

```yaml
- name: Run Razin
  run: razin scan --root . --output-dir output/ --output-format sarif --fail-on high

- name: Upload results
  if: always()
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: output/findings.sarif
```

- `if: always()` also uploads the results when a gate fails.
- GitHub matches alerts to files by their path. If you start Razin with `docker run`, mount the
  repository at the same path as on the runner:
  `-v "$GITHUB_WORKSPACE:$GITHUB_WORKSPACE" -w "$GITHUB_WORKSPACE"`. With another path, such as `/work`,
  the upload action cannot find the files.
- If the repository is not checked out into the workspace itself, set `checkout_path` in the upload step.

## Quiet mode in CI

Quiet mode is designed for CI and automation pipelines that need machine-ingestible output without terminal noise.

```bash
razin scan -r . --quiet-mode --quiet-output results.jsonl --fail-on medium
```

**Gotcha**: Output filters (`--min-severity`, `--security-only`) affect only what gets written to the quiet output file. Gate evaluation (`--fail-on`, `--fail-on-score`) always uses all findings from the full scan. The quiet summary record includes `gate_scope: "all_findings"` for auditability.

Quiet mode rejects conflicting output flags: `-o`, `--output-format`, `--group-by`, `--summary-only`. Use config-based quiet mode for persistent settings:

```yaml
quiet_mode:
  enabled: true
  output_path: scan-results.jsonl
  write_mode: overwrite
```

Select the trusted config explicitly to apply those settings:

```bash
razin scan -r . --config ./razin.yaml --fail-on medium
```

## Docs CI checks in this repository

```bash
uv run mkdocs build --strict
uv run mdformat --check README.md docs
```

Link checks run in CI workflow against `README.md` and `docs/` markdown files.
