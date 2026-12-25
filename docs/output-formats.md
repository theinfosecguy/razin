# Output formats

By default, Razin writes per-skill JSON reports when `--output-dir` is set.
You can also request CSV and SARIF global exports.
On later scans into the same output directory, reports for removed skills and
CSV/SARIF exports not requested on the later scan are deleted.

## JSON

```bash
razin scan -r . -o output/ --output-format json
```

Writes per-skill artifacts:

- `output/<skill-name>/findings.json`
- `output/<skill-name>/summary.json`
- `output/<skill-name>/purpose_alignment.json`
- `output/<skill-name>/ai_review.json` (only with `--ai-review`; see [AI review](ai-review.md))

JSON details:

- `findings.json` is an array of finding objects.
- Each finding includes `classification` (`security` or `informational`) and `signal_kind` (capability, review, dangerous behavior, IOC, integrity violation, attack chain, or analysis gap).
- If `rule_overrides` adjust severity (raise or cap), finding objects include `severity_override` metadata.
- `summary.json` includes:
  - `counts_by_severity`
  - `counts_by_rule`
  - `review_priority` and `review_priority_level` (triage values, not maliciousness probabilities)
  - per-skill `evidence_verdict` (`high-confidence-malicious-evidence`, `review-required`, `capability-only`, or `no-actionable-malicious-evidence`)
  - independent `coverage_status` (`complete`, `incomplete`, or `not-evaluated`)
  - machine-readable `coverage_reasons` that remain present even when gap findings are disabled
  - `top_risks`, ordered with actionable security evidence before contextual findings
  - deprecated compatibility aliases `overall_score` and `overall_severity`
  - optional `output_filter` metadata (`shown`, `total`, `filtered`, `min_severity`, `security_only`)
  - optional `rule_overrides` metadata
  - optional rule-selection metadata: `rules_executed`, `rules_disabled`, `disable_sources`
- `purpose_alignment.json` contains an independent instruction-to-code
  comparison. It never changes findings, evidence verdicts, or coverage.

## CSV

```bash
razin scan -r . -o output/ --output-format csv
```

Writes:

- `output/findings.csv`

CSV columns:

- `id`
- `skill`
- `rule_id`
- `severity`
- `classification`
- `score`
- `confidence`
- `path`
- `line`
- `title`
- `description`
- `recommendation`
- `signal_kind` (appended in schema v2 so existing column positions remain stable)

## SARIF

```bash
razin scan -r . -o output/ --output-format sarif
```

Writes:

- `output/findings.sarif`

SARIF details:

- Each result includes `properties.classification` and `properties.signal_kind`.
- Capped findings include `properties.severity_override`.
- Run-level properties include:
  - `ruleDistribution`
  - optional `filter`
  - optional `ruleOverrides`
  - optional `rules_executed`, `rules_disabled`, `disable_sources`
- File locations are `file://` URIs. GitHub code scanning turns them into paths of the repository.
- In message texts, literal braces are doubled (`{{0}}`), as SARIF requires, and links are broken up

### AI review in SARIF

With `--ai-review`, the file gets a second run with the tool name `RAZIN AI review`. The first run,
`RAZIN`, holds the deterministic findings and is the same with and without the review. GitHub code
scanning shows them as two tools, and one upload step covers both.

- Every concern has a rule such as `ai-review/data-exfiltration`, the file and line, and the quote that
  Razin found there. Concerns without a matching quote are not exported.
- `properties` holds the `provider`, `model`, `status`, `verdict` and `severity`. The properties of the
  run list every reviewed skill, including those without a concern.
- The level is `warning` or `note`, never `error`, so that AI results do not block a pull request on
  their own. Use `--fail-on-ai` to decide about that. Concerns on a skill with a `benign` verdict are
  a `note`.
- A skill whose review is partial, failed or skipped has an `ai-review/incomplete` note. Without it, a
  provider outage would look like a clean result.
- When no skill is found, the AI run is empty and no provider is contacted. As with the `RAZIN` run, this
  closes the alerts of removed skills, also when the [empty scan](ci-and-exit-codes.md#empty-scans) fails.
- `--min-severity` and `--security-only` do not filter AI results.

Alerts of the AI tool stay open in code scanning until a later upload contains an AI run again. After a
failed review, alerts can be shown as fixed although nobody checked them, so look for
`ai-review/incomplete` first.

## Multiple formats in one run

```bash
razin scan -r . -o output/ --output-format json,csv,sarif
```

## Output filters and artifacts

`--min-severity` and `--security-only` affect:

- stdout finding rows
- per-skill `findings.json`
- `findings.csv`
- `findings.sarif`

They do not change which rules run.
They also do not change `purpose_alignment.json`.

## Stdout grouping

```bash
razin scan -r . --group-by skill
razin scan -r . --group-by rule
```

## JSONL quiet stream

```bash
razin scan -r . --quiet-mode --quiet-output results.jsonl
```

Quiet mode writes one JSON record per line to the specified file. No stdout is emitted.

Record types:

- `finding`: one per written finding (after output filters).
- `warning`: one per scan warning (if `include_warnings` is enabled).
- `summary`: final record with transparency fields (if `include_summary` is enabled).

Each record has an envelope with `type`, `version`, `timestamp`, and `data` fields. The schema is at `schemas/quiet_stream.schema.json`.

Summary record transparency fields:

- `total_findings`: count of all findings from full scan.
- `written_findings`: count of findings written to output (after filters).
- `filtered_out_findings`: count of findings excluded by filters.
- `workspace_evidence_verdict`: strongest workspace evidence without claiming package intent.
- `workspace_coverage_status`: independent workspace coverage (`complete`, `incomplete`, or `not-evaluated`).
- `evidence_verdict_counts`: package counts for each evidence verdict.
- `coverage_counts`: package counts for each coverage state.
- `gate_scope`: always `all_findings` for compatibility. Severity and priority gates use all findings; the optional coverage gate uses unfiltered workspace coverage.
- `gate_failed`: boolean reflecting the exit code decision.

Summary and quiet-stream outputs use schema version `3.0.0`. Frozen v2 schemas
remain under `schemas/v2/` for consumers migrating from the former composite
assessment field.

Config-based quiet mode:

```yaml
quiet_mode:
  enabled: true
  output_path: scan-results.jsonl
  write_mode: append
```

## Cache artifact

When output is enabled and caching is on, Razin also writes:

- `output/.razin-cache.json`

## Sandbox plan and result

`razin sandbox` writes separate, user-selected plan, bundle, and simulation
result paths. They are not scan outputs and never affect scan findings or gates.
Their schemas are:

- `schemas/sandbox_verification_plan.schema.json`
- `schemas/sandbox_verification_result.schema.json`
- immutable v1 copies under `schemas/v1/`

The v1 result always states that execution was simulated and no process ran.
See [Sandbox verification artifacts](sandbox-verification.md).
