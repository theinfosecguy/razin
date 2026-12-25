# CLI reference

Razin exposes four command groups:

- `razin scan`
- `razin validate-config`
- `razin init`
- `razin sandbox`

Get command help locally:

```bash
razin scan -h
razin validate-config -h
razin sandbox -h
```

## `razin scan`

Example:

```bash
razin scan -r . -o output/ --profile balanced
```

### Flags

| Flag | Description |
| --- | --- |
| `-h`, `--help` | Show help and exit. |
| `-r`, `--root ROOT` | Workspace root path. |
| `-o`, `--output-dir OUTPUT_DIR` | Output directory root (no files written if omitted). |
| `-c`, `--config CONFIG` | Trusted config file; scans use built-in defaults when omitted. |
| `-m`, `--mcp-allowlist MCP_ALLOWLIST` | Allowlisted MCP endpoint/domain; repeat for multiple values. |
| `-p`, `--profile {strict,balanced,audit}` | Policy profile selection. |
| `-R`, `--rules-dir RULES_DIR` | Custom DSL rules directory. |
| `-f`, `--rule-file RULE_FILE` | Custom DSL rule file path; repeat for multiple files. |
| `-n`, `--no-cache` | Disable cache reads and writes. |
| `--rules-mode {replace,overlay}` | Rule composition mode (`replace` or `overlay`). |
| `--duplicate-policy {error,override}` | Duplicate `rule_id` behavior for overlay mode. |
| `--disable-rule RULE_ID` | Disable a public `rule_id` for this invocation; repeat for multiple values. |
| `--only-rules RULE_ID` | Execute only listed public `rule_id` values; repeat for multiple values. |
| `--max-file-mb MAX_FILE_MB` | Skip `SKILL.md` files larger than this positive integer size. |
| `--output-format OUTPUT_FORMAT` | Comma-separated formats: `json`, `csv`, `sarif`. |
| `--no-stdout` | Silence stdout output. |
| `--no-color` | Disable colored output. |
| `-v`, `--verbose` | Show cache stats and diagnostics. |
| `--group-by {skill,rule}` | Group findings by skill or by rule (stdout only). |
| `--min-severity {high,medium,low}` | Output filter: show findings at/above this severity in stdout and artifact formats. |
| `--security-only` | Output filter: show only findings where classification is `security`. |
| `--summary-only` | Stdout-only mode: show summary block, no finding rows. |
| `--fail-on {high,medium,low}` | Exit 1 if any finding meets or exceeds this severity. |
| `--fail-on-score N` | Exit 1 if non-probabilistic review priority meets or exceeds `N` (0-100). |
| `--require-complete-coverage` | Exit 1 unless workspace coverage is `complete`. |
| `--allow-empty` | Exit 0 when no skill is found. Without this flag, an empty scan exits 1. |
| `--ai-review {claude,deepseek}` | Also review skills with a hosted model. See [AI review](ai-review.md). |
| `--ai-model MODEL` | Model ID for the AI review. |
| `--ai-max-skills N` | Send at most `N` skills to the provider (default: 50). |
| `--fail-on-ai {suspicious,malicious}` | Exit 1 if an AI verdict meets this level or a skill was not fully reviewed. |
| `--quiet-mode` | Enable quiet mode: write to file only, no stdout output. |
| `--quiet-output PATH` | Quiet mode output file path. Implies `--quiet-mode` when provided. |

### Flag interactions and constraints

| Combination | Behavior |
| --- | --- |
| `--rules-dir` with `--rule-file` | Invalid. They are mutually exclusive (`argparse` group + preflight validation). |
| `--duplicate-policy` without `--rules-mode overlay` | Invalid. Returns exit code `2` with a configuration error. |
| `--disable-rule` with `--only-rules` | Invalid. They are mutually exclusive. |
| `--fail-on-score` outside `0..100` | Invalid. Returns exit code `2`. |
| `--max-file-mb` at `0` or below | Invalid. Returns exit code `2`. |
| `--output-format` containing empty tokens (for example `json,,csv`) | Invalid. Returns exit code `2`. |
| Unknown output format token | Invalid. Allowed values are only `json`, `csv`, `sarif`. |
| `--summary-only` with `--group-by` | `--summary-only` wins; no table is rendered. |
| `--min-severity` with `--security-only` | Both filters are applied to stdout and artifact outputs. |
| `--min-severity` / `--security-only` with `--fail-on` / `--fail-on-score` | Exit logic uses all findings from the scan, not filtered output. |
| `--require-complete-coverage` with output filters | Exit logic uses workspace coverage before filtering; `incomplete` and `not-evaluated` both fail. |
| `--allow-empty` with `--require-complete-coverage` | Valid. The coverage gate wins, so an empty scan still exits `1`. |
| `--allow-empty` with `--fail-on` / `--fail-on-score` | Valid. The gates apply unchanged when a skill is found. |
| `--allow-empty` with `--profile audit` | Allowed. `--allow-empty` is redundant because `audit` never blocks. |
| `--allow-empty` with `--no-stdout` / `--quiet-mode` | Valid. The warning that nothing was scanned still goes to stderr. |
| `--ai-model` / `--ai-max-skills` / `--fail-on-ai` without `--ai-review` | Invalid. Returns exit code `2`. |
| `--ai-review` without the API key of its provider | Invalid. Returns exit code `2` before scanning. |
| `--ai-review` with quiet mode | Invalid. Returns exit code `2`. |
| `--quiet-mode` without `--quiet-output` | Invalid unless config provides `quiet_mode.output_path`. Returns exit code `2`. |
| `--quiet-output PATH` without `--quiet-mode` | Valid. `--quiet-output` implies quiet mode. |
| `--quiet-mode` with `-o` / `--output-format` / `--group-by` / `--summary-only` | Invalid. Quiet mode conflicts with these output flags. Returns exit code `2`. |
| `--quiet-mode` with `--no-stdout` | Allowed. `--no-stdout` is redundant but not an error. |
| `--quiet-mode` with `--min-severity` / `--security-only` | Filters apply only to written quiet records. Gate still uses all findings. |

### Operational behavior details

- Preflight validation always runs before scanning:
  - explicit config file validation (`--config`)
  - custom rule source validation
- Skill files are found by name in any letter case, so `skill.md` and `Skill.md` are scanned like `SKILL.md`.
- `--group-by` changes stdout rendering only. It does not regroup JSON/CSV/SARIF artifacts.
- If `--output-dir` is omitted, no scan artifact files are written.
- `--mcp-allowlist` values are normalized to domains and replace `mcp_allowlist_domains` for that run.
- `--profile` provided on CLI overrides `profile` in `razin.yaml` for that run.
- Scans ignore `<root>/razin.yaml` unless explicitly selected with `--config`.
- `--summary-only` is stdout-only. File artifacts are still written normally.
- Unknown rule IDs in `--disable-rule` / `--only-rules` return a configuration error.
- Rule selection flags also apply to MCP remote findings: `MCP_REMOTE_NON_HTTPS`, `MCP_REMOTE_RAW_IP`, `MCP_REMOTE_DENYLIST`.

### Filter examples

```bash
# Show only medium/high findings in stdout and output artifacts
razin scan -r . -o output/ --min-severity medium

# Show only security-classified findings
razin scan -r . -o output/ --security-only

# Combined semantic + severity filtering
razin scan -r . -o output/ --security-only --min-severity medium

# Summary-only CI log while still writing artifacts
razin scan -r . -o output/ --summary-only --fail-on medium
```

### Rule source examples

```bash
# Use only rules from a custom directory (replace bundled)
razin scan -r . -R ./enterprise-rules --rules-mode replace

# Overlay custom rules on bundled rules and fail on duplicate rule IDs
razin scan -r . -R ./enterprise-rules --rules-mode overlay --duplicate-policy error

# Overlay custom rules and let custom duplicate IDs override bundled rules
razin scan -r . -f ./rules/auth_override.yaml --rules-mode overlay --duplicate-policy override
```

For rule authoring details, see [How to write custom rules](custom-rules.md).

### Rule selection examples

```bash
# Disable noisy rules for one run
razin scan -r . --disable-rule MCP_REQUIRED --disable-rule AUTH_CONNECTION

# Run only two rules
razin scan -r . --only-rules SECRET_REF --only-rules OPAQUE_BLOB

# Disable a remote MCP endpoint rule
razin scan -r . --disable-rule MCP_REMOTE_NON_HTTPS
```

## `razin validate-config`

Example:

```bash
razin validate-config -r . -c razin.yaml
```

### Flags

| Flag | Description |
| --- | --- |
| `-h`, `--help` | Show help and exit. |
| `-r`, `--root ROOT` | Workspace root path. |
| `-c`, `--config CONFIG` | Explicit config file. |
| `-R`, `--rules-dir RULES_DIR` | Custom DSL rules directory. |
| `-f`, `--rule-file RULE_FILE` | Custom DSL rule file path; repeat for multiple files. |

Validation command constraints:

- `--rules-dir` and `--rule-file` are mutually exclusive.
- Validation returns deterministic error codes/messages for config/rule issues.
- Use validation first when authoring rulepacks. See [How to write custom rules](custom-rules.md).

## `razin sandbox`

Sandbox verification is an explicit two-phase artifact workflow. It is never
triggered by `scan` or configuration:

```bash
razin sandbox plan \
  -r ./skill \
  -o ./audit/plan.json \
  --backend simulated \
  --image example.invalid/razin@sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  -- python3 scripts/helper.py

razin sandbox run \
  --plan ./audit/plan.json \
  --approve-plan-sha256 <digest-printed-by-plan> \
  -o ./audit/result.json
```

The v1 backend only verifies the sealed plan, explicit approval, and immutable
bundle before returning a `simulated`/`not-run` result. It executes no code and
provides no dynamic evidence or safety verdict. See
[Sandbox verification artifacts](sandbox-verification.md) for the complete
contract and threat boundary.

## Exit codes

For automation and CI:

- `0`: success, thresholds not exceeded, or sandbox simulation artifact written
- `1`: scan threshold/runtime failure, [no skill found](ci-and-exit-codes.md#empty-scans), or sandbox backend failure
- `2`: CLI/config/preflight or sandbox artifact/approval validation error

## Common recipes

```bash
# Quiet CI run with both severity and score gates
razin scan -r . --fail-on medium --fail-on-score 50 --no-stdout

# Quiet mode: write JSONL to file, zero stdout
razin scan -r . --quiet-mode --quiet-output results.jsonl --fail-on medium

# Validate custom rule files only
razin validate-config -r . -f ./rules/custom_1.yaml -f ./rules/custom_2.yaml
```
