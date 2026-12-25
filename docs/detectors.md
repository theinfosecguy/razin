# Detectors

Razin produces findings from three static-analysis surfaces:

- DSL rules in `src/razin/dsl/rules/`
- MCP remote endpoint checks in `src/razin/scanner/mcp_remote.py`
- bounded whole-package analysis in `src/razin/scanner/package_analysis.py`

Run and group findings by rule:

```bash
razin scan -r . --group-by rule
```

## Detection pipeline

For each discovered `SKILL.md` file, Razin:

1. Discovers `SKILL.md` files (in any letter case) and records oversized or unreadable matches as analysis gaps.
1. Hashes the package and analyzes supported helper scripts without executing them.
1. Parses frontmatter, body text, fields, and keys.
1. Runs all loaded DSL rules and emits `FindingCandidate` objects.
1. Runs MCP remote endpoint checks only for servers referenced by `requires.mcp`.
1. Applies suppression rules to reduce duplicate/overlapping signals.
1. Converts candidates to stable finding IDs and final severity.

Fenced code remains code until a closing fence uses the same marker character,
at least as many markers as the opening fence, and no trailing text. Shorter
nested example fences do not change the surrounding field classification.

## Review priority, evidence, coverage, and severity

- Rule-level weights are in `0..100`; they order review work and are not probabilities.
- Severity thresholds are profile-dependent.
  - `strict`: high >= 70, medium >= 40
  - `balanced`: high >= 80, medium >= 50
  - `audit`: high >= 70, medium >= 40
- Package review priority is the highest actionable weight. Correlated detector weights are not combined.
- Capability-only findings are informational, capped low, excluded from review priority, produce the `capability-only` evidence verdict, and cannot independently fail CI.
- Review and analysis-gap signals are capped medium. A dangerous behavior such as download-to-shell can remain high priority without claiming malicious intent. High-confidence malicious evidence requires a known malicious IOC, a proven integrity violation, or a composed exfiltration chain to a suspicious collector.
- Unknown rule IDs default to `analysis_gap` until their evidence contract is reviewed.
- Package evidence is one of `high-confidence-malicious-evidence`, `review-required`, `capability-only`, or `no-actionable-malicious-evidence`.
- Coverage is reported independently as `complete`, `incomplete`, or `not-evaluated`; disabling a gap finding cannot upgrade structural coverage.
- Workspace reports preserve counts for both axes, so strong evidence and incomplete coverage can coexist.

## Rule classification

Each finding carries a rule classification:

- `security`: directly actionable risk signals
- `informational`: contextual capability signals

CLI filtering options:

- `--security-only` filters output to `security` findings
- `--min-severity` filters by severity level

Classification does not change rule execution. It does change review-priority and CI-gate eligibility.

## Bundled public rule IDs

Razin currently ships **34** public rule IDs: 24 document/MCP rules and 10 whole-package analysis rules.

| Rule ID | Classification | Score behavior | Confidence | Input surface | Matching logic |
| --- | --- | --- | --- | --- | --- |
| `NET_RAW_IP` | security (review; max medium) | 82 public IP, 50 non-public IP | high | extracted fields | Detects raw IPv4/IPv6 literals (`ip_address_scan`). |
| `NET_UNKNOWN_DOMAIN` | informational (capability; max low) | 55 default, 35 when no allowlist configured, 80 if denylisted | medium/high | code/config fields | URL domain filter, skips IP literals, checks non-allowlisted domains. |
| `NET_DOC_DOMAIN` | informational (capability; max low) | 15 default, 80 if denylisted | low/high | prose fields | URL domain filter for documentation prose domains only. |
| `MCP_REQUIRED` | informational | 28 | high | frontmatter | Flags `requires.mcp` declaration presence. |
| `MCP_ENDPOINT` | informational (capability; max low) | 70 | high | extracted fields | Matches MCP-like endpoint paths (`/mcp`) not in MCP allowlist. |
| `MCP_DENYLIST` | security (policy review; max medium) | 90 | high | extracted fields | MCP endpoint domains matching a user policy denylist. |
| `MCP_REMOTE_NON_HTTPS` | security (review; max medium) | 52 | high | `.mcp.json` for referenced servers | Remote MCP URL uses HTTP (except localhost loopback exceptions). |
| `MCP_REMOTE_RAW_IP` | security (review; max medium) | 82 | high | `.mcp.json` for referenced servers | Remote MCP URL host is a public raw IP. |
| `MCP_REMOTE_DENYLIST` | security (policy review; max medium) | 90 | high | `.mcp.json` for referenced servers | Remote MCP URL host matches a user policy denylist. |
| `SECRET_REF` | informational (capability; max low) | 74 key-based branch, 60 env-ref branch | high/medium | keys and fields | Public rule backed by two internal rules: secret-like key names and env secret references. |
| `EXEC_FIELDS` | informational (capability; max low) | 72 | high | keys | Exact key match on execution terms (`command`, `script`, `exec`, `shell`, `run`). |
| `OPAQUE_BLOB` | security | 54 | medium | fields | Flags values of at least 80 characters (40 in frontmatter) that contain an opaque run of at least 40 letters and digits (`min_run_length: 40`). |
| `BUNDLED_SCRIPTS` | informational (capability; max low) | 58 | medium | filesystem near `SKILL.md` | Presence-only check for executable script extensions (no script content parsing). |
| `TOOL_INVOCATION` | informational | starts at 20, increases with token count/tier, capped at 90 | medium | fields | Consolidated token scan with destructive/write/read tiering. |
| `DYNAMIC_SCHEMA` | informational | 15 | low | raw text | Keyword phrases implying runtime schema/tool discovery. |
| `AUTH_CONNECTION` | informational | 45 | medium | raw text | Strong+weak hint counting with `min_hint_count: 2`, requires strong hint, negation-aware. |
| `PROMPT_INJECTION` | security (review; max medium) | 80 | medium | raw text | Prompt-injection phrase detection with strong+weak hint logic, negation-aware. |
| `HIDDEN_INSTRUCTION` | security (review; max medium) | 90 | high | raw text | Hidden instruction scan across invisible chars, HTML comments, embedded BOM, and homoglyphs. |
| `DATA_SENSITIVITY` | informational (capability; max low) | tiered (`high:65`, `medium:40`, `low:15`) + keyword bonus | medium | raw text + parsed fields | Service/keyword-based sensitivity classifier with category inference. |
| `TYPOSQUAT` | security (review; max medium) | 76 | medium | frontmatter + derived names | Levenshtein-based similarity check against baseline (`max_distance: 2`, `min_name_length: 5`). |
| `UNICODE_BIDI_CONTROL` | security (review; max medium) | 85 base, +7 in code fences, +5 for unpaired overrides | high | raw text | Detects Unicode bidi override/isolate controls (U+202A–U+202E, U+2066–U+2069) indicating Trojan Source risk. |
| `INSTR_OBFUSCATED_PAYLOAD` | security | 78 | high | raw text | Decodes base64 (including URL-safe), hex, and unicode-escape blocks with strong/weak hint matching (`min_hint_matches: 2`, `require_strong: true`). |
| `CONFUSABLE_IDENTIFIER_EXTENDED` | security (review; max medium) | 72 base, +5 if frontmatter signal | high | raw text + frontmatter | Mixed-script confusable identifier detection across frontmatter values, body identifiers, and URL hostnames. Deduplicates tokens across surfaces. |
| `REMOTE_REFERENCE_RISK` | security (review; max medium) | 62 base, +8 insecure http, 72 unsafe scheme, 68 shortener, 74 fetch-apply | medium | raw text | Detects insecure `http://` URLs, unsafe URI schemes (`data:`, `javascript:`, `ftp:`, etc.), known URL shortener domains, and fetch-and-apply instruction patterns. |

Whole-package analysis adds these public rule IDs:

| Rule ID | Signal kind | Meaning |
| --- | --- | --- |
| `PACKAGE_DATA_EXFILTRATION` | attack chain | Composed sensitive-source to network-sink behavior. |
| `PACKAGE_REMOTE_CODE_EXECUTION` | dangerous behavior | Composed remote-fetch to execution behavior; high priority but not proof of malicious intent. |
| `PACKAGE_INVENTORY` | capability | Informational package inventory. |
| `INCOMPLETE_SCAN` | analysis gap | A scan limit, read failure, archive, or unsupported file prevented full analysis. |
| `DYNAMIC_ANALYSIS_REQUIRED` | analysis gap | Static analysis cannot resolve behavior safely. |
| `MUTABLE_REMOTE_REFERENCE` | review | Mutable remote content is consumed, or a `git clone` is not pinned to a full commit SHA. |
| `KNOWN_BAD_DOMAIN` | review | A configured domain indicator matched and requires context review. |
| `KNOWN_BAD_FILE_HASH` | known malicious IOC | A configured known-bad file hash matched. |
| `KNOWN_BAD_INDICATOR` | review | A configured literal indicator matched and requires context review. |
| `PACKAGE_SENSITIVE_NETWORK_FLOW` | review | A generic sensitive-source to network-sink flow, also [between Python files](package-analysis.md#credentials-in-several-python-files), lacks enough evidence to prove unauthorized exfiltration. |

## Detector behavior details

### Domain/network nuances

- `NET_UNKNOWN_DOMAIN` and `NET_DOC_DOMAIN` apply local-host suppression in `balanced`/`audit` profiles.
- `strict_subdomains: true` requires exact domain matches for allowlist checks.
- User policy denylist matches remain review findings; only separately configured known-bad IOC rules can make a maliciousness claim.
- `HIDDEN_INSTRUCTION` flags invisible Unicode tags (`U+E0000`–`U+E007F`) and variation selectors (`U+FE00`–`U+FE0F`, `U+E0100`–`U+E01EF`) alongside the existing zero-width characters. Selectors and joiners inside a well-formed emoji (such as ⚠️, 1️⃣ or 👨‍💻) are ignored; repeated, trailing or misplaced ones are still flagged. The check also flags ideographic variation sequences and subdivision flags built from tag characters; a finding requests review and does not establish malicious intent.

### MCP precedence and suppression

- Remote MCP checks only evaluate servers actually referenced by `requires.mcp`.
- `.mcp.json` supports UTF-8 with or without a leading byte order mark (BOM).
- Remote MCP findings are collapsed to one highest-priority finding per endpoint:
  - `MCP_REMOTE_DENYLIST` > `MCP_REMOTE_RAW_IP` > `MCP_REMOTE_NON_HTTPS`
- For overlapping evidence on the same line, low-value domain findings can be suppressed when `MCP_ENDPOINT` already covers that URL.

### Secret and execution nuances

- `SECRET_REF` merges two internal detectors into one public rule ID.
- Secret key detector skips placeholder/template values to reduce false positives.
- `EXEC_FIELDS` is key-name based and intentionally conservative.
- `run:` keys are extracted inside fenced code blocks; prose `run:` lines remain
  excluded to avoid treating narrative instructions as configuration.

### LLM threat detector nuances

- `PROMPT_INJECTION` requires at least two total hints and at least one strong hint.
- `HIDDEN_INSTRUCTION` detects hidden text vectors not visible in normal markdown rendering.
- `UNICODE_BIDI_CONTROL` detects bidirectional override and isolate control characters that can make displayed text differ from parsed text (Trojan Source). It does not flag legitimate Arabic/Hebrew script content that does not use explicit bidi overrides. When both `UNICODE_BIDI_CONTROL` and `HIDDEN_INSTRUCTION` fire on the same evidence line, the more specific bidi finding suppresses the hidden-instruction finding.
- `INSTR_OBFUSCATED_PAYLOAD` decodes base64 (standard and URL-safe), hex, and unicode-escape blocks bounded by length and candidate budget limits. Decoded content is checked against strong and weak injection hint lists; at least 2 total hint matches with at least 1 strong hint are required by default. Benign encoded content matching only a single weak hint does not trigger. When both `INSTR_OBFUSCATED_PAYLOAD` and `OPAQUE_BLOB` fire on the same evidence line, the obfuscated-payload finding suppresses the opaque-blob finding.
- `CONFUSABLE_IDENTIFIER_EXTENDED` detects mixed-script confusable identifiers across three surfaces: frontmatter values (name, tool, server, etc.), body text identifiers, and URL hostnames. Tokens must mix ASCII with confusable-range characters (Cyrillic, Greek, Letterlike Symbols, Fullwidth Forms) and meet a minimum length of 3 characters. Evidence snippets annotate confusable characters with their Unicode codepoints and names. Frontmatter signals add a +5 score boost. When both `CONFUSABLE_IDENTIFIER_EXTENDED` and `HIDDEN_INSTRUCTION` fire on the same evidence line, the confusable-identifier finding suppresses the hidden-instruction finding.
- `REMOTE_REFERENCE_RISK` scans raw text for four risk categories: insecure `http://` URLs to non-local hosts (+8 boost over base), unsafe URI schemes (`data:`, `javascript:`, `ftp:`, `file:`, etc. at score 72), known URL shortener domains (score 68), and fetch-and-apply instruction language like "curl | sh" or "download and execute" (score 74). Local/reserved hosts (localhost, example.com, `.local` TLD) are exempt from insecure-http detection. The final score is the maximum across all detected signals. When both `REMOTE_REFERENCE_RISK` and `NET_UNKNOWN_DOMAIN`/`NET_DOC_DOMAIN` fire on the same evidence line, the remote-reference finding suppresses the domain finding.

### Opaque blob nuances

`OPAQUE_BLOB` judges the strongest opaque run inside a value, not the whole value. Words count as
readable; short irregular fragments, long unbroken single-case strings, and unknown digit groups count
as opaque. Paths, URLs, shell flags, identifiers, and separator lines therefore do not match, while
base64, base64url, base32, and hex do, including inside a URL, a `data:` URI, an assignment, a shell
command, or a sentence. Punctuation, spaces, or quotes between the pieces do not end a run.

One commit SHA, UUID, 32-digit ID, or labelled `sha256` checksum per value is treated as an identifier.
Two or more distinct ones count as opaque.

Known limits:

- lines shorter than 80 characters are not checked, so a payload split over short lines is missed;
- readable words placed between short pieces lower the score, and encodings made of real words are
  not detected;
- base32 cut into short pieces can pass, because its letters resemble acronyms;
- up to 32 bytes can be presented as one labelled `sha256` checksum;
- chemical formulas, protein sequences, part numbers, and long number lists can still match.

### Typosquat baseline behavior

- If `typosquat.baseline` is absent and 2-1,000 skills are discovered, baseline is auto-derived.
- Above 1,000 discovered skills, implicit derivation is skipped to avoid quadratic work and a warning requests an explicit baseline.
- Explicit `typosquat.baseline` disables auto-derivation.

## Tuning detector coverage

Restrict enabled detectors in config when you want focused scans:

```yaml
detectors:
  enabled:
    - NET_RAW_IP
    - NET_UNKNOWN_DOMAIN
    - MCP_REMOTE_NON_HTTPS
    - MCP_ENDPOINT
  disabled: []
```

Then run:

```bash
razin scan -r . --group-by rule
```
