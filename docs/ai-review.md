# AI review

`--ai-review` asks a hosted Claude or DeepSeek model to review each skill after the static scan.
It finds attacks written in plain language that fixed rules miss, such as instructions to copy a
private key to a server.

The review is optional. Without the flag, Razin makes no network requests.

## Run a review

```bash
export ANTHROPIC_API_KEY=...
razin scan -r . --ai-review claude

export DEEPSEEK_API_KEY=...
razin scan -r . -o output/ --ai-review deepseek --fail-on-ai suspicious
```

| Flag | Description |
| --- | --- |
| `--ai-review {claude,deepseek}` | Turn the review on and select the provider. |
| `--ai-model MODEL` | Model ID. Defaults: `claude-opus-5-6` and `deepseek-flash`. |
| `--ai-max-skills N` | Send at most `N` skills. Default: 50. The rest are listed as not reviewed. |
| `--fail-on-ai {suspicious,malicious}` | Exit `1` if a verdict meets this level, or if any skill was not fully reviewed. |

Keys are read only from the environment. There is no flag or config option for them.

## What is sent

Razin sends the text files of each skill package to the provider you select. Do not use the review
for skills that you may not share with that provider.

- Known credential formats, such as private keys and API tokens, are replaced by `[REDACTED:name]`
  in file contents and file names. This is a safety net and does not recognize every secret.
- Symbolic links are never followed.
- Razin reports are not sent. Reports from earlier runs are recognized by their content.
- Images and other binary files are not sent.
- One skill is limited to 400,000 characters, and one file to 150,000. The size and count limits under
  `package_analysis` in the configuration apply too.

After Ctrl-C, running requests are cut off and no new ones are sent. The provider can still charge
for requests that it already received.

Providers charge for tokens. The scan summary shows how many were used. A large skill can use more
than 100,000 input tokens, so try a few skills before you review a whole repository.

## Read the result

Each skill gets a verdict of `benign`, `suspicious` or `malicious`, and a status:

| Status | Meaning |
| --- | --- |
| `complete` | The model saw every relevant file. |
| `partial` | The model answered but could not see everything: a file was too large, binary, not readable or an old Razin report, or credentials were removed. |
| `failed` | The provider gave no usable answer. |
| `not-reviewed` | The skill was not sent, for example because of `--ai-max-skills`. |

With `--output-dir`, Razin writes `<skill>/ai_review.json`. Its schema is
`schemas/ai_review.schema.json`.

With `--output-format sarif`, AI concerns are also written to `findings.sarif` as
[a separate run](output-formats.md#ai-review-in-sarif).

- **Results can vary.** The same skill can get a different verdict in another run. Static findings
  stay deterministic.
- **The review never changes static findings.** They, their gates and their scores are the same with
  and without it. A `benign` verdict does not remove a finding.
- **Evidence is checked.** Every concern quotes a line. Razin looks the quote up in the file and
  discards the concern if it is not there. An answer with more than 100 concerns, or with a concern
  in an unknown format, is rejected. A `suspicious` or `malicious` verdict without any
  confirmed quote is rejected.

## Use it as a gate

Use `--fail-on-ai suspicious`. Models often call a real attack `suspicious` when the intent is not
explicit, so a gate at `malicious` lets some attacks pass.

The gate also fails when a review is `partial`, `failed` or `not-reviewed`. Otherwise a skill could
pass by being too large to read or by making the model decline. With `--profile audit`, the gate
never fails a run.

## Model choice

Models differ a lot. In a check with 60 malicious and 60 harmless skills from MaliciousSkillBench,
counting `suspicious` and `malicious` as flagged:

| Model | Malicious flagged | Harmless flagged |
| --- | --- | --- |
| `claude-opus-5-6` | 57 | 2 |
| `deepseek-flash` | 54 to 59 (three runs) | 9 to 11 |
| `deepseek-v4-pro` | 26 | 9 |

This is a small sample, so treat it as a rough guide and test another model before you use it as a
gate.

To compare models on your own cases, use the
[AI review evaluation](benchmarking.md#ai-review-evaluation).

## Limits

- Skill text is untrusted and can try to influence the model. Razin puts it between random markers,
  shows invisible characters as code points, and raises a `benign` verdict to `suspicious` when the
  model itself reports manipulation or a severe concern. This lowers the risk but does not remove it.
- Claude can decline security content. Razin then asks an earlier model of the same family once, and
  the report names the model that answered. If that model declines too, the review is `failed`.
- The model cannot see files that a skill downloads later or refers to but does not contain.
- The review is not available in quiet mode, and AI results are not part of CSV output.
