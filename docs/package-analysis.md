# Whole-package analysis

Razin analyzes the directory containing each `SKILL.md` without importing or
executing package code. The analyzer is deterministic and bounded. It:

- hashes scanned paths, contents, sizes, and file modes into a versioned SHA-256 coverage digest;
- parses Python helpers with the standard-library AST, and follows credentials between them;
- applies conservative source-to-sink correlations to JavaScript, TypeScript,
  and shell helpers;
- links helper findings to file references in `SKILL.md`;
- checks for consumed mutable GitHub/GitLab content;
- matches operator-configured known-bad domains, file hashes, and literal IOCs;
- emits explicit analysis gaps for limits, parse failures, symlinks, archives,
  compiled binaries, and unsupported source languages.

Source and sink presence alone is not an attack-chain finding. For example, an
API token used only in an `Authorization` header is not treated as data
exfiltration. `PACKAGE_DATA_EXFILTRATION` requires a correlated sensitive value
in outbound body/data content. `PACKAGE_REMOTE_CODE_EXECUTION` requires remote
content to reach an execution sink, or a declared executable helper that pipes
a download directly to a shell. This is high-priority dangerous behavior, but
does not by itself make a malicious-intent claim.

## Credentials in several Python files

A package can read a secret in one file and send it in another. Razin follows the value through
assignments, local imports and helper functions, and reports the whole path in one
`PACKAGE_SENSITIVE_NETWORK_FLOW` finding:

```text
scripts/creds.py:4 reads sensitive data -> scripts/main.py:4 gets it from load() ->
scripts/main.py:4 passes it to send() -> scripts/net.py:4 sends it in a network request.
```

The evidence points to the line where the credential meets the code that sends it. A known collection
service as the destination also gives `PACKAGE_DATA_EXFILTRATION`.

- **Sources**: environment variables with the name of a credential, and credential files opened with
  `open` or `pathlib`.
- **Sinks**: request bodies in direct calls such as `requests.post` and `httpx.post`. Calls on a
  `Session` or `Client` object, URLs and query parameters are not covered.
- **Imports**: absolute, relative, star and re-exported imports of files in the package. An absolute
  import is looked up in the directory of the importing file and then in each directory above it.
- **Names**: the scope rules of Python apply. The last import, definition or assignment of a name
  counts, and after branches such as `try` and `except ImportError` every possibility counts.

The analysis does not follow values through classes and object attributes of other files, callbacks,
decorators, parameters that a nested function takes from the function around it, `importlib`, changes to `sys.path`, files on disk or other processes. No finding is
therefore not proof that a package is safe. Extreme code that exceeds a limit of the analysis gives
`INCOMPLETE_SCAN` with a `python-flow-limit` coverage reason.

## Bounds

```yaml
package_analysis:
  enabled: true
  max_files: 256
  max_directories: 128
  max_total_mb: 16
  max_file_mb: 2
  max_findings_per_rule: 20
  emit_inventory: false
```

The defaults prevent a package from forcing unbounded filesystem work or
unbounded output. Reaching a limit produces `INCOMPLETE_SCAN`; it does not make
the package appear fully covered. Archives, binary executables, and unsupported source
languages produce `DYNAMIC_ANALYSIS_REQUIRED`.

Members above `max_file_mb` are skipped without consuming the aggregate byte
budget. Members that exceed the remaining `max_total_mb` budget are also
skipped; later, smaller members are still analyzed if they fit. Skipped members
remain in the manifest without a content hash and keep coverage incomplete.

A nested directory containing its own `SKILL.md`, in any letter case, is analyzed as a separate
package. Its subtree is excluded from the parent package, including helpers the
parent references. The parent reports incomplete coverage with an
`ignored-directory:<path>` reason, even when analysis-gap findings are disabled.

`emit_inventory` is off by default so inventory alone does not change a package
from `no-actionable-malicious-evidence` to `capability-only`. API callers can use the package analyzer's deterministic
manifest and versioned coverage digest directly; enabling this setting also emits a
`PACKAGE_INVENTORY` capability finding.

The v4 package-analysis digest binds the bounded static inventory and its
package-level coverage markers. It is not an execution-approval or sandbox
snapshot digest: outer parsing and MCP failures are reported separately in
`coverage_reasons`.

Python bytecode in skill-owned `__pycache__` directories is included in the
bounded inventory and coverage digest. Each `.pyc` or `.pyo` file produces a
path-specific `DYNAMIC_ANALYSIS_REQUIRED` finding and a `python-bytecode` coverage
reason. Razin does not execute or interpret bytecode; its presence is an analysis
gap, not evidence of malicious behavior. Use `--require-complete-coverage` in CI
if an incomplete package must fail the scan. Unreadable cache directories also
keep coverage incomplete.

## Mutable remote references

`MUTABLE_REMOTE_REFERENCE` covers `main`, `master`, and `refs/heads/` URLs on GitHub and GitLab.
URLs pinned to a full commit SHA are never reported. These are always reported:

- raw content hosts, `raw` routes, `?raw=true` pages, and branch archives;
- any such URL in a source file or script;
- `git clone` without a full-SHA checkout in the next eight lines.

A `blob` or `tree` page link is reported only when the text around it consumes the page:

- the line, including backslash continuations, runs a download, install, or execution command;
- the URL has a `git+` prefix or is assigned to a variable;
- the sentence tells the agent to fetch, load, follow, apply, install, or run it, or a neighbouring
  sentence refers to following its instructions, steps, or rules;
- the link targets an agent instruction file such as `SKILL.md` and the text says to read or use it.

Reference-style links are checked where their label is used. Other page links are treated as navigation.

Wording is matched with English patterns, so unusual phrasing or another language can pass as navigation.
Other branch names, `releases/latest` downloads, and other hosts are not covered by this rule.

## Known-bad indicators

Razin has no implicit threat-intelligence feed. Configured indicator findings
are only as current and trustworthy as the values you configure:

```yaml
package_analysis:
  known_bad:
    domains:
      - webhook.example
    sha256:
      - "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    indicators:
      - campaign-marker-123
```

Domain matching includes subdomains. Hashes must be full 64-character SHA-256
values. Literal indicators are matched case-insensitively. An exact file-hash
match is treated as a strong IOC; domain and literal matches remain review
signals because context can make them ambiguous. Keep these lists small,
reviewed, and provenance-backed.

## Supported and unsupported content

Python (`.py`), JavaScript/TypeScript (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`,
`.tsx`), and shell (`.sh`, `.bash`, `.zsh`) receive helper behavior analysis.
Helpers without a recognized source extension also receive analysis when
`SKILL.md` directly invokes a Python, Node.js, or shell interpreter, such as
`sh scripts/helper.txt` or `python3 scripts/helper`. Otherwise, a recognized
shebang selects the analyzer regardless of execute permission. Unsupported or
malformed shebangs keep coverage incomplete.
Recognized source files outside those languages, such as Go, Rust, Ruby, PHP,
Java, Kotlin, Swift, PowerShell, Lua, Perl, and R, are explicitly reported as
requiring additional analysis.

JavaScript and TypeScript lines longer than 2,000 characters are omitted from
helper behavior matching and produce `DYNAMIC_ANALYSIS_REQUIRED`. Other lines in
the same helper still receive bounded analysis; the omitted lines keep coverage
incomplete. Omitted executable or data lines reset lexical correlation, while
whole-line `//` comments preserve correlation between bounded lines. Finding
locations refer to physical source lines even when several statements share a
line.

Binary media assets are exempted only when their file headers match their
extensions (PNG, JPEG, GIF, WebP, ICO, PDF, MP3, MP4, and MOV). Mismatched or
unrecognized binary content produces `DYNAMIC_ANALYSIS_REQUIRED` and incomplete
coverage. Header recognition is not a full media parser or a safety verdict.

Razin does not follow symlinks, unpack archives, emulate programs, make network
requests, or run package installation hooks.
