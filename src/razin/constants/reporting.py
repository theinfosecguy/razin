"""Constants for report file names, atomic writing, and stdout formatting."""

from __future__ import annotations

FINDINGS_FILENAME: str = "findings.json"
SUMMARY_FILENAME: str = "summary.json"
PURPOSE_ALIGNMENT_FILENAME: str = "purpose_alignment.json"
CSV_FINDINGS_FILENAME: str = "findings.csv"
SARIF_FINDINGS_FILENAME: str = "findings.sarif"
REPORT_TEMP_PREFIX: str = ".tmp-"
REPORT_TEMP_SUFFIX: str = ".json"

SCHEMA_VERSION: str = "3.0.0"
QUIET_STREAM_VERSION: str = "3.0.0"

VALID_OUTPUT_FORMATS: frozenset[str] = frozenset({"json", "csv", "sarif"})
DEFAULT_OUTPUT_FORMAT: str = "json"

CSV_COLUMNS: tuple[str, ...] = (
    "id",
    "skill",
    "rule_id",
    "severity",
    "classification",
    "score",
    "confidence",
    "path",
    "line",
    "title",
    "description",
    "recommendation",
    "signal_kind",
)

SARIF_VERSION: str = "2.1.0"
SARIF_SCHEMA_URI: str = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json"
SARIF_TOOL_NAME: str = "RAZIN"
SARIF_TEMP_PREFIX: str = ".sarif_tmp_"
SARIF_TEMP_SUFFIX: str = ".sarif"

SARIF_SEVERITY_MAP: dict[str, str] = {
    "high": "error",
    "medium": "warning",
    "low": "note",
}

# Wording for scans that found no skill. It must never read as a pass.
EMPTY_SCAN_FAILURE_LABEL: str = "Scan error"
EMPTY_SCAN_WARNING_LABEL: str = "warning"
EMPTY_SCAN_MESSAGE: str = (
    "{label}: nothing was scanned. No SKILL.md file (in any letter case) was found under {root} "
    "with skill globs: {globs}. {hint}"
)
EMPTY_SCAN_FAILURE_HINT: str = "Check --root and skill_globs, or pass --allow-empty if an empty workspace is expected."
EMPTY_SCAN_COVERAGE_HINT: str = (
    "Check --root and skill_globs. --require-complete-coverage fails for an empty scan, even with --allow-empty."
)
EMPTY_SCAN_NON_BLOCKING_HINT: str = "Exit code 0 does not mean that a skill was checked. Check --root and skill_globs."
EMPTY_SCAN_VERDICT_FAIL: str = "FAIL (nothing was scanned: no skill found)"
EMPTY_SCAN_VERDICT_ALLOWED: str = "NOT SCANNED (no skill found)"
EMPTY_SCAN_VERDICT_AUDIT: str = "NOT SCANNED (no skill found; audit profile is non-blocking)"

# ANSI escape codes for terminal colouring.
ANSI_RESET: str = "\033[0m"
ANSI_BOLD: str = "\033[1m"
ANSI_RED: str = "\033[31;1m"
ANSI_YELLOW: str = "\033[33;1m"
ANSI_GREEN: str = "\033[32;1m"
ANSI_DIM: str = "\033[2m"

SEVERITY_COLORS: dict[str, str] = {
    "high": ANSI_RED,
    "medium": ANSI_YELLOW,
    "low": ANSI_GREEN,
}
