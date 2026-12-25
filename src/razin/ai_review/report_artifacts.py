"""Recognize Razin reports by their content."""

from __future__ import annotations

import json

from razin.constants.ai_review import QUIET_RECORD_KEYS, REPORT_OBJECT_KEYS
from razin.constants.reporting import CSV_COLUMNS, SARIF_TOOL_NAME


def is_razin_report(text: str) -> bool:
    """Return True for output of an earlier scan, whatever its name and location.

    Reports can hold absolute paths and text that is no longer in the skill.
    """
    if any(_is_quiet_record(line) for line in text.splitlines()):
        return True
    if text.lstrip()[:1] not in {"{", "["}:
        return text.partition("\n")[0].strip() == ",".join(CSV_COLUMNS)
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError):
        return False
    if isinstance(payload, list):
        return any(_has_report_keys(item) for item in payload)
    return _has_report_keys(payload) or _is_sarif_report(payload)


def _has_report_keys(value: object) -> bool:
    """Return True when an object has every key of one report type."""
    return isinstance(value, dict) and any(keys <= value.keys() for keys in REPORT_OBJECT_KEYS)


def _is_quiet_record(line: str) -> bool:
    """Return True for one record of quiet mode, which can also be appended to other files."""
    if not line.lstrip().startswith("{") or not all(f'"{key}"' in line for key in QUIET_RECORD_KEYS):
        return False
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        return False
    return isinstance(record, dict) and record.keys() == QUIET_RECORD_KEYS


def _is_sarif_report(payload: dict[str, object]) -> bool:
    """Return True for a SARIF file that names Razin as its tool."""
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        return False
    try:
        return bool(runs[0]["tool"]["driver"]["name"] == SARIF_TOOL_NAME)
    except (KeyError, TypeError, IndexError):
        return False
