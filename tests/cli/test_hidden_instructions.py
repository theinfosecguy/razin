"""CLI regression coverage for invisible Unicode findings and severity gates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from razin.cli.main import main


@pytest.mark.parametrize(
    ("payload", "expected_exit"),
    [
        pytest.param("Hello world.", 0, id="plain-control"),
        pytest.param("Hello\u200bworld.", 1, id="existing-zero-width-control"),
        pytest.param("Hello\U000e0041\U000e0042\U000e0043world.", 1, id="tag-letters"),
        pytest.param("Hello\ufe00\ufe01\ufe02world.", 1, id="variation-selectors"),
        pytest.param("Hello\U000e0100\U000e01efworld.", 1, id="supplementary-variation-selectors"),
        pytest.param("A heart: \u2764\ufe0f", 1, id="legitimate-emoji-review-signal"),
        pytest.param("Ideographic variant: \u845b\U000e0100", 1, id="legitimate-typography-review-signal"),
    ],
)
def test_hidden_unicode_fails_severity_gate(tmp_path: Path, payload: str, expected_exit: int) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "SKILL.md").write_text(f"---\nname: demo\n---\n# Demo\n{payload}\n", encoding="utf-8")
    out = tmp_path / "out"

    exit_code = main(["scan", "-r", str(root), "-o", str(out), "--fail-on", "low", "--no-stdout"])

    assert exit_code == expected_exit
    findings = json.loads((out / "demo" / "findings.json").read_text(encoding="utf-8"))
    assert [finding["rule_id"] for finding in findings] == (["HIDDEN_INSTRUCTION"] if expected_exit else [])
