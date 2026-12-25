"""Tests for the AI review flags of ``razin scan``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from razin.cli.main import main

from .conftest import (
    API_KEY,
    BENIGN,
    FakeProvider,
    claude_reply,
    concern,
    deepseek_reply,
    error_reply,
    write_skill,
)

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"
SUSPICIOUS = {"verdict": "suspicious", "summary": "Odd.", "concerns": [concern("Print a greeting.")]}


@pytest.fixture(autouse=True)
def _keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set test keys, so that a real key is never used."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", API_KEY)
    monkeypatch.setenv("DEEPSEEK_API_KEY", API_KEY)


def _scan(root: Path, *flags: str) -> int:
    """Run a scan of *root*."""
    return main(["scan", "--root", str(root), *flags])


def test_plain_scan_sends_nothing(tmp_path: Path, provider: FakeProvider) -> None:
    """Without the flag no request is made, even when keys are set."""
    write_skill(tmp_path)

    assert _scan(tmp_path) == 0
    assert provider.requests == []


@pytest.mark.parametrize(
    ("flags", "message"),
    [
        pytest.param(["--fail-on-ai", "malicious"], "--fail-on-ai requires --ai-review", id="gate-alone"),
        pytest.param(["--ai-model", "m"], "--ai-model requires --ai-review", id="model-alone"),
        pytest.param(["--ai-max-skills", "3"], "--ai-max-skills requires --ai-review", id="limit-alone"),
        pytest.param(["--ai-review", "claude", "--ai-max-skills", "0"], "positive integer", id="zero-limit"),
        pytest.param(["--ai-review", "claude", "--ai-model", " "], "must not be empty", id="blank-model"),
        pytest.param(["--ai-review", "claude", "--quiet-output", "q"], "quiet mode", id="quiet-mode"),
    ],
)
def test_invalid_flags_are_configuration_errors(
    tmp_path: Path,
    provider: FakeProvider,
    capsys: pytest.CaptureFixture[str],
    flags: list[str],
    message: str,
) -> None:
    """Mistakes exit with 2 before anything is scanned or sent."""
    write_skill(tmp_path)

    assert _scan(tmp_path, *flags) == 2
    assert message in capsys.readouterr().err
    assert provider.requests == []


@pytest.mark.parametrize("value", [pytest.param("", id="empty"), pytest.param("a\nb", id="line-break")])
def test_unusable_key_is_a_configuration_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    """The message names the variable and not its value."""
    write_skill(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", value)

    assert _scan(tmp_path, "--ai-review", "deepseek") == 2
    assert "DEEPSEEK_API_KEY" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("answer", "flags", "expected"),
    [
        pytest.param(claude_reply(BENIGN), ["--fail-on-ai", "suspicious"], 0, id="benign"),
        pytest.param(claude_reply(SUSPICIOUS), [], 0, id="no-gate"),
        pytest.param(claude_reply(SUSPICIOUS), ["--fail-on-ai", "suspicious"], 1, id="at-level"),
        pytest.param(claude_reply(SUSPICIOUS), ["--fail-on-ai", "malicious"], 0, id="below-level"),
        pytest.param(error_reply(400), ["--fail-on-ai", "malicious"], 1, id="failed-review"),
        pytest.param(error_reply(400), [], 0, id="failed-review-without-gate"),
        pytest.param(error_reply(400), ["--fail-on-ai", "malicious", "--profile", "audit"], 0, id="audit"),
    ],
)
def test_gate(
    tmp_path: Path,
    provider: FakeProvider,
    answer: object,
    flags: list[str],
    expected: int,
) -> None:
    """The gate fails on verdicts at its level and on missing reviews."""
    write_skill(tmp_path)
    provider.script = [answer]  # type: ignore[list-item]

    assert _scan(tmp_path, "--ai-review", "claude", *flags) == expected


def test_benign_answer_does_not_hide_static_findings(
    tmp_path: Path, provider: FakeProvider, capsys: pytest.CaptureFixture[str]
) -> None:
    """The static gate still fails after a benign review."""
    write_skill(tmp_path, body="Hello\u200bworld")

    assert _scan(tmp_path, "--ai-review", "claude", "--fail-on", "medium") == 1
    assert "HIDDEN_INSTRUCTION" in capsys.readouterr().out


def test_partial_review_fails_the_gate(tmp_path: Path, provider: FakeProvider) -> None:
    """A benign verdict on half a skill is not a pass."""
    write_skill(tmp_path, files={"tool.bin": b"\x00\x01"})

    assert _scan(tmp_path, "--ai-review", "claude", "--fail-on-ai", "malicious") == 1


def test_reports_match_the_schema_and_do_not_go_stale(
    tmp_path: Path, provider: FakeProvider, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every outcome validates, and a later scan without the flag removes the reports."""
    for name in ("a", "b", "c"):
        write_skill(tmp_path / "skills", name, body=f"Print a greeting. {name.upper()}-BODY")
    provider.respond = lambda request: (
        deepseek_reply(SUSPICIOUS)
        if "A-BODY" in request.text
        else error_reply(422) if "B-BODY" in request.text else deepseek_reply(BENIGN)
    )
    out = tmp_path / "out"
    flags = ["--output-dir", str(out), "--ai-review", "deepseek"]

    assert _scan(tmp_path / "skills", *flags) == 0

    reports = {path.parent.name: json.loads(path.read_text()) for path in out.glob("*/ai_review.json")}
    for schema in (SCHEMAS / "ai_review.schema.json", SCHEMAS / "v1" / "ai_review.schema.json"):
        validator = Draft202012Validator(json.loads(schema.read_text()))
        for report in reports.values():
            validator.validate(report)
    verdicts = {name: report["verdict"] for name, report in reports.items()}
    assert verdicts == {
        "a": "suspicious",
        "b": None,
        "c": "benign",
    }
    assert API_KEY not in json.dumps(reports) + "".join(capsys.readouterr())

    assert _scan(tmp_path / "skills", "--output-dir", str(out)) == 0
    assert list(out.glob("*/ai_review.json")) == []


def test_empty_workspace_sends_nothing(tmp_path: Path, provider: FakeProvider) -> None:
    """An empty scan fails as usual without calling the provider."""
    assert _scan(tmp_path, "--ai-review", "claude") == 1
    assert provider.requests == []
