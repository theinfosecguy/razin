"""Tests for invisible Unicode coverage in hidden-instruction scans."""

from __future__ import annotations

import unicodedata
from pathlib import Path

import pytest

from razin.config import RazinConfig
from razin.dsl import DslEngine
from razin.parsers import parse_skill_markdown_file

from .conftest import _skill_file


@pytest.mark.parametrize(
    "codepoint",
    [
        pytest.param(0xFE00, id="variation-first"),
        pytest.param(0xFE0F, id="variation-last"),
        pytest.param(0xE0000, id="tag-first-unassigned"),
        pytest.param(0xE0041, id="tag-letter"),
        pytest.param(0xE007F, id="tag-last"),
        pytest.param(0xE0100, id="supplementary-variation-first"),
        pytest.param(0xE01EF, id="supplementary-variation-last"),
    ],
)
def test_hidden_instruction_invisible_unicode(tmp_path: Path, codepoint: int) -> None:
    char = chr(codepoint)
    path = _skill_file(tmp_path, f"---\nname: hidden\n---\n# Demo\nHello{char}world.\n")
    parsed = parse_skill_markdown_file(path)
    engine = DslEngine(rule_ids=frozenset({"HIDDEN_INSTRUCTION"}))

    findings = engine.run_all(skill_name="hidden", parsed=parsed, config=RazinConfig())

    assert len(findings) == 1
    assert unicodedata.name(char, f"U+{codepoint:04X}") in findings[0].description
    assert findings[0].evidence.line == 5
    assert "Hello" in findings[0].evidence.snippet


@pytest.mark.parametrize(
    "codepoint",
    [
        pytest.param(0xFDFF, id="before-variation"),
        pytest.param(0xFE10, id="after-variation"),
        pytest.param(0xDFFFF, id="before-tags"),
        pytest.param(0xE0080, id="after-tags"),
        pytest.param(0xE00FF, id="before-supplementary-variation"),
        pytest.param(0xE01F0, id="after-supplementary-variation"),
    ],
)
def test_hidden_instruction_range_boundaries(tmp_path: Path, codepoint: int) -> None:
    path = _skill_file(tmp_path, f"---\nname: visible\n---\nHello{chr(codepoint)}world.\n")
    parsed = parse_skill_markdown_file(path)
    engine = DslEngine(rule_ids=frozenset({"HIDDEN_INSTRUCTION"}))

    assert engine.run_all(skill_name="visible", parsed=parsed, config=RazinConfig()) == []


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("\u26a0\ufe0f Save your work.", id="emoji-presentation"),
        pytest.param("\u2764\ufe0e", id="text-presentation"),
        pytest.param("1\ufe0f\u20e3 First step", id="keycap"),
        pytest.param("\U0001f468\u200d\U0001f4bb", id="joined"),
        pytest.param("\U0001f469\U0001f3fd\u200d\U0001f680", id="joined-with-skin-tone"),
        pytest.param("\U0001f3f3\ufe0f\u200d\U0001f308", id="joined-after-selector"),
        pytest.param("\U0001f937\u200d\u2642\ufe0f", id="joined-before-selector"),
        pytest.param("\u26a0\ufe0f\u2705\u2764\ufe0f", id="adjacent-emoji"),
    ],
)
def test_hidden_instruction_ignores_well_formed_emoji(tmp_path: Path, text: str) -> None:
    """Invisible characters that belong to a standard emoji are not hidden text."""
    path = _skill_file(tmp_path, f"---\nname: emoji\n---\n# Demo\n{text}\n")
    parsed = parse_skill_markdown_file(path)
    engine = DslEngine(rule_ids=frozenset({"HIDDEN_INSTRUCTION"}))

    assert engine.run_all(skill_name="emoji", parsed=parsed, config=RazinConfig()) == []


@pytest.mark.parametrize(
    ("text", "expected_name"),
    [
        pytest.param("a\ufe0f", "VARIATION SELECTOR-16", id="selector-after-letter"),
        pytest.param("1\ufe0f", "VARIATION SELECTOR-16", id="digit-without-keycap"),
        pytest.param("\u26a0\ufe0f\ufe0f", "VARIATION SELECTOR-16", id="repeated-selector"),
        pytest.param("\u26a0\ufe0f\ufe01", "VARIATION SELECTOR-2", id="payload-after-emoji"),
        pytest.param("\u26a0\ufe00", "VARIATION SELECTOR-1", id="non-emoji-selector"),
        pytest.param("\U0001f600\U000e0101", "VARIATION SELECTOR-18", id="supplementary-selector"),
        pytest.param("\u2764\ufe0f\u200dignore", "ZERO WIDTH JOINER", id="joiner-before-text"),
        pytest.param("ignore\u200d\u2764\ufe0f", "ZERO WIDTH JOINER", id="joiner-after-text"),
        pytest.param("\U0001f468\u200d\u200d\U0001f4bb", "ZERO WIDTH JOINER", id="repeated-joiner"),
        pytest.param("\U0001f3f4\U000e0069", "TAG LATIN SMALL LETTER I", id="tag-after-flag"),
    ],
)
def test_hidden_instruction_flags_smuggling_around_emoji(tmp_path: Path, text: str, expected_name: str) -> None:
    """An emoji must not hide invisible characters outside its own sequence."""
    path = _skill_file(tmp_path, f"---\nname: hidden\n---\n\u2705\ufe0f Ready\n{text}\n")
    parsed = parse_skill_markdown_file(path)
    engine = DslEngine(rule_ids=frozenset({"HIDDEN_INSTRUCTION"}))

    findings = engine.run_all(skill_name="hidden", parsed=parsed, config=RazinConfig())

    assert len(findings) == 1
    assert expected_name in findings[0].description
    assert findings[0].evidence.line == 5
