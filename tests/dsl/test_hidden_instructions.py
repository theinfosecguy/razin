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
