"""Tests for skill file-name matching."""

from __future__ import annotations

import pytest

from razin.utils import is_skill_markdown_name


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("SKILL.md", id="canonical"),
        pytest.param("skill.md", id="lower-case"),
        pytest.param("Skill.md", id="title-case"),
        pytest.param("SKILL.MD", id="upper-case-extension"),
        pytest.param("\u017fkill.md", id="long-s-folds-to-s"),
        pytest.param("S\u212aILL.md", id="kelvin-sign-folds-to-k"),
    ],
)
def test_skill_name_matches_any_letter_case(name: str) -> None:
    """Letter case never decides whether a file is a skill definition."""
    assert is_skill_markdown_name(name) is True


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("", id="empty"),
        pytest.param("SKILLS.md", id="plural"),
        pytest.param("my-skill.md", id="prefix"),
        pytest.param("skill.md.bak", id="suffix"),
        pytest.param("skill.markdown", id="other-extension"),
        pytest.param("skill_md", id="literal-dot"),
        pytest.param("skill.md ", id="trailing-space"),
    ],
)
def test_other_names_do_not_match(name: str) -> None:
    """Similar names are not skill definitions."""
    assert is_skill_markdown_name(name) is False
