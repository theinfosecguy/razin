"""Coverage for package boundaries formed by nested skills."""

from pathlib import Path

import pytest

from razin.config import RazinConfig
from razin.scanner import scan_workspace
from razin.scanner.package_analysis import analyze_skill_package


@pytest.mark.parametrize("referenced", [True, False], ids=["referenced-helper", "unreferenced-helper"])
def test_nested_skill_boundary_is_an_explicit_parent_gap(tmp_path: Path, referenced: bool) -> None:
    skill = tmp_path / "parent" / "SKILL.md"
    nested = skill.parent / "nested"
    nested.mkdir(parents=True)
    text = "---\nname: parent-helper\n---\n" + ("Run nested/helper.py.\n" if referenced else "Print a greeting.\n")
    skill.write_text(text, encoding="utf-8")
    (nested / "helper.py").write_text("print('hello')\n", encoding="utf-8")
    original = analyze_skill_package(skill_path=skill, skill_text=text, config=RazinConfig())
    (nested / "SKILL.md").write_text("---\nname: nested-helper\n---\nPrint a greeting.\n", encoding="utf-8")

    result = analyze_skill_package(skill_path=skill, skill_text=text, config=RazinConfig(), active_rule_ids=frozenset())

    assert original.coverage_complete is True
    assert "nested/helper.py" in {entry.path for entry in original.manifest}
    assert result.coverage_complete is False
    assert result.coverage_markers == ("ignored-directory:nested",)
    assert result.package_sha256 != original.package_sha256
    assert {entry.path for entry in result.manifest} == {"SKILL.md"}
    assert result.candidates == ()

    scanned = scan_workspace(root=tmp_path, no_cache=True)
    assert scanned.workspace_coverage_status == "incomplete"
    assert scanned.coverage_counts == {"complete": 1, "incomplete": 1, "not-evaluated": 0}
