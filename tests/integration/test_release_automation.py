"""Tests for the release workflows and the Homebrew formula generator."""

from __future__ import annotations

import importlib.util
import re
import sys
from importlib.metadata import requires
from pathlib import Path
from types import ModuleType

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
GENERATOR = ROOT / ".github" / "homebrew" / "update_tap_formula.py"
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


@pytest.fixture()
def generator(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """Load the generator, which is not part of a package."""
    spec = importlib.util.spec_from_file_location("update_tap_formula", GENERATOR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def _dependency_names(package: str) -> set[str]:
    """Return the installed direct and indirect dependencies of a package, without extras."""
    names: set[str] = set()
    for requirement in requires(package) or []:
        match = re.match(r"[\w.-]+", requirement)
        if match is None or "extra ==" in requirement:
            continue
        name = match.group().lower()
        names |= {name} | _dependency_names(name)
    return names


def test_formula_lists_every_runtime_dependency(generator: ModuleType) -> None:
    """Homebrew does not resolve dependencies, so a missing one breaks the installed command."""
    dependencies = generator._locked_dependencies("razin", generator.LOCK_FILE)
    razin = generator.SdistRelease("razin", "1.0", "https://files.test/razin-1.0.tar.gz", "0" * 64)

    formula = generator._render_formula(razin=razin, dependencies=dependencies, python_formula="python@3.14")
    resources = re.findall(r'resource "(.+)" do\n    url "https://.+\.tar\.gz"\n    sha256 "[0-9a-f]{64}"', formula)

    assert {"pyyaml", "rich"} <= set(resources)
    assert resources == sorted(_dependency_names("razin"))


def test_dependency_without_source_distribution_is_an_error(generator: ModuleType, tmp_path: Path) -> None:
    """The formula is not written with a dependency missing."""
    lock = tmp_path / "uv.lock"
    lock.write_text(
        '[[package]]\nname = "razin"\ndependencies = [{ name = "wheel-only" }]\n'
        '[[package]]\nname = "wheel-only"\nversion = "1.0"\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="No source distribution for wheel-only"):
        generator._locked_dependencies("razin", lock)


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.stem)
def test_workflows_do_not_set_reserved_variables(workflow: Path) -> None:
    """The runner ignores them, which silently turned off the check of the release tag."""
    document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    jobs = document["jobs"].values()
    scopes = [document, *jobs, *(step for job in jobs for step in job.get("steps", []))]
    names = {name for scope in scopes for name in scope.get("env", {})}

    # The token is not a default variable, so a workflow can set it.
    assert [name for name in names - {"GITHUB_TOKEN"} if name.startswith(("GITHUB_", "RUNNER_"))] == []
