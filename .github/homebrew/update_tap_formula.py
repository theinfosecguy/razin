"""Generate/update the Razin Homebrew formula file for the tap repository."""

from __future__ import annotations

import argparse
import json
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.request import urlopen

PYPI_BASE_URL = "https://pypi.org/pypi"
DEFAULT_PYTHON_FORMULA = "python@3.14"
LOCK_FILE = Path(__file__).resolve().parents[2] / "uv.lock"
LOCK_HASH_PREFIX = "sha256:"


@dataclass(frozen=True)
class SdistRelease:
    """Represents a Python package source distribution from PyPI."""

    name: str
    version: str
    url: str
    sha256: str


def _load_pypi_json(package: str) -> dict:
    with urlopen(f"{PYPI_BASE_URL}/{package}/json", timeout=30) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


def _latest_sdist_release(package: str) -> SdistRelease:
    payload = _load_pypi_json(package)
    version = payload["info"]["version"]
    for artifact in payload.get("urls", []):
        if artifact.get("packagetype") == "sdist":
            return SdistRelease(
                name=package,
                version=version,
                url=artifact["url"],
                sha256=artifact["digests"]["sha256"],
            )
    raise ValueError(f"No sdist artifact found on PyPI for {package}=={version}")


def _locked_dependencies(package: str, lock_file: Path) -> list[SdistRelease]:
    """Return the source distribution of every direct and indirect dependency, sorted by name.

    Homebrew installs resources without resolving dependencies, so each one must be listed.
    """
    lock = tomllib.loads(lock_file.read_text(encoding="utf-8"))
    packages = {entry["name"]: entry for entry in lock["package"]}
    found: dict[str, SdistRelease] = {}
    pending = [package]
    while pending:
        for dependency in packages[pending.pop()].get("dependencies", []):
            name = dependency["name"]
            if name in found:
                continue
            entry = packages[name]
            sdist = entry.get("sdist")
            if sdist is None:
                raise ValueError(f"No source distribution for {name} in {lock_file}")
            found[name] = SdistRelease(
                name=name,
                version=entry["version"],
                url=sdist["url"],
                sha256=sdist["hash"].removeprefix(LOCK_HASH_PREFIX),
            )
            pending.append(name)
    return [found[name] for name in sorted(found)]


def _render_resource(release: SdistRelease) -> str:
    """Return the resource block of one dependency."""
    return f"""  resource "{release.name}" do
    url "{release.url}"
    sha256 "{release.sha256}"
  end
"""


def _render_formula(
    *,
    razin: SdistRelease,
    dependencies: Iterable[SdistRelease],
    python_formula: str,
) -> str:
    """Return the formula with every dependency as a resource."""
    resources = "\n".join(_render_resource(release) for release in dependencies)
    return f"""class Razin < Formula
  include Language::Python::Virtualenv

  desc "Static analysis scanner for SKILL.md-defined agent skills"
  homepage "https://github.com/theinfosecguy/razin"
  url "{razin.url}"
  sha256 "{razin.sha256}"
  license "MIT"

  depends_on "libyaml"
  depends_on "{python_formula}"

{resources}
  def install
    virtualenv_install_with_resources
  end

  test do
    skill_dir = testpath/"sample"
    skill_dir.mkpath
    (skill_dir/"SKILL.md").write <<~MARKDOWN
      ---
      name: sample-skill
      ---
      # Sample
      command: run-this
    MARKDOWN

    shell_output("#{{bin}}/razin --version")
    system bin/"razin", "scan", "-r", testpath.to_s, "-o", (testpath/"output").to_s, "--no-stdout"
    assert_path_exists testpath/"output"/"sample-skill"/"summary.json"
  end
end
"""


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Update Razin Homebrew formula for tap repo")
    parser.add_argument("--output", required=True, type=Path, help="Path to Formula/razin.rb in tap clone")
    parser.add_argument(
        "--python-formula",
        default=DEFAULT_PYTHON_FORMULA,
        help=f'Python formula dependency name (default: "{DEFAULT_PYTHON_FORMULA}")',
    )
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    razin = _latest_sdist_release("razin")
    dependencies = _locked_dependencies("razin", LOCK_FILE)
    formula = _render_formula(razin=razin, dependencies=dependencies, python_formula=args.python_formula)
    args.output.write_text(formula, encoding="utf-8")
    versions = ", ".join(f"{release.name} {release.version}" for release in (razin, *dependencies))
    print(f"Updated {args.output} -> {versions}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
