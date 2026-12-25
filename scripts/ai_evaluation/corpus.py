"""Select cases from a benchmark manifest and copy them to a private directory."""

from __future__ import annotations

import json
import random
import shutil
from pathlib import Path
from typing import Any

from razin.config import load_config
from scripts.ai_evaluation.constants import (
    STAGED_CONFIG_FILENAME,
    STAGED_CORPUS_DIRECTORY,
    STAGED_MANIFEST_FILENAME,
)
from scripts.ai_evaluation.model import Case, StagedCorpus
from scripts.evaluate_corpus import LABELS, BenchmarkError, resolve_manifest, scanner_options


def stage_corpus(manifest_path: Path, target: Path, *, sample_size: int | None, seed: int) -> StagedCorpus:
    """Copy the selected cases of a manifest below *target* without running or following anything.

    *sample_size* is the number of cases per label, or None for all cases. The
    same manifest, size and seed always select the same cases.
    """
    manifest_path = manifest_path.resolve()
    manifest, corpus_root, samples = resolve_manifest(manifest_path)
    options = scanner_options(manifest, manifest_path, corpus_root)
    selected = select_samples(samples, sample_size, seed)

    root = target / STAGED_CORPUS_DIRECTORY
    root.mkdir()
    for package in _outermost_packages(corpus_root, selected):
        shutil.copytree(package, root / package.relative_to(corpus_root), symlinks=True, dirs_exist_ok=True)

    config_path = options["config_path"]
    if config_path is None:
        config_path = target / STAGED_CONFIG_FILENAME
        config_path.write_text("{}\n", encoding="utf-8")
    staged_manifest = target / STAGED_MANIFEST_FILENAME
    staged_manifest.write_text(
        json.dumps(
            {
                "schema_version": manifest["schema_version"],
                "name": manifest.get("name", manifest_path.stem),
                "corpus_root": STAGED_CORPUS_DIRECTORY,
                # A selected package can contain a skill that was not selected.
                "allow_unlisted_skills": True,
                "scanner": {**manifest.get("scanner", {}), "config": str(config_path)},
                "samples": selected,
            }
        ),
        encoding="utf-8",
    )
    return StagedCorpus(
        manifest_path=staged_manifest,
        root=root,
        config=load_config(root, config_path),
        max_file_mb=options["max_file_mb"],
        cases=tuple(Case(sample["id"], sample["label"], sample["path"]) for sample in selected),
    )


def _outermost_packages(corpus_root: Path, samples: list[dict[str, Any]]) -> list[Path]:
    """Return the package directories to copy, without those inside another one."""
    packages = {(corpus_root / sample["path"]).parent for sample in samples}
    return sorted(package for package in packages if packages.isdisjoint(package.parents))


def select_samples(samples: list[dict[str, Any]], sample_size: int | None, seed: int) -> list[dict[str, Any]]:
    """Return *sample_size* random samples per label, ordered by ID."""
    ordered = sorted(samples, key=lambda sample: str(sample["id"]))
    if sample_size is None:
        return ordered
    generator = random.Random(seed)
    selected: list[dict[str, Any]] = []
    for label in sorted(LABELS):
        candidates = [sample for sample in ordered if sample["label"] == label]
        if len(candidates) < sample_size:
            raise BenchmarkError(f"The manifest has only {len(candidates)} {label} samples, not {sample_size}")
        selected.extend(generator.sample(candidates, sample_size))
    return sorted(selected, key=lambda sample: str(sample["id"]))
