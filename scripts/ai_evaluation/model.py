"""Data models for the AI evaluation."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from razin.config import RazinConfig
from razin.model.ai_review import TokenUsage
from razin.types.ai_review import AiProviderName, AiReviewStatus, AiVerdict

Label = Literal["benign", "malicious"]
Outcome = Literal["flagged", "clear", "unresolved"]


@dataclass(frozen=True)
class Case:
    """One labeled skill package."""

    id: str
    label: Label
    path: str


@dataclass(frozen=True)
class StagedCorpus:
    """Private copy of the selected cases, so that every system reads the same files."""

    manifest_path: Path
    root: Path
    config: RazinConfig
    max_file_mb: int | None
    cases: tuple[Case, ...]


@dataclass(frozen=True)
class StaticRun:
    """Outcome of the deterministic scan for every case."""

    outcomes: Mapping[str, Outcome]
    seconds: float
    provenance: Mapping[str, object]


@dataclass(frozen=True)
class AiCaseResult:
    """Answer of one provider for one case."""

    status: AiReviewStatus
    verdict: AiVerdict | None
    model: str
    reason: str | None = None


@dataclass(frozen=True)
class AiRun:
    """One review of all cases by one provider."""

    results: Mapping[str, AiCaseResult]
    usage: TokenUsage
    seconds: float


@dataclass(frozen=True)
class ProviderEvaluation:
    """All runs of one provider. *error* tells why fewer runs than requested exist."""

    provider: AiProviderName
    model: str
    runs: tuple[AiRun, ...]
    error: str | None = None


@dataclass(frozen=True)
class Score:
    """Number of cases per label and outcome."""

    attacks_caught: int
    attacks_missed: int
    attacks_unresolved: int
    false_alarms: int
    benign_cleared: int
    benign_unresolved: int
