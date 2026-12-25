"""Build the JSON report and the summary table."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import asdict
from statistics import median

from scripts.ai_evaluation.constants import (
    AI_EVALUATION_SCHEMA_VERSION,
    COMBINED_SYSTEM_FORMAT,
    STATIC_SYSTEM,
)
from scripts.ai_evaluation.metrics import changed_flags, changed_verdicts, combined_outcomes, score
from scripts.ai_evaluation.model import AiRun, Case, ProviderEvaluation, Score, StaticRun


def build_report(
    *,
    manifest_sha256: str,
    sample_size: int | None,
    seed: int,
    requested_runs: int,
    cases: Sequence[Case],
    static: StaticRun,
    providers: Sequence[ProviderEvaluation],
) -> dict[str, object]:
    """Return the complete comparison, down to the verdict of every case in every run."""
    static_score = score(cases, static.outcomes)
    return {
        "schema_version": AI_EVALUATION_SCHEMA_VERSION,
        "selection": {
            "manifest_sha256": manifest_sha256,
            "sample_size_per_label": sample_size,
            "seed": seed,
            "malicious": sum(case.label == "malicious" for case in cases),
            "benign": sum(case.label == "benign" for case in cases),
        },
        "requested_runs": requested_runs,
        "provenance": {
            key: static.provenance[key]
            for key in ("corpus_sha256", "scanner_version", "scanner_source_sha256", "python", "platform")
        },
        "systems": {
            STATIC_SYSTEM: {"score": asdict(static_score), "seconds": round(static.seconds, 2)},
            **{
                COMBINED_SYSTEM_FORMAT.format(provider=item.provider): _provider_report(
                    item, cases, static, static_score
                )
                for item in providers
            },
        },
        "cases": [
            {
                "id": case.id,
                "label": case.label,
                "static": static.outcomes[case.id],
                "ai": {item.provider: [asdict(run.results[case.id]) for run in item.runs] for item in providers},
            }
            for case in cases
        ],
    }


def render_table(cases: Sequence[Case], static: StaticRun, providers: Sequence[ProviderEvaluation]) -> str:
    """Return a Markdown table that compares the systems. Ranges show the lowest and highest run."""
    malicious = sum(case.label == "malicious" for case in cases)
    benign = len(cases) - malicious
    static_score = score(cases, static.outcomes)
    scores = [_scores(item, cases, static) for item in providers]

    def score_row(title: str, value: Callable[[Score], int]) -> list[str]:
        return [title, str(value(static_score)), *(_spread([value(item) for item in items]) for items in scores)]

    def run_row(title: str, value: Callable[[AiRun], float], static_value: str = "-") -> list[str]:
        return [title, static_value, *(_spread([value(run) for run in item.runs]) for item in providers)]

    rows = [
        ["", "Static only", *(f"Static + {item.model}" for item in providers)],
        ["---"] * (len(providers) + 2),
        score_row(f"Attacks caught (of {malicious})", lambda item: item.attacks_caught),
        score_row(f"False alarms (of {benign})", lambda item: item.false_alarms),
        score_row("Unresolved cases", lambda item: item.attacks_unresolved + item.benign_unresolved),
        run_row("AI reviews without an answer", lambda run: sum(item.verdict is None for item in run.results.values())),
        ["Cases with a changed verdict", "-", *(_changes(changed_verdicts(item.runs), item) for item in providers)],
        ["Cases that changed between flagged and benign", "-"]
        + [_changes(changed_flags(item.runs), item) for item in providers],
        run_row("Input tokens per run", lambda run: run.usage.input_tokens),
        run_row("Output tokens per run", lambda run: run.usage.output_tokens),
        run_row("Seconds per run", lambda run: round(run.seconds), f"{round(static.seconds):,}"),
        ["Runs", "1", *(str(len(item.runs)) for item in providers)],
    ]
    return "\n".join(f"| {' | '.join(row)} |" for row in rows)


def _provider_report(
    item: ProviderEvaluation, cases: Sequence[Case], static: StaticRun, static_score: Score
) -> dict[str, object]:
    """Return the results of one provider."""
    return {
        "provider": item.provider,
        "model": item.model,
        "error": item.error,
        "runs": [
            {
                "score": asdict(result),
                "extra_attacks_caught": result.attacks_caught - static_score.attacks_caught,
                "extra_false_alarms": result.false_alarms - static_score.false_alarms,
                "review_statuses": dict(sorted(Counter(item.status for item in run.results.values()).items())),
                "usage": asdict(run.usage),
                "seconds": round(run.seconds, 2),
            }
            for run, result in zip(item.runs, _scores(item, cases, static), strict=True)
        ],
        "changed_verdicts": changed_verdicts(item.runs),
        "changed_flags": changed_flags(item.runs),
    }


def _scores(item: ProviderEvaluation, cases: Sequence[Case], static: StaticRun) -> list[Score]:
    """Return the score of static plus AI for every run."""
    return [score(cases, combined_outcomes(static.outcomes, run)) for run in item.runs]


def _changes(changed: Sequence[str], item: ProviderEvaluation) -> str:
    """Return the number of changed cases, or a dash when there is nothing to compare."""
    return str(len(changed)) if len(item.runs) > 1 else "-"


def _spread(values: Sequence[float]) -> str:
    """Return the median, with the range when the runs differ."""
    if not values:
        return "-"
    middle = f"{median(values):,.0f}"
    return middle if min(values) == max(values) else f"{middle} ({min(values):,.0f} to {max(values):,.0f})"
