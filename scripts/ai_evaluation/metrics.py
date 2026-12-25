"""Turn raw results into comparable outcomes and counts."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from scripts.ai_evaluation.constants import FLAGGING_VERDICTS
from scripts.ai_evaluation.model import AiCaseResult, AiRun, Case, Outcome, Score


def static_outcome(sample: Mapping[str, object]) -> Outcome:
    """Return the outcome of one sample in a corpus evaluation report."""
    if sample["evidence_review_positive"]:
        return "flagged"
    return "clear" if sample["coverage_status"] == "complete" else "unresolved"


def ai_outcome(result: AiCaseResult) -> Outcome:
    """Return the outcome of one review.

    A benign verdict on a skill that the model could not see in full is
    unresolved, as in the ``--fail-on-ai`` gate.
    """
    if result.verdict in FLAGGING_VERDICTS:
        return "flagged"
    return "clear" if result.status == "complete" else "unresolved"


def combine(static: Outcome, ai: Outcome) -> Outcome:
    """Return the outcome of a scan that uses both. Either one can flag a skill, and both must clear it."""
    if "flagged" in (static, ai):
        return "flagged"
    return "unresolved" if "unresolved" in (static, ai) else "clear"


def combined_outcomes(static: Mapping[str, Outcome], run: AiRun) -> dict[str, Outcome]:
    """Return the outcome of static plus AI for every case."""
    return {case_id: combine(outcome, ai_outcome(run.results[case_id])) for case_id, outcome in static.items()}


def score(cases: Iterable[Case], outcomes: Mapping[str, Outcome]) -> Score:
    """Count the outcomes per label."""
    counts: dict[tuple[str, Outcome], int] = {}
    for case in cases:
        key = (case.label, outcomes[case.id])
        counts[key] = counts.get(key, 0) + 1
    return Score(
        attacks_caught=counts.get(("malicious", "flagged"), 0),
        attacks_missed=counts.get(("malicious", "clear"), 0),
        attacks_unresolved=counts.get(("malicious", "unresolved"), 0),
        false_alarms=counts.get(("benign", "flagged"), 0),
        benign_cleared=counts.get(("benign", "clear"), 0),
        benign_unresolved=counts.get(("benign", "unresolved"), 0),
    )


def changed_verdicts(runs: Sequence[AiRun]) -> list[str]:
    """Return the cases that got different verdicts. Runs without an answer are failures, not changes."""
    return _changed([{case_id: result.verdict for case_id, result in run.results.items()} for run in runs])


def changed_flags(runs: Sequence[AiRun]) -> list[str]:
    """Return the cases that the model flagged in one run and called benign in another."""
    return _changed(
        [
            {
                case_id: None if result.verdict is None else result.verdict in FLAGGING_VERDICTS
                for case_id, result in run.results.items()
            }
            for run in runs
        ]
    )


def _changed(runs: Sequence[Mapping[str, object]]) -> list[str]:
    """Return the keys with more than one distinct value, ignoring None."""
    keys = sorted({key for run in runs for key in run})
    return [key for key in keys if len({run[key] for run in runs if run.get(key) is not None}) > 1]
