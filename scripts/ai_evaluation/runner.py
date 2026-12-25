"""Run the static scan and the AI reviews on a staged corpus."""

from __future__ import annotations

import sys
import time
from collections.abc import Iterator

from razin.ai_review import PROVIDERS, review_workspace
from razin.ai_review.bundle import build_skill_bundle
from razin.ai_review.prompt import build_user_prompt
from razin.types.ai_review import AiProviderName
from scripts.ai_evaluation.constants import NO_ANSWERS_ERROR
from scripts.ai_evaluation.metrics import static_outcome
from scripts.ai_evaluation.model import AiCaseResult, AiRun, ProviderEvaluation, StagedCorpus, StaticRun
from scripts.evaluate_corpus import evaluate


def run_static(corpus: StagedCorpus) -> StaticRun:
    """Scan the corpus with the deterministic engine only."""
    started = time.perf_counter()
    report = evaluate(corpus.manifest_path)
    return StaticRun(
        outcomes={sample["id"]: static_outcome(sample) for sample in report["samples"]},
        seconds=time.perf_counter() - started,
        provenance=report["provenance"],
    )


def run_provider(
    corpus: StagedCorpus, name: AiProviderName, *, model: str, api_key: str, runs: int
) -> Iterator[ProviderEvaluation]:
    """Review the corpus *runs* times, and yield the evaluation so far after each run.

    The remaining runs are skipped when a run gets no answer at all, for
    example because the key is wrong or the account has no credit.
    """
    finished: tuple[AiRun, ...] = ()
    for number in range(1, runs + 1):
        run = _review(corpus, name, model, api_key)
        finished += (run,)
        error = None
        if all(result.verdict is None for result in run.results.values()):
            reason = next((result.reason for result in run.results.values() if result.status == "failed"), None)
            error = NO_ANSWERS_ERROR.format(number=number, reason=reason or "no review was sent")
        yield ProviderEvaluation(name, model, finished, error)
        if error is not None:
            return


def prompt_characters(corpus: StagedCorpus) -> int:
    """Return the size of all prompts of one run, without sending anything."""
    return sum(
        len(build_user_prompt(build_skill_bundle(corpus.root / case.path, limits=corpus.config.package_analysis)))
        for case in corpus.cases
    )


def _review(corpus: StagedCorpus, name: AiProviderName, model: str, api_key: str) -> AiRun:
    """Review every case once."""
    started = time.perf_counter()
    result = review_workspace(
        corpus.root,
        spec=PROVIDERS[name],
        api_key=api_key,
        config=corpus.config,
        model=model,
        max_skills=sys.maxsize,
        max_file_mb=corpus.max_file_mb,
        only_paths=frozenset(case.path for case in corpus.cases),
    )
    seconds = time.perf_counter() - started
    reviews = {review.path: review for review in result.reviews}
    results: dict[str, AiCaseResult] = {}
    for case in corpus.cases:
        review = reviews.get(case.path)
        if review is None:
            results[case.id] = AiCaseResult("not-reviewed", None, model, "the skill was not discovered")
        else:
            verdict = review.assessment.verdict if review.assessment is not None else None
            results[case.id] = AiCaseResult(review.status, verdict, review.model, review.reason)
    return AiRun(results=results, usage=result.usage, seconds=seconds)
