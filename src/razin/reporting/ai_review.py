"""Reports of the optional AI review."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from razin.ai_review.response import clean_text
from razin.constants.ai_review import AI_REVIEW_FILENAME
from razin.constants.reporting import REPORT_TEMP_PREFIX, REPORT_TEMP_SUFFIX
from razin.io import write_json_atomic
from razin.model.ai_review import AiReviewResult, AiSkillReview
from razin.types.ai_review import AiGateLevel


def write_ai_review_reports(out_root: Path, result: AiReviewResult) -> None:
    """Write one JSON report per skill next to its scan reports."""
    for review in result.reviews:
        write_json_atomic(
            path=out_root / review.skill / AI_REVIEW_FILENAME,
            payload=review.to_dict(),
            temp_prefix=REPORT_TEMP_PREFIX,
            temp_suffix=REPORT_TEMP_SUFFIX,
        )


def render_ai_review(result: AiReviewResult, *, gate: AiGateLevel | None, gate_failed: bool) -> str:
    """Render the terminal section, listing every skill that needs attention."""
    counts = Counter(review.assessment.verdict if review.assessment else review.status for review in result.reviews)
    usage = result.usage
    lines = [
        f"  AI review   {result.provider} ({result.model}); advisory, results can vary between runs",
        f"  AI verdicts {' / '.join(f'{count} {label}' for label, count in sorted(counts.items()))}",
        f"  AI tokens   {usage.input_tokens} in / {usage.output_tokens} out",
    ]
    if gate is not None:
        lines.append(f"  AI gate     {'FAIL' if gate_failed else 'PASS'} (--fail-on-ai {gate})")
    for review in result.reviews:
        lines.extend(_render_skill(review))
    return "\n".join([*lines, ""])


def _render_skill(review: AiSkillReview) -> list[str]:
    """Render one skill, or nothing when it is benign and fully reviewed."""
    assessment = review.assessment
    if assessment is None:
        return ["", f"  {review.skill}: {review.status} ({review.reason})"]
    if assessment.verdict == "benign" and review.status == "complete" and not assessment.concerns:
        return []
    suffix = "" if review.status == "complete" else " (partial review: some files were not shown to the model)"
    lines = ["", f"  {review.skill}: {assessment.verdict}{suffix}", f"    {assessment.summary}"]
    for concern in assessment.concerns:
        path = clean_text(concern.path)
        lines.append(f"    - [{concern.severity}] {concern.category} at {path}:{concern.line}")
        lines.append(f"      {concern.explanation}")
    return lines
