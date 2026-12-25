"""Add the results of the AI review to the SARIF export."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

from razin import __version__
from razin.constants.ai_review import (
    AI_CATEGORY_DESCRIPTIONS,
    AI_SARIF_HELP,
    AI_SARIF_INCOMPLETE_DESCRIPTION,
    AI_SARIF_INCOMPLETE_MESSAGE,
    AI_SARIF_INCOMPLETE_RULE_ID,
    AI_SARIF_LEVELS,
    AI_SARIF_RULE_ID_FORMAT,
    AI_SARIF_TOOL_NAME,
)
from razin.constants.reporting import SARIF_FINDINGS_FILENAME, SARIF_TEMP_PREFIX, SARIF_TEMP_SUFFIX
from razin.io import write_text_atomic
from razin.model.ai_review import AiAssessment, AiConcern, AiReviewResult, AiSkillReview


def append_ai_review_run(out_root: Path, workspace_root: Path, result: AiReviewResult) -> None:
    """Add the AI review as its own run to the SARIF file that the scan wrote.

    A separate run with another tool name keeps AI results apart from the
    deterministic findings, which stay exactly as they were written.
    """
    path = out_root / SARIF_FINDINGS_FILENAME
    document = json.loads(path.read_text(encoding="utf-8"))
    document["runs"].append(build_ai_review_run(workspace_root, result))
    write_text_atomic(
        path=path,
        content=json.dumps(document, indent=2) + "\n",
        temp_prefix=SARIF_TEMP_PREFIX,
        temp_suffix=SARIF_TEMP_SUFFIX,
    )


def build_ai_review_run(workspace_root: Path, result: AiReviewResult) -> dict[str, Any]:
    """Return a SARIF run with every verified concern and every skill without a full review."""
    results: list[dict[str, Any]] = []
    for review in result.reviews:
        skill_file = workspace_root / review.path
        if review.assessment is not None:
            results.extend(
                _concern_result(skill_file, review, review.assessment, item) for item in review.assessment.concerns
            )
        if review.status != "complete":
            results.append(_incomplete_result(skill_file, review))
    return {
        "tool": {
            "driver": {
                "name": AI_SARIF_TOOL_NAME,
                "version": __version__,
                "rules": [_rule(rule_id) for rule_id in sorted({item["ruleId"] for item in results})],
            },
        },
        "results": results,
        "properties": {
            "advisory": True,
            "provider": result.provider,
            "model": result.model,
            "reviewStatuses": dict(sorted(Counter(review.status for review in result.reviews).items())),
            "reviews": [_review_properties(review) for review in result.reviews],
        },
    }


def _concern_result(
    skill_file: Path, review: AiSkillReview, assessment: AiAssessment, concern: AiConcern
) -> dict[str, Any]:
    """Return the SARIF result of one concern."""
    rule_id = AI_SARIF_RULE_ID_FORMAT.format(category=concern.category)
    explanation = concern.explanation or AI_CATEGORY_DESCRIPTIONS[concern.category]
    # Code scanning shows only the first sentence in lists, so the concern itself comes first.
    message = f"{explanation.rstrip('.')}. AI review by {review.model}, verdict for this skill: {assessment.verdict}."
    is_benign = assessment.verdict == "benign"
    return {
        "ruleId": rule_id,
        "level": "note" if is_benign else AI_SARIF_LEVELS[concern.severity],
        "message": {"text": _plain_message(message)},
        "locations": [
            _location(
                skill_file.parent / concern.path,
                {"startLine": concern.line, "snippet": {"text": concern.quote}},
            )
        ],
        # Without the explanation, which is worded differently in every run.
        "partialFingerprints": {"aiConcernId": _fingerprint(review.path, concern.path, rule_id, concern.quote)},
        "properties": {
            "skill": review.skill,
            "severity": concern.severity,
            **_review_properties(review),
        },
    }


def _incomplete_result(skill_file: Path, review: AiSkillReview) -> dict[str, Any]:
    """Return a result for a skill without a full review, so that no result never looks like a pass."""
    gaps = sorted({member.reason for member in review.omitted if member.is_gap})
    reason = review.reason or f"not shown to the model: {', '.join(gaps)}"
    return {
        "ruleId": AI_SARIF_INCOMPLETE_RULE_ID,
        "level": "note",
        "message": {"text": _plain_message(AI_SARIF_INCOMPLETE_MESSAGE.format(status=review.status, reason=reason))},
        "locations": [_location(skill_file, {"startLine": 1})],
        "partialFingerprints": {"aiConcernId": _fingerprint(review.path, AI_SARIF_INCOMPLETE_RULE_ID)},
        "properties": {"skill": review.skill, **_review_properties(review)},
    }


def _review_properties(review: AiSkillReview) -> dict[str, object]:
    """Return who reviewed a skill and how it ended."""
    return {
        "path": review.path,
        "provider": review.provider,
        "model": review.model,
        "status": review.status,
        "verdict": review.assessment.verdict if review.assessment is not None else None,
    }


def _rule(rule_id: str) -> dict[str, Any]:
    """Return the description of a rule."""
    if rule_id == AI_SARIF_INCOMPLETE_RULE_ID:
        description = AI_SARIF_INCOMPLETE_DESCRIPTION
    else:
        description = next(
            text
            for category, text in AI_CATEGORY_DESCRIPTIONS.items()
            if rule_id == AI_SARIF_RULE_ID_FORMAT.format(category=category)
        )
    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": f"AI review: {description}"},
        "fullDescription": {"text": f"{description}. {AI_SARIF_HELP}"},
        "help": {"text": AI_SARIF_HELP},
    }


def _location(path: Path, region: dict[str, object]) -> dict[str, Any]:
    """Return a location with the same path format as the deterministic findings."""
    return {"physicalLocation": {"artifactLocation": {"uri": str(path)}, "region": region}}


def _plain_message(text: str) -> str:
    """Return text that SARIF viewers show as it is.

    The model can repeat text from a hostile skill, so links are broken up.
    SARIF reads ``{0}`` as a placeholder, so literal braces are doubled.
    """
    return text.replace("](", "] (").replace("{", "{{").replace("}", "}}")


def _fingerprint(*parts: str) -> str:
    """Return an identity that stays the same when another model finds the same problem."""
    return hashlib.sha256("\0".join(parts).encode("utf-8", errors="surrogateescape")).hexdigest()[:16]
