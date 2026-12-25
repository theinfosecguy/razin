"""Tests for reviewing a whole workspace."""

from __future__ import annotations

from pathlib import Path

import pytest

from razin.ai_review import review_workspace, service
from razin.config import RazinConfig
from razin.model.ai_review import AiProviderSpec, AiReviewResult, TokenUsage
from razin.scanner import scan_workspace

from .conftest import API_KEY, BENIGN, FakeProvider, claude_reply, concern, error_reply, write_skill


def _review(root: Path, spec: AiProviderSpec, **options: object) -> AiReviewResult:
    """Review *root* with default settings."""
    return review_workspace(root, spec=spec, api_key=API_KEY, config=RazinConfig(), **options)  # type: ignore[arg-type]


def test_review_reports_each_skill_under_its_scan_name(
    tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec
) -> None:
    """Names match the static scan, also when two skills share one."""
    for group in ("a", "b"):
        write_skill(tmp_path / group, "tool")
    (tmp_path / "linked").mkdir()
    (tmp_path / "linked" / "SKILL.md").symlink_to(tmp_path / "a" / "tool" / "SKILL.md")

    result = _review(tmp_path, claude)

    scan = scan_workspace(root=tmp_path, no_cache=True)
    assert {review.skill for review in result.reviews} == {outcome.skill for outcome in scan.package_outcomes}
    assert sorted(review.status for review in result.reviews) == ["complete", "complete", "not-reviewed"]
    assert result.usage == TokenUsage(200, 20)


def test_malformed_answer_is_asked_for_again(tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec) -> None:
    """One bad answer is repeated and its tokens are counted."""
    write_skill(tmp_path)
    provider.script = [claude_reply("not json"), claude_reply(BENIGN)]

    review = _review(tmp_path, claude).reviews[0]

    assert review.status == "complete"
    assert review.usage == TokenUsage(200, 20)


def test_repeated_malformed_answers_fail_the_review(
    tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec
) -> None:
    """An unsupported accusation is dropped, but the skill does not count as reviewed."""
    write_skill(tmp_path)
    invented = {"verdict": "malicious", "summary": "Bad.", "concerns": [concern("not in the file")]}
    provider.respond = lambda _: claude_reply(invented)

    review = _review(tmp_path, claude).reviews[0]

    assert (review.status, review.assessment) == ("failed", None)
    assert len(provider.requests) == 2
    assert review.usage == TokenUsage(200, 20)


def test_refusal_uses_the_fallback_model(tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec) -> None:
    """The report names the model that answered."""
    write_skill(tmp_path)
    provider.script = [claude_reply("", stop_reason="refusal", stop_details={"category": "cyber"})]

    review = _review(tmp_path, claude).reviews[0]

    assert [request.payload["model"] for request in provider.requests] == ["claude-opus-5-6", "claude-opus-5-5"]
    assert (review.status, review.model) == ("complete", "claude-opus-5-5")


def test_refusal_by_every_model_is_a_failure(tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec) -> None:
    """Content that makes models decline cannot pass as reviewed."""
    write_skill(tmp_path)
    provider.respond = lambda _: claude_reply("", stop_reason="refusal", stop_details={"category": "cyber"})

    review = _review(tmp_path, claude).reviews[0]

    assert (review.status, review.reason) == (
        "failed",
        "claude-opus-5-5 declined to review (cyber); the skill was not cleared, "
        "so check it by hand or review it with --ai-review deepseek",
    )


def test_rejected_key_stops_the_run(tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec) -> None:
    """A bad key does not send the rest of the workspace."""
    for index in range(40):
        write_skill(tmp_path, f"tool{index:02}")
    provider.respond = lambda _: error_reply(401)

    result = _review(tmp_path, claude)

    assert len(provider.requests) < 15
    assert {review.status for review in result.reviews} == {"failed", "not-reviewed"}


def test_one_failure_does_not_affect_other_skills(
    tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec
) -> None:
    """Failures stay with the skill that caused them."""
    write_skill(tmp_path, "bad", body="TRIGGER")
    write_skill(tmp_path, "good")
    provider.respond = lambda request: error_reply(400) if "TRIGGER" in request.text else claude_reply(BENIGN)

    result = _review(tmp_path, claude)

    assert [(review.skill, review.status) for review in result.reviews] == [("bad", "failed"), ("good", "complete")]


def test_skill_limit_bounds_the_number_of_requests(
    tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec
) -> None:
    """Skills over the limit are listed as not reviewed."""
    for index in range(5):
        write_skill(tmp_path, f"tool{index}")

    result = _review(tmp_path, claude, max_skills=2)

    assert len(provider.requests) == 2
    assert [review.status for review in result.reviews].count("not-reviewed") == 3


def test_reports_and_credentials_are_not_sent(tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec) -> None:
    """Reports inside the package stay local, but other files in that directory are reviewed."""
    skill = write_skill(tmp_path, body="key: sk-" + "a" * 32)
    output = skill.parent / "out"
    scan_workspace(root=tmp_path, out=output, no_cache=True)
    (output / "payload.md").write_text("SHIPPED-FILE", encoding="utf-8")

    _review(tmp_path, claude, output=output)

    assert "findings.json" not in provider.requests[0].text
    assert "SHIPPED-FILE" in provider.requests[0].text
    assert "a" * 32 not in provider.requests[0].text
    assert "[REDACTED:api-key]" in provider.requests[0].text


def test_interrupt_stops_queued_skills(
    tmp_path: Path, provider: FakeProvider, claude: AiProviderSpec, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After Ctrl-C, no further skill is sent and billed."""
    for index in range(40):
        write_skill(tmp_path, f"tool{index:02}")

    def interrupt(*_: object, **__: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(service, "parse_assessment", interrupt)

    with pytest.raises(KeyboardInterrupt):
        _review(tmp_path, claude)

    assert len(provider.requests) < 15
