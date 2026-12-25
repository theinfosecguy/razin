"""Data models for the optional AI review."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from razin.constants.ai_review import AI_REVIEW_SCHEMA_VERSION
from razin.exceptions import AiReviewError
from razin.types import Severity
from razin.types.ai_review import AiProviderName, AiReviewStatus, AiVerdict


@dataclass(frozen=True)
class AiProviderSpec:
    """Connection and model settings for one provider."""

    name: AiProviderName
    endpoint: str
    api_key_env: str
    default_model: str
    max_output_tokens: int
    fallback_models: tuple[tuple[str, str], ...] = ()

    def fallback_for(self, model: str) -> str | None:
        """Return the model that may answer when *model* declines."""
        return dict(self.fallback_models).get(model)


@dataclass(frozen=True)
class BundledFile:
    """Text of one package member as it is shown to the model.

    *path* is the real name and stays local. *shown_path* is what the model
    sees, without credentials.
    """

    path: str
    text: str
    shown_path: str


@dataclass(frozen=True)
class OmittedMember:
    """Package member that the model could not see in full.

    *is_gap* is False when the member cannot hide instructions or code from
    the review, for example an image or a skill that is reviewed separately.
    """

    path: str
    reason: str
    shown_path: str
    is_gap: bool = True

    def to_dict(self) -> dict[str, object]:
        """Return the entry of the JSON report."""
        return {"path": self.path, "reason": self.reason, "is_gap": self.is_gap}


@dataclass(frozen=True)
class SkillBundle:
    """Everything that is sent to a provider for one skill."""

    files: tuple[BundledFile, ...]
    omitted: tuple[OmittedMember, ...]

    @property
    def is_complete(self) -> bool:
        """Return True when nothing relevant was withheld from the model."""
        return not any(member.is_gap for member in self.omitted)


@dataclass(frozen=True)
class AiConcern:
    """One concern whose quote was found in the reviewed files."""

    category: str
    severity: Severity
    path: str
    line: int
    quote: str
    explanation: str


@dataclass(frozen=True)
class AiAssessment:
    """Validated answer of a model for one skill."""

    verdict: AiVerdict
    summary: str
    concerns: tuple[AiConcern, ...]
    discarded_concerns: int


@dataclass(frozen=True)
class TokenUsage:
    """Billed tokens of one or more requests."""

    input_tokens: int = 0
    output_tokens: int = 0

    def __add__(self, other: TokenUsage) -> TokenUsage:
        """Return the sum of both usages."""
        return TokenUsage(self.input_tokens + other.input_tokens, self.output_tokens + other.output_tokens)


@dataclass(frozen=True)
class ProviderReply:
    """Answer of one billed request.

    *error* is set when the response holds no usable answer. The usage is
    kept because the provider bills it anyway.
    """

    text: str
    usage: TokenUsage
    error: AiReviewError | None = None


@dataclass(frozen=True)
class AiSkillReview:
    """Outcome of the AI review for one skill."""

    skill: str
    path: str
    status: AiReviewStatus
    provider: AiProviderName
    model: str
    assessment: AiAssessment | None = None
    omitted: tuple[OmittedMember, ...] = ()
    reason: str | None = None
    usage: TokenUsage = TokenUsage()

    def to_dict(self) -> dict[str, object]:
        """Return the JSON report payload."""
        return {
            "schema_version": AI_REVIEW_SCHEMA_VERSION,
            "skill": self.skill,
            "path": self.path,
            "status": self.status,
            "provider": self.provider,
            "model": self.model,
            "verdict": self.assessment.verdict if self.assessment else None,
            "summary": self.assessment.summary if self.assessment else None,
            "concerns": [asdict(concern) for concern in self.assessment.concerns] if self.assessment else [],
            "discarded_concerns": self.assessment.discarded_concerns if self.assessment else 0,
            "omitted": [member.to_dict() for member in self.omitted],
            "reason": self.reason,
            "usage": asdict(self.usage),
        }


@dataclass(frozen=True)
class AiReviewResult:
    """AI review outcomes for a workspace."""

    provider: AiProviderName
    model: str
    reviews: tuple[AiSkillReview, ...]

    @property
    def usage(self) -> TokenUsage:
        """Return the total token usage."""
        return sum((review.usage for review in self.reviews), TokenUsage())
