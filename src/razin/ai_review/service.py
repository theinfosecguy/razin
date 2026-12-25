"""Run the AI review for every skill in a workspace."""

from __future__ import annotations

from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from razin.ai_review.bundle import build_skill_bundle
from razin.ai_review.cancellation import StopSignal
from razin.ai_review.prompt import build_user_prompt
from razin.ai_review.providers import request_review
from razin.ai_review.response import parse_assessment
from razin.config import RazinConfig
from razin.constants.ai_review import (
    AI_DEFAULT_MAX_SKILLS,
    AI_INTERRUPTED_REASON,
    AI_MAX_ANSWER_ATTEMPTS,
    AI_MAX_CONCURRENCY,
    AI_REFUSAL_REASON,
    NOT_REVIEWED_DISCOVERY,
    NOT_REVIEWED_LIMIT,
    NOT_REVIEWED_STOPPED,
)
from razin.exceptions import AiProviderError, AiRefusalError, AiResponseError, AiReviewError, AiReviewStoppedError
from razin.model.ai_review import AiProviderSpec, AiReviewResult, AiSkillReview, SkillBundle, TokenUsage
from razin.scanner.discovery import (
    assign_unique_issue_names,
    assign_unique_skill_names,
    discover_skill_files_with_issues,
)
from razin.scanner.output_paths import generated_report_paths
from razin.types.ai_review import AiReviewStatus


@dataclass(frozen=True)
class _Skill:
    """Skill file with its report name and workspace-relative path."""

    file: Path
    name: str
    path: str


class _Reviewer:
    """Review skills with one provider and stop once every request would fail."""

    def __init__(
        self,
        spec: AiProviderSpec,
        *,
        model: str,
        api_key: str,
        config: RazinConfig,
        reviewed_directories: frozenset[Path],
        excluded_paths: tuple[Path, ...],
        output: Path | None,
        report_names: tuple[str, ...],
    ) -> None:
        """Store the settings that all skills share."""
        self._spec = spec
        self._model = model
        self._api_key = api_key
        self._config = config
        self._reviewed_directories = reviewed_directories
        self._excluded_paths = excluded_paths
        self._output = output
        self._report_names = report_names
        self.stop = StopSignal()

    def review(self, skill: _Skill) -> AiSkillReview:
        """Review one skill and turn every expected failure into an outcome."""
        try:
            self.stop.check()
        except AiReviewStoppedError as exc:
            return self.outcome(skill, "not-reviewed", reason=NOT_REVIEWED_STOPPED.format(reason=exc))
        bundle = build_skill_bundle(
            skill.file,
            limits=self._config.package_analysis,
            reviewed_directories=self._reviewed_directories,
            excluded_paths=(
                *self._excluded_paths,
                *generated_report_paths(self._output, self._report_names),
            ),
        )
        return self._review_bundle(skill, bundle)

    def outcome(
        self,
        skill: _Skill,
        status: AiReviewStatus,
        *,
        reason: str,
        bundle: SkillBundle | None = None,
        usage: TokenUsage | None = None,
    ) -> AiSkillReview:
        """Return an outcome without a verdict."""
        return AiSkillReview(
            skill=skill.name,
            path=skill.path,
            status=status,
            provider=self._spec.name,
            model=self._model,
            omitted=bundle.omitted if bundle else (),
            reason=reason,
            usage=usage or TokenUsage(),
        )

    def _fail(self, skill: _Skill, bundle: SkillBundle, error: AiReviewError, usage: TokenUsage) -> AiSkillReview:
        """Record a failed review and stop the run after a fatal provider error."""
        if isinstance(error, AiReviewStoppedError):
            reason = NOT_REVIEWED_STOPPED.format(reason=error)
            return self.outcome(skill, "not-reviewed", bundle=bundle, reason=reason, usage=usage)
        if isinstance(error, AiProviderError) and error.fatal:
            self.stop.stop(str(error))
        return self.outcome(skill, "failed", bundle=bundle, reason=str(error), usage=usage)

    def _review_bundle(self, skill: _Skill, bundle: SkillBundle) -> AiSkillReview:
        """Ask for a review, repeating malformed answers and using the fallback model after a refusal."""
        prompt = build_user_prompt(bundle)
        model = self._model
        usage = TokenUsage()
        attempts = 0
        while True:
            attempts += 1
            try:
                reply = request_review(self._spec, model=model, api_key=self._api_key, prompt=prompt, stop=self.stop)
                usage += reply.usage
                if reply.error is not None:
                    raise reply.error
                assessment = parse_assessment(reply.text, bundle)
            except AiRefusalError as exc:
                fallback = self._spec.fallback_for(model)
                if fallback is None:
                    reason = AI_REFUSAL_REASON.format(error=exc)
                    return self.outcome(skill, "failed", bundle=bundle, reason=reason, usage=usage)
                model, attempts = fallback, 0
            except AiResponseError as exc:
                if attempts >= AI_MAX_ANSWER_ATTEMPTS:
                    return self._fail(skill, bundle, exc, usage)
            except AiReviewError as exc:
                return self._fail(skill, bundle, exc, usage)
            else:
                return AiSkillReview(
                    skill=skill.name,
                    path=skill.path,
                    status="complete" if bundle.is_complete else "partial",
                    provider=self._spec.name,
                    model=model,
                    assessment=assessment,
                    omitted=bundle.omitted,
                    usage=usage,
                )


def review_workspace(
    root: Path,
    *,
    spec: AiProviderSpec,
    api_key: str,
    config: RazinConfig,
    model: str | None = None,
    max_skills: int = AI_DEFAULT_MAX_SKILLS,
    max_file_mb: int | None = None,
    excluded_paths: tuple[Path, ...] = (),
    output: Path | None = None,
    only_paths: Collection[str] | None = None,
) -> AiReviewResult:
    """Send the skills below *root* to a provider and return one outcome per skill.

    Skill names match those of ``scan_workspace`` for the same settings.
    Razin reports below *output* are never sent. *only_paths* limits the review
    to these skill files, given relative to *root*; other skills get no outcome.
    """
    root = root.resolve()
    files, issues = discover_skill_files_with_issues(root, config.skill_globs, max_file_mb or config.max_file_mb)
    names, _ = assign_unique_skill_names(files, root)
    issue_names = assign_unique_issue_names([issue.path for issue in issues], root, occupied_names=names.values())
    skills = [_Skill(file, names[file], file.relative_to(root).as_posix()) for file in files]
    skipped = [_Skill(issue.path, issue_names[issue.path], issue.path.relative_to(root).as_posix()) for issue in issues]
    if only_paths is not None:
        skills = [skill for skill in skills if skill.path in only_paths]
        skipped = [skill for skill in skipped if skill.path in only_paths]
    selected, over_limit = skills[:max_skills], skills[max_skills:]
    reviewer = _Reviewer(
        spec,
        model=model or spec.default_model,
        api_key=api_key,
        config=config,
        reviewed_directories=frozenset(skill.file.parent for skill in selected),
        excluded_paths=excluded_paths,
        output=output,
        report_names=(*names.values(), *issue_names.values()),
    )
    with ThreadPoolExecutor(max_workers=AI_MAX_CONCURRENCY) as pool:
        try:
            reviews = list(pool.map(reviewer.review, selected))
        except BaseException:
            # Workers would otherwise go on with retries and fallbacks after Ctrl-C.
            reviewer.stop.stop(AI_INTERRUPTED_REASON, abort_running=True)
            raise
    reviews.extend(reviewer.outcome(skill, "not-reviewed", reason=NOT_REVIEWED_LIMIT) for skill in over_limit)
    reviews.extend(reviewer.outcome(skill, "not-reviewed", reason=NOT_REVIEWED_DISCOVERY) for skill in skipped)
    return AiReviewResult(
        provider=spec.name,
        model=model or spec.default_model,
        reviews=tuple(sorted(reviews, key=lambda review: review.skill)),
    )
