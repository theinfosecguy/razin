"""Command-line integration of the optional AI review."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Collection
from dataclasses import replace
from urllib.parse import urlparse

from razin.ai_review import PROVIDERS, review_workspace
from razin.config import load_config
from razin.constants.ai_review import AI_DEFAULT_MAX_SKILLS, AI_GATE_LEVELS, AI_VERDICT_RANK
from razin.model.ai_review import AiReviewResult
from razin.reporting.ai_review import write_ai_review_reports
from razin.reporting.ai_sarif import append_ai_review_run
from razin.types.ai_review import AiGateLevel


def register_ai_review_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the AI review flags to the scan command."""
    group = parser.add_argument_group("AI review (optional, sends skill content to the selected provider)")
    group.add_argument(
        "--ai-review",
        choices=sorted(PROVIDERS),
        default=None,
        help="Also review each skill with a hosted model; needs ANTHROPIC_API_KEY or DEEPSEEK_API_KEY",
    )
    group.add_argument("--ai-model", default=None, metavar="MODEL", help="Model ID (default: depends on the provider)")
    group.add_argument(
        "--ai-max-skills",
        type=int,
        default=None,
        metavar="N",
        help=f"Send at most N skills to the provider (default: {AI_DEFAULT_MAX_SKILLS})",
    )
    group.add_argument(
        "--fail-on-ai",
        choices=AI_GATE_LEVELS,
        default=None,
        help="Exit 1 if a verdict meets or exceeds this level, or if any skill was not fully reviewed",
    )


def validate_ai_review_arguments(args: argparse.Namespace, *, quiet_mode: bool) -> str | None:
    """Return the first problem with the AI review flags, or None."""
    if args.ai_review is None:
        for flag, value in (
            ("--ai-model", args.ai_model),
            ("--ai-max-skills", args.ai_max_skills),
            ("--fail-on-ai", args.fail_on_ai),
        ):
            if value is not None:
                return f"{flag} requires --ai-review"
        return None
    if quiet_mode:
        return "--ai-review is not supported in quiet mode"
    if args.ai_max_skills is not None and args.ai_max_skills < 1:
        return "--ai-max-skills must be a positive integer"
    if args.ai_model is not None and not args.ai_model.strip():
        return "--ai-model must not be empty"
    api_key = _api_key(args)
    if not api_key:
        return f"--ai-review {args.ai_review} requires the {PROVIDERS[args.ai_review].api_key_env} environment variable"
    if not api_key.isascii() or not api_key.isprintable() or " " in api_key:
        return f"{PROVIDERS[args.ai_review].api_key_env} contains characters that are not valid in an API key"
    return None


def run_ai_review(args: argparse.Namespace, *, output_formats: Collection[str]) -> AiReviewResult:
    """Review the scanned workspace and write the reports when an output directory is set."""
    spec = PROVIDERS[args.ai_review]
    root = args.root.resolve()
    output = args.output_dir.resolve() if args.output_dir is not None else None
    config = load_config(root, args.config)
    if args.profile is not None:
        config = replace(config, profile=args.profile)
    print(f"AI review: sending skill content to {urlparse(spec.endpoint).hostname}", file=sys.stderr)
    result = review_workspace(
        root,
        spec=spec,
        api_key=_api_key(args),
        config=config,
        model=args.ai_model,
        max_skills=args.ai_max_skills if args.ai_max_skills is not None else AI_DEFAULT_MAX_SKILLS,
        max_file_mb=args.max_file_mb,
        excluded_paths=(args.config.resolve(),) if args.config is not None else (),
        output=output,
    )
    if output is not None:
        write_ai_review_reports(output, result)
    _export_sarif(args, result, output_formats)
    return result


def export_empty_ai_review(args: argparse.Namespace, *, output_formats: Collection[str]) -> None:
    """Add an AI run without results for a workspace without skills, and contact no provider.

    Code scanning keeps the alerts of removed skills open until it gets this run.
    """
    spec = PROVIDERS[args.ai_review]
    result = AiReviewResult(provider=spec.name, model=args.ai_model or spec.default_model, reviews=())
    _export_sarif(args, result, output_formats)


def ai_gate_failed(result: AiReviewResult, gate: AiGateLevel | None) -> bool:
    """Return True when the gate is on and a skill was flagged or not fully reviewed."""
    if gate is None:
        return False
    return any(
        review.status != "complete"
        or review.assessment is None
        or AI_VERDICT_RANK[review.assessment.verdict] >= AI_VERDICT_RANK[gate]
        for review in result.reviews
    )


def _export_sarif(args: argparse.Namespace, result: AiReviewResult, output_formats: Collection[str]) -> None:
    """Add the AI run to the SARIF file when the scan wrote one."""
    if args.output_dir is not None and "sarif" in output_formats:
        append_ai_review_run(args.output_dir.resolve(), args.root.resolve(), result)


def _api_key(args: argparse.Namespace) -> str:
    """Read the key of the selected provider from the environment."""
    return os.environ.get(PROVIDERS[args.ai_review].api_key_env, "").strip()
