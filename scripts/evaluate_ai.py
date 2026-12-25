#!/usr/bin/env python3
"""Compare static-only scans with static scans plus an AI review on the same labeled cases."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from razin.ai_review import PROVIDERS
from razin.io import write_text_atomic
from razin.types.ai_review import AiProviderName
from scripts.ai_evaluation.constants import (
    DEFAULT_RUNS,
    DEFAULT_SEED,
    REPORT_TEMP_PREFIX,
    REPORT_TEMP_SUFFIX,
    STAGING_PREFIX,
)
from scripts.ai_evaluation.corpus import stage_corpus
from scripts.ai_evaluation.model import ProviderEvaluation, StagedCorpus
from scripts.ai_evaluation.report import build_report, render_table
from scripts.ai_evaluation.runner import prompt_characters, run_provider, run_static
from scripts.evaluate_corpus import BenchmarkError


def main(argv: list[str] | None = None) -> int:
    """Run the comparison. Return 1 when a provider did not finish and 2 for invalid input."""
    args = _parse_args(argv)
    try:
        args.providers = list(dict.fromkeys(args.providers))
        models = _models(args.providers, args.model)
        keys = {} if args.dry_run else {name: _api_key(name) for name in args.providers}
        with tempfile.TemporaryDirectory(prefix=STAGING_PREFIX) as directory:
            corpus = stage_corpus(args.manifest, Path(directory), sample_size=args.sample, seed=args.seed)
            _announce(corpus, args.providers, args.runs)
            if args.dry_run:
                return 0
            return _compare(args, corpus, models, keys)
    except (BenchmarkError, OSError, ValueError) as exc:
        print(f"Evaluation error: {exc}", file=sys.stderr)
        return 2


def _compare(
    args: argparse.Namespace, corpus: StagedCorpus, models: dict[AiProviderName, str], keys: dict[AiProviderName, str]
) -> int:
    """Run every system, and save the report after every run so that an interruption loses little."""
    manifest_sha256 = hashlib.sha256(args.manifest.read_bytes()).hexdigest()
    static = run_static(corpus)
    finished: dict[AiProviderName, ProviderEvaluation] = {}

    def save() -> None:
        report = build_report(
            manifest_sha256=manifest_sha256,
            sample_size=args.sample,
            seed=args.seed,
            requested_runs=args.runs,
            cases=corpus.cases,
            static=static,
            providers=tuple(finished.values()),
        )
        write_text_atomic(
            path=args.output,
            content=json.dumps(report, indent=2) + "\n",
            temp_prefix=REPORT_TEMP_PREFIX,
            temp_suffix=REPORT_TEMP_SUFFIX,
        )

    save()
    for name in args.providers:
        for evaluation in run_provider(corpus, name, model=models[name], api_key=keys[name], runs=args.runs):
            finished[name] = evaluation
            save()
            print(f"{name}: run {len(evaluation.runs)} of {args.runs} finished", file=sys.stderr)
    print(render_table(corpus.cases, static, tuple(finished.values())))
    errors = [f"{item.provider} {item.error}" for item in finished.values() if item.error is not None]
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


def _announce(corpus: StagedCorpus, names: list[AiProviderName], runs: int) -> None:
    """Tell what is sent where before anything is sent."""
    size = prompt_characters(corpus)
    for name in names:
        host = urlparse(PROVIDERS[name].endpoint).hostname
        print(
            f"{name}: {runs} runs of {len(corpus.cases)} reviews at {host}, about {size * runs:,} characters of input",
            file=sys.stderr,
        )


def _models(names: list[AiProviderName], overrides: list[str]) -> dict[AiProviderName, str]:
    """Return the model per provider."""
    models: dict[AiProviderName, str] = {name: PROVIDERS[name].default_model for name in names}
    for override in overrides:
        provider, _, model = override.partition("=")
        name = next((name for name in names if name == provider), None)
        if name is None or not model:
            raise BenchmarkError(f"--model must look like PROVIDER=MODEL for a selected provider: {override}")
        models[name] = model
    return models


def _api_key(name: AiProviderName) -> str:
    """Read the key of a provider from the environment."""
    variable = PROVIDERS[name].api_key_env
    key = os.environ.get(variable, "").strip()
    if not key:
        raise BenchmarkError(f"{name} requires the {variable} environment variable")
    return key


def _positive_integer(value: str) -> int:
    """Parse a command-line number of at least one."""
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Parse the command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path, help="Package-level benchmark manifest")
    parser.add_argument("--providers", required=True, nargs="+", choices=sorted(PROVIDERS), help="Providers to compare")
    parser.add_argument("--output", required=True, type=Path, help="Write the JSON report to this path")
    parser.add_argument(
        "--runs", type=_positive_integer, default=DEFAULT_RUNS, help="Reviews per case and provider (default: 3)"
    )
    parser.add_argument(
        "--sample", type=_positive_integer, metavar="N", help="Use N random cases per label (default: all cases)"
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Seed for --sample (default: 0)")
    parser.add_argument(
        "--model", action="append", default=[], metavar="PROVIDER=MODEL", help="Use another model; can be repeated"
    )
    parser.add_argument("--dry-run", action="store_true", help="Show the size of the evaluation and send nothing")
    return parser.parse_args(argv)


if __name__ == "__main__":
    raise SystemExit(main())
