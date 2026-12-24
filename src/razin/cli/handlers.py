"""CLI subcommand handlers and threshold evaluation."""

from __future__ import annotations

import argparse
import sys
import tempfile
from contextlib import suppress
from pathlib import Path

from razin.cli.init_flow import (
    build_unified_diff,
    collect_init_config,
    default_init_config,
    prompt_yes_no,
    render_init_yaml,
    render_init_yaml_from_scan,
)
from razin.cli.init_from_scan import collect_domain_candidates_from_output
from razin.config import validate_config_file
from razin.constants.config import CONFIG_FILENAME
from razin.constants.init import INIT_CONFIG_TEMP_PREFIX, INIT_CONFIG_TEMP_SUFFIX
from razin.constants.scoring import SEVERITY_RANK
from razin.exceptions.validation import ValidationError, format_errors
from razin.io.json_io import write_text_atomic
from razin.model import ScanResult
from razin.scanner.assessment import (
    package_state_counts_from_findings,
    review_priority_score,
    signal_kind_for_rule,
    workspace_coverage_status,
)
from razin.validation import preflight_validate


def evaluate_fail_thresholds(
    result: ScanResult,
    *,
    fail_on: str | None,
    fail_on_score: int | None,
    require_complete_coverage: bool = False,
    allow_empty: bool = False,
) -> int:
    """Return 1 if an enabled CI gate fails, 0 otherwise.

    Any enabled gate can cause failure (logical OR). A scan that found no skill
    fails unless *allow_empty* is set, which does not satisfy the coverage gate.
    """
    if result.aggregate_min_rule_score > 100:
        return 0

    if result.is_empty and not allow_empty:
        return 1

    if require_complete_coverage:
        coverage_counts = (
            result.coverage_counts
            or package_state_counts_from_findings(result.findings, total_packages=result.scanned_files)[1]
        )
        coverage = result.workspace_coverage_status or workspace_coverage_status(coverage_counts)
        if coverage != "complete":
            return 1

    if fail_on is not None:
        threshold = SEVERITY_RANK.get(fail_on, 0)
        for finding in result.findings:
            if (
                finding.classification == "security"
                and signal_kind_for_rule(finding.rule_id) != "capability"
                and SEVERITY_RANK.get(finding.severity, 0) >= threshold
            ):
                return 1

    priority = review_priority_score(result.findings)
    if not result.findings:
        priority = result.review_priority if result.review_priority is not None else result.aggregate_score
    if fail_on_score is not None and priority >= fail_on_score:
        return 1

    return 0


def handle_validate_config(args: argparse.Namespace) -> int:
    """Run config + rule validation and report results."""
    errors = preflight_validate(
        root=args.root,
        config_path=args.config,
        rules_dir=args.rules_dir,
        rule_files=(tuple(args.rule_file) if args.rule_file else None),
        use_root_config=True,
    )
    if errors:
        print(format_errors(errors), file=sys.stderr)
        return 2

    print("Configuration is valid.")
    return 0


def handle_init(args: argparse.Namespace) -> int:
    """Run ``razin init`` interactive/bootstrap flow."""
    root = args.root.resolve()
    if not root.is_dir():
        print(f"Configuration error: root directory does not exist: {root}", file=sys.stderr)
        return 2

    target_path = args.config.resolve() if args.config is not None else (root / CONFIG_FILENAME)

    try:
        if args.from_scan is not None:
            draft = default_init_config()
        else:
            draft = default_init_config() if args.yes else collect_init_config(read=input, write=print)
    except (EOFError, KeyboardInterrupt):
        print("Init cancelled.", file=sys.stderr)
        return 130

    if args.from_scan is None:
        rendered = render_init_yaml(draft)
    else:
        from_scan_dir = args.from_scan.resolve()
        if not from_scan_dir.is_dir():
            print(f"Configuration error: scan output directory does not exist: {from_scan_dir}", file=sys.stderr)
            return 2
        print(f"Analyzing scan output from {from_scan_dir}", file=sys.stderr)
        analysis = collect_domain_candidates_from_output(from_scan_dir)
        print(
            f"Found {analysis.findings_files_discovered} findings files; parsed {analysis.findings_files_loaded}.",
            file=sys.stderr,
        )
        print(
            "Matched findings: "
            f"NET_DOC_DOMAIN={analysis.net_doc_findings_considered}, "
            f"MCP_ENDPOINT={analysis.mcp_endpoint_findings_considered}.",
            file=sys.stderr,
        )
        print(
            "Generated candidate domains: "
            f"allowlist_domains={len(analysis.allowlist_candidates)}, "
            f"mcp_allowlist_domains={len(analysis.mcp_allowlist_candidates)}.",
            file=sys.stderr,
        )
        if not analysis.allowlist_candidates and not analysis.mcp_allowlist_candidates:
            print(
                "No domain candidates were discovered from NET_DOC_DOMAIN or MCP_ENDPOINT findings.",
                file=sys.stderr,
            )
        for warning in analysis.warnings:
            print(f"warning: {warning}", file=sys.stderr)
        rendered = render_init_yaml_from_scan(
            config=draft,
            output_dir=from_scan_dir,
            allowlist_candidates=analysis.allowlist_candidates,
            mcp_allowlist_candidates=analysis.mcp_allowlist_candidates,
        )

    validation_errors = _validate_generated_config(root=root, rendered=rendered)
    if validation_errors:
        print(format_errors(validation_errors), file=sys.stderr)
        return 2

    existing_content = target_path.read_text(encoding="utf-8") if target_path.exists() else None
    if existing_content is not None:
        print(build_unified_diff(existing_content, rendered, target_path))

    if args.dry_run:
        print(f"# Dry run: no file written. Target: {target_path}")
        print(rendered, end="")
        return 0

    if not args.yes:
        if existing_content is not None:
            overwrite = prompt_yes_no(
                "Overwrite existing configuration file?",
                default=False,
                read=input,
                write=print,
            )
            if not overwrite:
                print("Skipped writing configuration.")
                return 0
        else:
            write_new = prompt_yes_no(
                f"Write configuration to {target_path}?",
                default=True,
                read=input,
                write=print,
            )
            if not write_new:
                print("Skipped writing configuration.")
                return 0

    write_text_atomic(
        path=target_path,
        content=rendered,
        temp_prefix=INIT_CONFIG_TEMP_PREFIX,
        temp_suffix=INIT_CONFIG_TEMP_SUFFIX,
    )
    print(f"Wrote config to {target_path}")
    return 0


def _validate_generated_config(*, root: Path, rendered: str) -> list[ValidationError]:
    """Validate generated YAML before writing it to disk."""
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=root,
            prefix=INIT_CONFIG_TEMP_PREFIX,
            suffix=INIT_CONFIG_TEMP_SUFFIX,
            delete=False,
        ) as handle:
            handle.write(rendered)
            temp_path = Path(handle.name)
        return validate_config_file(root, temp_path, config_explicit=True)
    finally:
        if temp_path is not None:
            with suppress(FileNotFoundError):
                temp_path.unlink()
