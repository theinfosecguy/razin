"""CLI entrypoint for Razin scanner."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from razin import __version__
from razin.cli.ai_review import (
    ai_gate_failed,
    export_empty_ai_review,
    register_ai_review_arguments,
    run_ai_review,
    validate_ai_review_arguments,
)
from razin.cli.domain_analysis import build_dominant_domain_hints
from razin.cli.empty_scan import empty_scan_message
from razin.cli.handlers import evaluate_fail_thresholds, handle_init, handle_validate_config
from razin.cli.sandbox import handle_sandbox, register_sandbox_parser
from razin.config.loader import load_config
from razin.constants.branding import CLI_DESCRIPTION
from razin.constants.config import DEFAULT_SKILL_GLOBS
from razin.constants.reporting import VALID_OUTPUT_FORMATS
from razin.exceptions import ConfigError, RazinError
from razin.exceptions.validation import format_errors
from razin.reporting.ai_review import render_ai_review
from razin.reporting.quiet_writer import write_quiet_output
from razin.reporting.stdout import StdoutReporter
from razin.scanner import scan_workspace
from razin.validation import preflight_validate


def build_parser() -> argparse.ArgumentParser:
    """Build top-level CLI parser."""
    parser = argparse.ArgumentParser(
        prog="razin",
        description=CLI_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Scan a workspace for risky skill patterns")
    scan.add_argument("-r", "--root", type=Path, required=True, help="Workspace root path")
    scan.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=None,
        help="Output directory root (no files written if omitted)",
    )
    scan.add_argument("-c", "--config", type=Path, help="Trusted config file (scan-root config is ignored by default)")
    scan.add_argument(
        "-m",
        "--mcp-allowlist",
        action="append",
        default=[],
        help="Allowlisted MCP endpoint/domain (repeat flag for multiple values)",
    )
    scan.add_argument(
        "-p",
        "--profile",
        choices=["strict", "balanced", "audit"],
        default=None,
        help="Policy profile: strict, balanced (default, reduced noise), audit (non-blocking review)",
    )
    rules_source = scan.add_mutually_exclusive_group()
    rules_source.add_argument(
        "-R",
        "--rules-dir",
        type=Path,
        default=None,
        help="Custom DSL rules directory (loads only *.yaml files from this folder)",
    )
    rules_source.add_argument(
        "-f",
        "--rule-file",
        type=Path,
        action="append",
        default=None,
        help="Custom DSL rule file path (repeat; reserved strong-signal IDs are rejected)",
    )
    scan.add_argument("-n", "--no-cache", action="store_true", help="Disable cache reads/writes")
    scan.add_argument(
        "--rules-mode",
        choices=["replace", "overlay"],
        default="replace",
        help="Rule composition mode: replace (custom replaces bundled, default) or overlay (merge bundled + custom)",
    )
    scan.add_argument(
        "--duplicate-policy",
        choices=["error", "override"],
        default=None,
        help="Duplicate rule_id policy for overlay mode: error (fail fast, default) or override (custom wins)",
    )
    rule_selection = scan.add_mutually_exclusive_group()
    rule_selection.add_argument(
        "--disable-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Disable a rule by public rule_id (repeat for multiple values)",
    )
    rule_selection.add_argument(
        "--only-rules",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Execute only listed public rule_id values (repeat for multiple values)",
    )
    scan.add_argument("--max-file-mb", type=int, help="Skip SKILL.md files larger than this size")
    scan.add_argument(
        "--output-format",
        default="json",
        help="Comma-separated output formats: json, csv, sarif (default: json)",
    )
    scan.add_argument("--no-stdout", action="store_true", help="Silence stdout output")
    scan.add_argument("--no-color", action="store_true", help="Disable colored output")
    scan.add_argument("-v", "--verbose", action="store_true", help="Show cache stats and diagnostics")
    scan.add_argument(
        "--group-by",
        choices=["skill", "rule"],
        default=None,
        help="Group findings by skill or rule (default: flat table)",
    )
    scan.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default=None,
        help="Exit 1 if any finding meets or exceeds this severity (for CI gating)",
    )
    scan.add_argument(
        "--fail-on-score",
        type=int,
        default=None,
        metavar="N",
        help="Exit 1 if review priority meets or exceeds N (0-100, for CI gating)",
    )
    scan.add_argument(
        "--require-complete-coverage",
        action="store_true",
        help="Exit 1 unless workspace scan coverage is complete (for CI gating)",
    )
    scan.add_argument(
        "--allow-empty",
        action="store_true",
        help="Exit 0 when no skill is found (default: exit 1); does not satisfy --require-complete-coverage",
    )
    scan.add_argument(
        "--min-severity",
        choices=["high", "medium", "low"],
        default=None,
        help="Show only findings at or above this severity in stdout and file outputs",
    )
    scan.add_argument(
        "--summary-only",
        action="store_true",
        help="Print summary only (no findings table) on stdout",
    )
    scan.add_argument(
        "--security-only",
        action="store_true",
        help="Show only security-classified findings in stdout and file outputs",
    )
    scan.add_argument(
        "--quiet-mode",
        action="store_true",
        help="Enable quiet mode: write to file only, no stdout output",
    )
    scan.add_argument(
        "--quiet-output",
        type=Path,
        default=None,
        help="Quiet mode output file path (required when --quiet-mode is enabled)",
    )

    register_ai_review_arguments(scan)

    validate = subparsers.add_parser("validate-config", help="Validate configuration without scanning")
    validate.add_argument("-r", "--root", type=Path, required=True, help="Workspace root path")
    validate.add_argument("-c", "--config", type=Path, help="Explicit config file")
    rules_validate = validate.add_mutually_exclusive_group()
    rules_validate.add_argument(
        "-R",
        "--rules-dir",
        type=Path,
        default=None,
        help="Custom DSL rules directory",
    )
    rules_validate.add_argument(
        "-f",
        "--rule-file",
        type=Path,
        action="append",
        default=None,
        help="Custom DSL rule file path (repeat; reserved strong-signal IDs are rejected)",
    )

    init = subparsers.add_parser("init", help="Generate a starter razin.yaml")
    init.add_argument(
        "-r",
        "--root",
        type=Path,
        default=Path("."),
        help="Workspace root path (default: current directory)",
    )
    init.add_argument("-c", "--config", type=Path, help="Config file path (default: <root>/razin.yaml)")
    init.add_argument("-y", "--yes", action="store_true", help="Use defaults and skip prompts")
    init.add_argument("--dry-run", action="store_true", help="Print proposed config without writing file")
    init.add_argument(
        "--from-scan",
        type=Path,
        help="Scan output directory used to generate commented allowlist candidates",
    )

    register_sandbox_parser(subparsers)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    if args.command == "validate-config":
        return handle_validate_config(args)

    if args.command == "init":
        return handle_init(args)

    if args.command == "sandbox":
        return handle_sandbox(args)

    if args.command != "scan":
        parser.error(f"Unsupported command: {args.command}")

    if args.duplicate_policy is not None and args.rules_mode != "overlay":
        print(
            "Configuration error: --duplicate-policy is only valid with --rules-mode overlay",
            file=sys.stderr,
        )
        return 2

    effective_duplicate_policy = args.duplicate_policy if args.duplicate_policy is not None else "error"

    raw_tokens = args.output_format.split(",")
    output_formats = tuple(fmt for fmt in (t.strip() for t in raw_tokens) if fmt)
    if not output_formats or len(output_formats) != len(raw_tokens):
        print(
            "Configuration error: --output-format contains empty or malformed tokens",
            file=sys.stderr,
        )
        return 2
    invalid_formats = set(output_formats) - VALID_OUTPUT_FORMATS
    if invalid_formats:
        print(
            f"Configuration error: unknown output format(s): {', '.join(sorted(invalid_formats))}. "
            f"Valid formats: {', '.join(sorted(VALID_OUTPUT_FORMATS))}",
            file=sys.stderr,
        )
        return 2

    if args.fail_on_score is not None and not (0 <= args.fail_on_score <= 100):
        print(
            "Configuration error: --fail-on-score must be between 0 and 100",
            file=sys.stderr,
        )
        return 2

    try:
        user_config = load_config(args.root, args.config)
    except ConfigError:
        user_config = None

    quiet_enabled = args.quiet_mode
    quiet_output = args.quiet_output

    if quiet_output is not None and not quiet_enabled:
        quiet_enabled = True

    quiet_include_warnings = True
    quiet_include_summary = True
    quiet_write_mode = "overwrite"

    if user_config is not None:
        qm = user_config.quiet_mode
        if not quiet_enabled and qm.enabled:
            quiet_enabled = True
        if quiet_enabled:
            if quiet_output is None and qm.output_path is not None:
                quiet_output = Path(qm.output_path)
            quiet_include_warnings = qm.include_warnings
            quiet_include_summary = qm.include_summary
            quiet_write_mode = qm.write_mode

    if quiet_enabled:
        conflicting: list[str] = []
        if args.output_dir is not None:
            conflicting.append("-o/--output-dir")
        if output_formats != ("json",):
            conflicting.append("--output-format")
        if args.group_by is not None:
            conflicting.append("--group-by")
        if args.summary_only:
            conflicting.append("--summary-only")
        if conflicting:
            print(
                f"Configuration error: quiet mode conflicts with: {', '.join(conflicting)}",
                file=sys.stderr,
            )
            return 2
        if quiet_output is None:
            print(
                "Configuration error: --quiet-output is required when quiet mode is enabled",
                file=sys.stderr,
            )
            return 2

    validation_errors = preflight_validate(
        root=args.root,
        config_path=args.config,
        rules_dir=args.rules_dir,
        rule_files=(tuple(args.rule_file) if args.rule_file else None),
    )
    if validation_errors:
        print(format_errors(validation_errors), file=sys.stderr)
        return 2

    ai_argument_error = validate_ai_review_arguments(args, quiet_mode=quiet_enabled)
    if ai_argument_error is not None:
        print(f"Configuration error: {ai_argument_error}", file=sys.stderr)
        return 2

    try:
        result = scan_workspace(
            root=args.root,
            out=args.output_dir,
            config_path=args.config,
            mcp_allowlist=tuple(args.mcp_allowlist),
            no_cache=args.no_cache,
            max_file_mb=args.max_file_mb,
            profile=args.profile,
            rules_dir=args.rules_dir,
            rule_files=(tuple(args.rule_file) if args.rule_file else None),
            rules_mode=args.rules_mode,
            duplicate_policy=effective_duplicate_policy,
            output_formats=output_formats,
            min_severity=args.min_severity,
            security_only=args.security_only,
            disable_rules=tuple(args.disable_rule),
            only_rules=tuple(args.only_rules),
            excluded_paths=((quiet_output.resolve(),) if quiet_enabled and quiet_output is not None else ()),
        )
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except RazinError as exc:
        print(f"Scanner error: {exc}", file=sys.stderr)
        return 1

    exit_code = evaluate_fail_thresholds(
        result,
        fail_on=args.fail_on,
        fail_on_score=args.fail_on_score,
        require_complete_coverage=args.require_complete_coverage,
        allow_empty=args.allow_empty,
    )

    if result.is_empty:
        message = empty_scan_message(
            root=args.root,
            skill_globs=user_config.skill_globs if user_config is not None else DEFAULT_SKILL_GLOBS,
            exit_code=exit_code,
            require_complete_coverage=args.require_complete_coverage,
        )
        print(message, file=sys.stderr)

    if quiet_enabled:
        write_quiet_output(
            out_path=quiet_output,
            result=result,
            min_severity=args.min_severity,
            security_only=args.security_only,
            include_warnings=quiet_include_warnings,
            include_summary=quiet_include_summary,
            write_mode=quiet_write_mode,
            gate_failed=exit_code != 0,
        )
    elif not args.no_stdout:
        use_color = not args.no_color and sys.stdout.isatty()
        reporter = StdoutReporter(
            result,
            color=use_color,
            verbose=args.verbose,
            group_by=args.group_by,
            min_severity=args.min_severity,
            security_only=args.security_only,
            summary_only=args.summary_only,
            fail_on=args.fail_on,
            fail_on_score=args.fail_on_score,
            require_complete_coverage=args.require_complete_coverage,
            exit_code=exit_code,
        )
        print(reporter.render())
        for hint in build_dominant_domain_hints(result.findings):
            print(hint, file=sys.stderr)

    if args.ai_review is not None and result.is_empty:
        export_empty_ai_review(args, output_formats=output_formats)
    elif args.ai_review is not None:
        try:
            ai_result = run_ai_review(args, output_formats=output_formats)
        except ConfigError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
        gate_failed = ai_gate_failed(ai_result, args.fail_on_ai) and result.aggregate_min_rule_score <= 100
        if not args.no_stdout:
            print(render_ai_review(ai_result, gate=args.fail_on_ai, gate_failed=gate_failed))
        if gate_failed:
            return 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
