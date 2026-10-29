"""Command-line interface for purple-replay."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from purple_replay import __version__
from purple_replay.evaluator import evaluate_suite
from purple_replay.report import (
    format_console_summary,
    render_html,
    render_json,
    render_markdown,
)
from purple_replay.scenarios import load_rules, load_scenarios, write_default_suite


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="purple-replay",
        description="Purple Team Detection-as-Code & Telemetry Gap Validator",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser(
        "init-suite",
        help="Generate sample Atomic-style attack scenarios and detection ruleset",
    )
    init_parser.add_argument(
        "--out-dir",
        default="./suite",
        help="Directory to write scenarios.json and rules.json (default: ./suite)",
    )

    val_parser = subparsers.add_parser(
        "validate",
        help="Evaluate detection rules against scenarios and report coverage/metrics",
    )
    val_parser.add_argument(
        "--scenarios",
        required=True,
        help="Path to scenarios JSON file",
    )
    val_parser.add_argument(
        "--rules",
        required=True,
        help="Path to detection rules JSON file",
    )
    val_parser.add_argument(
        "--md",
        default=None,
        help="Optional output path for Markdown report",
    )
    val_parser.add_argument(
        "--html",
        default=None,
        help="Optional output path for self-contained HTML coverage heatmap",
    )
    val_parser.add_argument(
        "--json",
        default=None,
        help="Optional output path for JSON metrics report",
    )
    val_parser.add_argument(
        "--min-recall",
        type=float,
        default=0.8,
        help="Minimum required recall threshold in [0.0, 1.0] (default: 0.8)",
    )

    return parser


def _write_output(path_str: str, content: str) -> None:
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """Entry point for the purple-replay CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "init-suite":
        scenarios_path, rules_path = write_default_suite(args.out_dir)
        print(f"Generated scenarios: {scenarios_path}")
        print(f"Generated rules:     {rules_path}")
        return 0

    if args.command == "validate":
        if not 0.0 <= args.min_recall <= 1.0:
            print(
                f"Error: --min-recall must be between 0.0 and 1.0 (got {args.min_recall})",
                file=sys.stderr,
            )
            return 2

        try:
            scenarios = load_scenarios(args.scenarios)
            rules = load_rules(args.rules)
            report = evaluate_suite(scenarios, rules)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            print(f"Error loading or evaluating suite: {exc}", file=sys.stderr)
            return 2

        if args.md:
            _write_output(args.md, render_markdown(report))
        if args.html:
            _write_output(args.html, render_html(report))
        if args.json:
            _write_output(args.json, render_json(report))

        print(format_console_summary(report, min_recall=args.min_recall))
        return 0 if report.overall.recall >= args.min_recall else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
