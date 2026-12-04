"""Command-line interface for EvtxHunter."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from evtxhunter import __version__
from evtxhunter.correlator import correlate_events
from evtxhunter.exporter import (
    build_report,
    export_csv,
    export_json,
    format_console_report,
)
from evtxhunter.models import SEVERITY_ORDER
from evtxhunter.parser import collect_target_files, parse_targets
from evtxhunter.rules_engine import evaluate_events, load_rules


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="evtxhunter",
        description="Offline Windows Event Log (.evtx) and XML threat hunting CLI.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Path to a single .evtx or .xml event log file.",
    )
    parser.add_argument(
        "--dir",
        dest="directory",
        help="Recursively scan a directory for .evtx and .xml files.",
    )
    parser.add_argument(
        "--rules",
        dest="rules_path",
        help="Path to a custom JSON detection rules file (overrides default rules).",
    )
    parser.add_argument(
        "--min-severity",
        default="Low",
        choices=list(reversed(list(SEVERITY_ORDER.keys()))),
        help="Minimum severity level to report (default: Low).",
    )
    parser.add_argument(
        "--timeline",
        action="store_true",
        default=None,
        help="Display chronological incident timeline (enabled automatically on detections).",
    )
    parser.add_argument(
        "--no-timeline",
        action="store_false",
        dest="timeline",
        help="Suppress chronological incident timeline output.",
    )
    parser.add_argument(
        "--export-json",
        dest="export_json",
        help="Write full triage report to a JSON file.",
    )
    parser.add_argument(
        "--export-csv",
        dest="export_csv",
        help="Write findings and correlated chains to a CSV file.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"EvtxHunter {__version__}",
    )
    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Execute the EvtxHunter CLI workflow and return an exit code."""
    arg_parser = build_arg_parser()
    args = arg_parser.parse_args(argv)

    if not args.target and not args.directory:
        arg_parser.print_help()
        return 1

    if args.target and args.directory:
        print("Error: Specify either a positional file path or --dir, not both.", file=sys.stderr)
        return 1

    target_path = Path(args.directory if args.directory else args.target)
    if not target_path.exists():
        print(f"Error: Path not found: {target_path}", file=sys.stderr)
        return 1

    files = collect_target_files(target_path, recursive=True)
    if not files:
        print(f"Error: No .evtx or .xml files found at {target_path}", file=sys.stderr)
        return 1

    rules_file = Path(args.rules_path) if args.rules_path else None
    if rules_file is not None and not rules_file.is_file():
        print(f"Error: Rules file not found: {rules_file}", file=sys.stderr)
        return 1

    try:
        rules = load_rules(rules_file)
    except Exception as exc:
        print(f"Error loading rules: {exc}", file=sys.stderr)
        return 1

    events, parse_errors = parse_targets(files)
    findings = evaluate_events(events, rules, min_severity=args.min_severity)
    chains = correlate_events(events, min_severity=args.min_severity)

    show_timeline = args.timeline if args.timeline is not None else bool(findings or chains)
    report = build_report(
        files_scanned=files,
        events=events,
        findings=findings,
        chains=chains,
        parse_errors=parse_errors,
        include_timeline=show_timeline,
    )

    print(format_console_report(report, show_timeline=show_timeline))

    if args.export_json:
        out_json = Path(args.export_json)
        export_json(report, out_json)
        print(f"\nJSON report written to: {out_json}")

    if args.export_csv:
        out_csv = Path(args.export_csv)
        export_csv(report, out_csv)
        print(f"CSV report written to: {out_csv}")

    return 0
