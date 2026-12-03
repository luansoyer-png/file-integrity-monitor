"""Command-line interface for File Integrity Monitor."""

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from rich.console import Console

from .comparator import compare_baselines
from .hasher import load_baseline, save_baseline, scan_directory
from .reporters import export_report_json, render_integrity_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="file-integrity-monitor",
        description="SHA-256 File Integrity Monitor (FIM) — create baselines and detect unauthorized file changes.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init_cmd = sub.add_parser("init", help="Create a SHA-256 baseline inventory for a directory.")
    init_cmd.add_argument("directory", help="Target directory to inventory.")
    init_cmd.add_argument("--baseline", required=True, help="Output path for the baseline JSON file.")
    init_cmd.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Directory name or relative path to ignore (can be specified multiple times).",
    )

    check_cmd = sub.add_parser("check", help="Compare current directory state against an existing baseline.")
    check_cmd.add_argument("directory", help="Target directory to verify.")
    check_cmd.add_argument("--baseline", required=True, help="Path to the reference baseline JSON file.")
    check_cmd.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Additional directory name or relative path to ignore.",
    )
    check_cmd.add_argument("--json-out", help="Export integrity check report to JSON.")
    check_cmd.add_argument("--html-out", help="Export terminal report snapshot to HTML.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            baseline_path = Path(args.baseline)
            baseline = scan_directory(
                args.directory,
                ignore_dirs=args.ignore,
                exclude_paths=[baseline_path],
            )
            saved = save_baseline(baseline, args.baseline)
            console = Console()
            console.print(
                f"[green]Baseline created:[/green] {saved} "
                f"({len(baseline.files)} files indexed, algorithm=SHA-256)"
            )
            return 0

        if args.command == "check":
            reference = load_baseline(args.baseline)
            combined_ignores = list(set(reference.ignored_dirs) | set(args.ignore))
            exclude_files = [Path(args.baseline)]
            if args.json_out:
                exclude_files.append(Path(args.json_out))
            if args.html_out:
                exclude_files.append(Path(args.html_out))

            current = scan_directory(
                args.directory,
                ignore_dirs=combined_ignores,
                exclude_paths=exclude_files,
            )
            report = compare_baselines(reference, current)

            console = Console(record=bool(args.html_out), width=120)
            render_integrity_report(report, console=console)

            if args.json_out:
                out_json = export_report_json(report, args.json_out)
                console.print(f"[green]JSON report saved to:[/green] {out_json}")

            if args.html_out:
                html_path = Path(args.html_out)
                html_path.parent.mkdir(parents=True, exist_ok=True)
                console.save_html(str(html_path), inline_styles=True)
                console.print(f"[green]HTML snapshot saved to:[/green] {html_path}")

            return 0
    except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
