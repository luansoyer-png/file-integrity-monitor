"""Terminal and JSON reporters for File Integrity Monitor."""

import json
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .comparator import IntegrityReport

CHANGE_STYLES = {
    "MODIFIED": "bold red",
    "REMOVED": "bold magenta",
    "ADDED": "bold yellow",
}


def render_integrity_report(report: IntegrityReport, console: Optional[Console] = None) -> None:
    out = console or Console()
    status_style = "bold red" if report.has_changes else "bold green"
    status_label = "DRIFT DETECTED" if report.has_changes else "INTACT (NO CHANGES)"

    header = Text()
    header.append("FILE INTEGRITY MONITOR — SHA-256 VERIFICATION REPORT\n", style="bold cyan")
    header.append(f"Monitored Directory : {report.root_directory}\n", style="white")
    header.append(f"Baseline Created At : {report.baseline_created_at}\n", style="dim")
    header.append(f"Checked At          : {report.checked_at}\n", style="dim")
    header.append("Integrity Status    : ", style="bold white")
    header.append(status_label + "\n", style=status_style)
    header.append(
        f"Unchanged: {report.unchanged_count} | Modified: {len(report.modified)} | "
        f"Added: {len(report.added)} | Removed: {len(report.removed)}",
        style="white",
    )

    out.print(Panel(header, border_style="red" if report.has_changes else "green", title="[bold]FIM Summary[/bold]"))

    all_changes = report.modified + report.removed + report.added
    table = Table(title="Detected File Changes", show_lines=True, header_style="bold cyan")
    table.add_column("Status", justify="center", width=11)
    table.add_column("Relative Path", ratio=2)
    table.add_column("Baseline SHA-256 (short)", width=20)
    table.add_column("Current SHA-256 (short)", width=20)
    table.add_column("Size Delta", justify="right", width=14)

    if all_changes:
        for ch in all_changes:
            st = Text(ch.status, style=CHANGE_STYLES.get(ch.status, "white"))
            exp_hash = ch.expected_sha256[:16] + "..." if ch.expected_sha256 else "-"
            cur_hash = ch.current_sha256[:16] + "..." if ch.current_sha256 else "-"
            delta = f"{ch.expected_size}B -> {ch.current_size}B"
            table.add_row(st, ch.relative_path, exp_hash, cur_hash, delta)
    else:
        table.add_row("INTACT", "All monitored files match their SHA-256 baseline.", "-", "-", "0B")

    out.print(table)
    out.print("[dim]Read-only verification: no monitored files were modified or deleted.[/dim]")


def export_report_json(report: IntegrityReport, output_path: str) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(report.to_dict(), fh, indent=2, ensure_ascii=False)
    return path
