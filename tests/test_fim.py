"""Automated tests for File Integrity Monitor."""

import json
from pathlib import Path

from fim.cli import main
from fim.comparator import compare_baselines
from fim.hasher import compute_sha256, load_baseline, save_baseline, scan_directory


def test_sha256_computation_is_deterministic(tmp_path: Path):
    f = tmp_path / "sample.txt"
    f.write_text("hello cybersecurity", encoding="utf-8")
    h1 = compute_sha256(f)
    h2 = compute_sha256(f)
    assert len(h1) == 64
    assert h1 == h2


def test_detects_modified_added_and_removed_files(tmp_path: Path):
    monitored = tmp_path / "target"
    monitored.mkdir()
    (monitored / "config.ini").write_text("mode=secure\n", encoding="utf-8")
    (monitored / "policy.txt").write_text("allow=443\n", encoding="utf-8")
    ignored = monitored / "logs"
    ignored.mkdir()
    (ignored / "runtime.log").write_text("boot\n", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    ref = scan_directory(str(monitored), ignore_dirs=["logs"])
    save_baseline(ref, str(baseline_file))

    # Ignored directory must not appear in baseline
    assert "logs/runtime.log" not in ref.files
    assert len(ref.files) == 2

    # Simulate drift: modify config.ini, delete policy.txt, add rogue.sh, modify ignored log
    (monitored / "config.ini").write_text("mode=insecure\n", encoding="utf-8")
    (monitored / "policy.txt").unlink()
    (monitored / "rogue.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (ignored / "runtime.log").write_text("boot\nupdated\n", encoding="utf-8")

    loaded_ref = load_baseline(str(baseline_file))
    current = scan_directory(str(monitored), ignore_dirs=loaded_ref.ignored_dirs)
    report = compare_baselines(loaded_ref, current)

    assert report.has_changes is True
    assert [c.relative_path for c in report.modified] == ["config.ini"]
    assert [c.relative_path for c in report.removed] == ["policy.txt"]
    assert [c.relative_path for c in report.added] == ["rogue.sh"]
    assert report.unchanged_count == 0


def test_intact_directory_reports_no_changes(tmp_path: Path):
    monitored = tmp_path / "clean"
    monitored.mkdir()
    (monitored / "a.txt").write_text("unchanged", encoding="utf-8")

    ref = scan_directory(str(monitored))
    cur = scan_directory(str(monitored))
    report = compare_baselines(ref, cur)

    assert report.has_changes is False
    assert report.unchanged_count == 1
    assert report.to_dict()["integrity_status"] == "INTACT"


def test_cli_init_and_check_end_to_end(tmp_path: Path):
    monitored = tmp_path / "app"
    monitored.mkdir()
    (monitored / "index.cfg").write_text("v1", encoding="utf-8")
    baseline = tmp_path / "base.json"
    report_json = tmp_path / "report.json"

    rc_init = main(["init", str(monitored), "--baseline", str(baseline), "--ignore", "tmp"])
    assert rc_init == 0
    assert baseline.is_file()

    (monitored / "index.cfg").write_text("v2-tampered", encoding="utf-8")
    rc_check = main(["check", str(monitored), "--baseline", str(baseline), "--json-out", str(report_json)])
    assert rc_check == 0
    data = json.loads(report_json.read_text(encoding="utf-8"))
    assert data["integrity_status"] == "DRIFT_DETECTED"
    assert data["summary"]["modified"] == 1
