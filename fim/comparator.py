"""Baseline comparison engine for File Integrity Monitor."""

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Dict, List

from .hasher import Baseline


@dataclass
class IntegrityChange:
    status: str  # "MODIFIED", "ADDED", "REMOVED"
    relative_path: str
    expected_sha256: str
    current_sha256: str
    expected_size: int
    current_size: int

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class IntegrityReport:
    root_directory: str
    baseline_created_at: str
    checked_at: str
    total_baseline_files: int
    total_current_files: int
    unchanged_count: int
    modified: List[IntegrityChange]
    added: List[IntegrityChange]
    removed: List[IntegrityChange]

    @property
    def has_changes(self) -> bool:
        return bool(self.modified or self.added or self.removed)

    def to_dict(self) -> Dict:
        return {
            "root_directory": self.root_directory,
            "baseline_created_at": self.baseline_created_at,
            "checked_at": self.checked_at,
            "integrity_status": "DRIFT_DETECTED" if self.has_changes else "INTACT",
            "summary": {
                "total_baseline_files": self.total_baseline_files,
                "total_current_files": self.total_current_files,
                "unchanged": self.unchanged_count,
                "modified": len(self.modified),
                "added": len(self.added),
                "removed": len(self.removed),
            },
            "modified": [c.to_dict() for c in self.modified],
            "added": [c.to_dict() for c in self.added],
            "removed": [c.to_dict() for c in self.removed],
        }


def compare_baselines(reference: Baseline, current: Baseline) -> IntegrityReport:
    """Compare a current directory scan against a previously saved reference baseline."""
    ref_paths = set(reference.files.keys())
    cur_paths = set(current.files.keys())

    modified: List[IntegrityChange] = []
    added: List[IntegrityChange] = []
    removed: List[IntegrityChange] = []
    unchanged = 0

    for rel in sorted(ref_paths & cur_paths):
        ref_rec = reference.files[rel]
        cur_rec = current.files[rel]
        if ref_rec.sha256 != cur_rec.sha256:
            modified.append(
                IntegrityChange(
                    status="MODIFIED",
                    relative_path=rel,
                    expected_sha256=ref_rec.sha256,
                    current_sha256=cur_rec.sha256,
                    expected_size=ref_rec.size_bytes,
                    current_size=cur_rec.size_bytes,
                )
            )
        else:
            unchanged += 1

    for rel in sorted(cur_paths - ref_paths):
        cur_rec = current.files[rel]
        added.append(
            IntegrityChange(
                status="ADDED",
                relative_path=rel,
                expected_sha256="",
                current_sha256=cur_rec.sha256,
                expected_size=0,
                current_size=cur_rec.size_bytes,
            )
        )

    for rel in sorted(ref_paths - cur_paths):
        ref_rec = reference.files[rel]
        removed.append(
            IntegrityChange(
                status="REMOVED",
                relative_path=rel,
                expected_sha256=ref_rec.sha256,
                current_sha256="",
                expected_size=ref_rec.size_bytes,
                current_size=0,
            )
        )

    return IntegrityReport(
        root_directory=current.root_directory,
        baseline_created_at=reference.created_at,
        checked_at=datetime.now().isoformat(timespec="seconds"),
        total_baseline_files=len(reference.files),
        total_current_files=len(current.files),
        unchanged_count=unchanged,
        modified=modified,
        added=added,
        removed=removed,
    )
