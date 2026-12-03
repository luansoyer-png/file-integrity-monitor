"""Read-only SHA-256 file inventory builder with configurable directory exclusions."""

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

CHUNK_SIZE = 65536
DEFAULT_IGNORED_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"}


@dataclass
class FileRecord:
    relative_path: str
    sha256: str
    size_bytes: int
    modified_utc: str

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class Baseline:
    root_directory: str
    created_at: str
    algorithm: str
    ignored_dirs: List[str]
    files: Dict[str, FileRecord]

    def to_dict(self) -> Dict:
        return {
            "root_directory": self.root_directory,
            "created_at": self.created_at,
            "algorithm": self.algorithm,
            "ignored_dirs": self.ignored_dirs,
            "file_count": len(self.files),
            "files": {k: v.to_dict() for k, v in sorted(self.files.items())},
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "Baseline":
        files = {
            rel: FileRecord(**rec)
            for rel, rec in data.get("files", {}).items()
        }
        return cls(
            root_directory=data["root_directory"],
            created_at=data["created_at"],
            algorithm=data.get("algorithm", "SHA-256"),
            ignored_dirs=data.get("ignored_dirs", []),
            files=files,
        )


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 digest of a file in read-only streaming mode."""
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def scan_directory(
    directory: str,
    ignore_dirs: Optional[Iterable[str]] = None,
    exclude_paths: Optional[Iterable[Path]] = None,
) -> Baseline:
    """Scan a directory tree read-only and build a SHA-256 Baseline."""
    root = Path(directory).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Target directory does not exist: {directory}")

    ignored: Set[str] = set(DEFAULT_IGNORED_DIRS)
    if ignore_dirs:
        for item in ignore_dirs:
            cleaned = item.strip().strip("/\\")
            if cleaned:
                ignored.add(cleaned)

    excluded_resolved = {p.resolve() for p in (exclude_paths or [])}
    records: Dict[str, FileRecord] = {}

    for current_dir, dirnames, filenames in os.walk(root):
        current_path = Path(current_dir)
        # Prune ignored directories in-place so os.walk does not descend into them
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in ignored
            and (current_path / d).relative_to(root).as_posix() not in ignored
        )

        for filename in sorted(filenames):
            full_path = (current_path / filename).resolve()
            if full_path in excluded_resolved or not full_path.is_file():
                continue
            rel_path = full_path.relative_to(root).as_posix()
            stat = full_path.stat()
            records[rel_path] = FileRecord(
                relative_path=rel_path,
                sha256=compute_sha256(full_path),
                size_bytes=stat.st_size,
                modified_utc=datetime.utcfromtimestamp(stat.st_mtime).isoformat(timespec="seconds") + "Z",
            )

    return Baseline(
        root_directory=str(root),
        created_at=datetime.now().isoformat(timespec="seconds"),
        algorithm="SHA-256",
        ignored_dirs=sorted(ignored),
        files=records,
    )


def save_baseline(baseline: Baseline, output_path: str) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(baseline.to_dict(), fh, indent=2, ensure_ascii=False)
    return path


def load_baseline(baseline_path: str) -> Baseline:
    path = Path(baseline_path)
    if not path.is_file():
        raise FileNotFoundError(f"Baseline file not found: {baseline_path}")
    with path.open("r", encoding="utf-8") as fh:
        return Baseline.from_dict(json.load(fh))
