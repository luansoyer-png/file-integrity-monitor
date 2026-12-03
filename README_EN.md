# File Integrity Monitor (FIM)

A defensive **Python** File Integrity Monitoring tool powered by **SHA-256** cryptographic hashing. It builds a trusted directory baseline and compares future states to detect **modified**, **added**, or **removed** files.

> **Read-Only Guarantee:** Monitored files are strictly opened read-only for SHA-256 calculation. The tool **never modifies or deletes monitored files**.

---

## Screenshot

![File Integrity Monitor Drift Report](docs/screenshots/fim-drift-report.png)

---

## Features

- **SHA-256 baseline inventory** with streaming 64 KB chunk reads.
- **Drift detection:** identifies modified (hash mismatch), added, and removed files.
- **User-configurable ignored directories** (`--ignore`) plus safe defaults (`.git`, `__pycache__`, `.venv`, `node_modules`).
- **Rich terminal report** and **JSON export**.

---

## Installation & Usage

```bash
git clone https://github.com/luansoyer-png/file-integrity-monitor.git
cd file-integrity-monitor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 1. Create baseline
python main.py init sample_monitored_dir --baseline baselines/demo.json --ignore cache

# 2. Check integrity
python main.py check sample_monitored_dir --baseline baselines/demo.json --json-out reports/fim_report.json
```

---

## Automated Tests

```bash
pytest -v
```

---

## Known Limitations

- Snapshot-based verification rather than kernel-level real-time event hooks (`auditd`/`inotify`).
- Baseline JSON is not cryptographically signed; in production, baselines should be stored on immutable/off-host storage.
- Tracks content SHA-256 and file size, not OS ACL/ownership metadata.

---

## Future Improvements

- Cryptographic signing of baseline manifests.
- Continuous watch mode with webhook/SIEM alerting.
- Permission and ownership drift tracking.

---

## License

MIT — see [LICENSE](LICENSE).
