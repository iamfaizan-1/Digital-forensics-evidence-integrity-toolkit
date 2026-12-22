# Digital Forensics and Evidence Integrity Toolkit

A modular, read-only cybersecurity and digital forensics dashboard built with **Python**, **Streamlit**, **`hashlib` (SHA-256)**, **`pathlib`/`os`**, and **JSON/CSV** reporting.

## Live Demo
Try the application here: https://dfir-integrity-toolkit.streamlit.app/
## Project
Digital Forensics and Evidence Integrity Toolkit built with Python and Streamlit.

## Key Forensic Safeguards

- **Strictly Read-Only Examination:** Evidence files are opened exclusively in read-only binary mode (`'rb'`) and inspected via non-mutating `os.stat(..., follow_symlinks=False)` calls. Original evidence files are never modified, renamed, moved, or deleted.
- **Isolated Storage:** Baselines, chain of custody ledgers, audit logs, and generated reports are written to `data/cases/` and `data/reports/`. The scanner actively blocks any output path that overlaps the evidence directory.
- **Cryptographic SHA-256 Hashing:** Streaming 1 MiB chunked reads handle large artifacts efficiently without exhausting memory.
- **Evidence Identifiers:** Every discovered file receives a deterministic forensic ID (e.g., `EVD-0001`).
- **Tamper-Evident Logs:** Both the **Chain of Custody ledger** (`custody_log.json`) and the **Audit Trail** (`audit_log.jsonl`) are hash-chained with SHA-256 so retroactive tampering is detectable. Baseline manifests also carry a deterministic `records_digest_sha256`.
- **Clear Integrity Classification:** Re-verification clearly distinguishes:
  - `VERIFIED` — file exists, readable, SHA-256 matches baseline exactly
  - `MODIFIED` — file exists, readable, SHA-256 differs from baseline
  - `MISSING` — file recorded in baseline is absent from the evidence directory
  - `NEW` — untracked file found that was not present at acquisition
  - `ERROR` — file could not be read due to permission or I/O errors

> **Note on OS Access Time (`atime`):** While software reads never alter file contents, live operating systems may update filesystem `atime` depending on mount settings. For court-admissible acquisition of physical media, always pair this toolkit with validated hardware or OS-level write blockers and inspect forensic copies.

---

## Modular Architecture

```text
digital-forensics-toolkit/
├── app.py                           # Main Streamlit entry point & navigation
├── requirements.txt                 # Python dependencies
├── README.md                        # Documentation and usage guide
├── .gitignore                       # Ignores caches and generated case data
├── .streamlit/
│   └── config.toml                  # Dark cybersecurity theme configuration
├── core/                            # Pure Python backend (no Streamlit imports)
│   ├── __init__.py                  # Backend package exports
│   ├── config.py                    # Constants, status labels, paths, chunk size
│   ├── exceptions.py                # Custom forensic exception hierarchy
│   ├── models.py                    # Dataclasses for records, findings, custody, audit
│   ├── audit_logger.py              # Append-only hash-chained JSONL audit logger
│   ├── scanner.py                   # Module 1: Read-only evidence file scanner
│   ├── hasher.py                    # Module 2: Streaming SHA-256 hash generator
│   ├── metadata_extractor.py        # Module 3: Read-only filesystem metadata extractor
│   ├── file_type_identifier.py      # Module 4: Magic-byte signature & mismatch detector
│   ├── integrity_checker.py         # Module 5: Baseline & integrity verification engine
│   ├── custody_manager.py           # Module 6: Hash-chained Chain of Custody manager
│   ├── report_generator.py          # Module 7: JSON & CSV investigation report generator
│   ├── upload_manager.py            # Cloud-safe upload staging, size limits & demo copy
│   └── case_service.py              # Orchestration facade connecting all backend modules
├── ui/                              # Streamlit presentation layer
│   ├── __init__.py
│   ├── theme.py                     # Custom SOC/DFIR dashboard CSS
│   ├── components.py                # Reusable KPI cards, badges, banners, integrity bar
│   ├── state.py                     # Session state helpers
│   └── views/
│       ├── __init__.py
│       ├── dashboard.py             # Overview KPIs & case posture
│       ├── scanner.py               # Dedicated read-only Evidence Scanner view
│       ├── hasher.py                # Dedicated SHA-256 Hash Generator & manifest view
│       ├── metadata.py              # Metadata extraction & magic-byte analysis view
│       ├── acquisition.py           # Read-only scan, hashing, metadata & type inspection
│       ├── integrity.py             # Baseline verification (VERIFIED/MODIFIED/MISSING/NEW)
│       ├── custody.py               # Chain of custody entry & ledger viewer
│       ├── reports.py               # JSON/CSV report preview, downloads & archiving
│       └── audit.py                 # Audit log viewer & chain verifier
├── data/
│   ├── cases/                       # Case baselines, custody ledgers, audit logs
│   └── reports/                     # Saved JSON/CSV report bundles
├── sample_evidence/                 # Harmless synthetic files for immediate testing
└── tests/
    ├── __init__.py
    └── test_forensic_core.py        # Automated unittest suite for all core modules
```

---

## Quick Start

1. **Create and activate a virtual environment** (recommended):
   ```bash
   cd digital-forensics-toolkit
   python -m venv .venv
   # On Linux/macOS: source .venv/bin/activate
   # On Windows PowerShell: .\.venv\Scripts\Activate.ps1
   ```

2. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

3. **Run the automated backend tests:**
   ```powershell
   python -m unittest discover -s tests -v
   ```

4. **Launch the Streamlit dashboard:**
   ```powershell
   streamlit run app.py
   ```

5. **Try it with the included synthetic sample:**
   - Open **Evidence Acquisition** in the sidebar.
   - Use the pre-filled `sample_evidence` path and click **Start Read-Only Acquisition & Lock Baseline**.
   - Inspect `disguised_image.jpg` — the magic-byte identifier flags it as a text file disguised with a `.jpg` extension.
   - To test `MODIFIED`, `MISSING`, and `NEW` detection, **copy** `sample_evidence` to a separate temp folder, acquire that copy, then modify/delete/add a file in the copy and run **Integrity Checker**.

---

## Dependencies

- `Python 3.10+` (tested on Python 3.13)
- `streamlit>=1.36.0,<2.0.0`
- `pandas>=2.1.0,<3.0.0`
- Standard library: `hashlib`, `hmac`, `pathlib`, `os`, `stat`, `json`, `csv`, `dataclasses`, `datetime`, `unittest`
