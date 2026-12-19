<div align="center">

# 🛡️ SafePKG

**Offline, stateless, and zero-permission dependency security scanner (supply-chain security).**

Analyzes Python and Node.js manifest files before running `pip install` or `npm install` — without installing packages, making external network requests, or executing code.

![Version](https://img.shields.io/badge/version-v1.0-0f172a?style=flat-square)
![Mode](https://img.shields.io/badge/mode-offline%20%26%20stateless-059669?style=flat-square)
![Python](https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white)
![Frontend](https://img.shields.io/badge/frontend-React%20%2B%20TypeScript%20%2B%20Vite-2563eb?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-64748b?style=flat-square)

[Features](#detection-scope-and-technical-details) •
[Architecture](#architecture-and-project-structure) •
[Security Model](#security-model-and-constraints) •
[Installation](#installation-guide) •
[Usage](#usage-guide) •
[API Reference](#rest-api-reference)

</div>

---

## Why SafePKG?

When you clone an open-source repository or add a new library, install commands (`pip install`, `npm install`) can inadvertently pull typosquatted packages, trigger malicious `postinstall` scripts, or fetch dependencies from unofficial sources.

**SafePKG** is a lightweight pre-check layer built to catch these risks **before** installation:

- **Runs on demand:** No background service, daemon, or monitoring agent — it runs only when invoked, generates a report, and exits immediately.
- **Zero extra runtime dependencies:** The core scanner uses only the Python standard library (`json`, `tomllib`, `re`, `difflib`, `pathlib`, `argparse`, `csv`). The local API layer requires only FastAPI and Pydantic.
- **CLI, API, and Web UI in one place:** Works from the terminal on a developer machine, via a Turkish-language web UI in the browser, or inside CI/CD pipelines (GitHub Actions) with automated score thresholds.

---

## Table of Contents

- [Architecture and Project Structure](#architecture-and-project-structure)
- [Supported Manifest Files](#supported-manifest-files)
- [Detection Scope and Technical Details](#detection-scope-and-technical-details)
- [Advanced Features](#advanced-features)
- [Security Model and Constraints](#security-model-and-constraints)
- [Synthetic Samples](#synthetic-samples)
- [Installation Guide](#installation-guide)
- [Usage Guide (CLI • CI/CD • Web UI)](#usage-guide)
- [REST API Reference](#rest-api-reference)
- [Testing and Verification](#testing-and-verification)
- [Known Limitations](#known-limitations)
- [License and Author](#license-and-author)

---

## Architecture and Project Structure

SafePKG processes all inputs in memory and strictly read-only, following a stateless analysis pipeline:

```text
  [ Manifest / Lockfile / Raw Text / Two Files (Diff) ]
                          │
                          ▼
        ┌───────────────────────────────────┐
        │   Validation & Security Layer     │  • 10 MB upper limit
        │   (traversal denial, type check)  │  • No writes to disk
        └─────────────────┬─────────────────┘
                          │
                          ▼
        ┌───────────────────────────────────┐
        │   Static Analysis Engine          │  • Typosquatting & normalization
        │   (package_scanner.py)            │  • Lifecycle script analysis
        │                                   │  • Versions, URLs, index & integrity
        └─────────────────┬─────────────────┘
                          │
                          ▼
        ┌───────────────────────────────────┐
        │   Custom Rules Engine (--rules)   │  • blocked_packages
        │   & Risk Scoring (0–100)          │  • allowed_packages (allowlist)
        └─────────────────┬─────────────────┘
                          │
       ┌──────────────────┼──────────────────┬──────────────────┐
       ▼                  ▼                  ▼                  ▼
  Terminal (CLI)   REST API (127.0.0.1)   Web UI (React)   Exports
  scan / check /   /api/scan, /api/diff   Turkish UI       JSON / CSV / HTML
  diff / init-hook /api/samples           Diff & Preview   CycloneDX 1.5 SBOM
```

### Directory Layout

```text
SafePKG/
├── backend/
│   ├── package_scanner.py     # Offline analysis engine (Python stdlib)
│   ├── schemas.py             # Shared Finding and ScanReport data schemas
│   ├── reporters.py           # JSON, safe CSV, CSP HTML, CycloneDX 1.5, Diff
│   ├── cli.py                 # Terminal interface (safepkg command)
│   ├── main.py                # Loopback-focused FastAPI server
│   └── tests/                 # Unit, API, and static security pytest suite
├── frontend/                  # Turkish React + TypeScript + Vite web UI
├── scripts/
│   └── generate_samples.py    # Deterministic synthetic sample generator
├── samples/                   # Ready-to-use demo and verification manifests
├── CHANGELOG.md
├── LICENSE
└── README.md
```

*(Note: Depending on your repository layout, backend source files may reside under `backend/app/`.)*

---

## Supported Manifest Files

| Ecosystem | File | Inspected Sections | Core Checks |
| :--- | :--- | :--- | :--- |
| **Python** | `requirements.txt` | Dependency lines, index/host directives | Typosquatting, unpinned versions, URL/git/IP, `--index-url`, `--extra-index-url`, `--trusted-host` |
| **Python** | `pyproject.toml` | `[project.dependencies]`, `optional-dependencies` | Safe parsing via `tomllib`, typosquatting, version pinning, direct URL/git |
| **Node.js** | `package.json` | `dependencies`, `devDependencies`, `optionalDependencies`, `scripts` | Typosquatting, `preinstall`/`install`/`postinstall`/`prepare` script checks, `latest`/`*`, URL/git |
| **Node.js** | `package-lock.json` | `packages` / `dependencies` entries | Missing `integrity` (hash) field, unencrypted `http://` `resolved` URLs |

---

## Detection Scope and Technical Details

### 1. Typosquatting
A two-stage check runs against a local reference list of popular PyPI and npm packages:
- **Normalization:** Equivalence for `-` / `_` separators and visual homoglyph substitutions (`0` ↔ `o`, `1` ↔ `l`) expose deliberate character swaps.
- **Similarity (Edit-Distance) Analysis:** When a normalized name closely matches a well-known package (e.g., `reqeusts` → `requests`, `lodas` → `lodash`, `axois` → `axios`), a finding is emitted along with the suggested legitimate package name.

### 2. Suspicious Install Script Analysis (`package.json`)
`preinstall`, `install`, `postinstall`, and `prepare` hooks undergo static text inspection. Primary flagged patterns include:
- Remote download commands: `curl`, `wget`, `Invoke-WebRequest`
- Shell and command interpreter calls: `sh -c`, `cmd /c`, `powershell`
- Obfuscation and dynamic execution indicators: `base64`, `eval`, and suspicious remote URL patterns

### 3. Unpinned and Overly Broad Version Constraints
Non-reproducible declarations that could pull an uncontrolled version on a future install are flagged:
- Wildcards and floating tags: `*`, `latest`
- Dependency lines without a version specifier (e.g., bare `requests`)
- Overly broad ranges: `>=1.0`, `^0.0.0`, etc.

### 4. Direct URL, Git, Local File, and Raw IP Dependencies
Entries that bypass official registries (`PyPI`, `npm`) to point externally or to the local filesystem are highlighted:
- `git+https://` sources
- Unencrypted `http://` links
- Direct `.zip` / `.tar.gz` archive URLs and `file:` paths
- Dependency entries using raw IP addresses instead of domain names

### 5. Index Security and Integrity Checks
- **`requirements.txt`:** Usage of `--index-url`, `--extra-index-url`, and `--trusted-host` (notably *dependency confusion* and disabled TLS verification risks).
- **`package-lock.json`:** Entries missing an `integrity` digest and `resolved` URLs using `http://`.

### 6. Risk Scoring and Decision Output
Findings are deduplicated and grouped by severity, producing a normalized **`0–100` risk score** and a **Turkish summary report** for quick triage. Malformed JSON or TOML inputs return a structured error/warning report without crashing the scanner.

---

## Advanced Features

### Custom Rule Set and Allowlist (`--rules`)
You can pass a local JSON file to enforce team or project-specific policies:

```json
{
  "blocked_packages": [
    "suspicious-internal-pkg",
    "legacy-library"
  ],
  "allowed_packages": [
    "internal-private-sdk"
  ]
}
```

- **`blocked_packages`:** Always flagged as high risk / blocked.
- **`allowed_packages`:** Exempted from typosquatting and unpinned-version warnings.
- Malformed or invalid JSON produces a clear CLI error message or a Turkish `400` response from the API.

### Two-Manifest Comparison (`diff`)
Compares two manifest files (or synthetic samples) before and after a Pull Request, listing only **newly added**, **removed**, and **version-changed** packages along with the **risk score delta** and newly introduced findings.

### Single-Package Pre-Check (`check`)
Checks a single package name against local lists and rules without using `subprocess`. If the package appears safe, the suggested `pip install` or `npm install` command is printed as **plain text** — never executed.

### SBOM (CycloneDX 1.5 JSON) and Safe Exports
- **`--format cyclonedx`:** Generates a minimal **CycloneDX 1.5 JSON** software bill of materials containing each dependency's name, version, and `purl`.
- **CSV & HTML Exports:** CSV cells are escaped against formula injection (`=`, `+`, `-`, `@`); HTML reports are generated with `Content-Security-Policy: default-src 'none'`.

### Git Pre-Commit Hook Template (`init-hook`)
Outputs a ready-to-use `.git/hooks/pre-commit` template that warns before risky dependencies are committed, without executing any scripts. Existing files are protected from being overwritten unless `--force` is specified.

---

## Security Model and Constraints

SafePKG follows strict design rules so the scanner itself does not introduce a new attack surface:

- **Zero network access:** `requests`, `httpx`, `urllib.request`, and `socket` are not used; no live PyPI/npm queries or telemetry are performed.
- **Zero code execution:** No `subprocess`, `eval`, or `exec` calls exist; inspected packages are never installed and `package.json` scripts are never executed.
- **Resource limits and file safety:** Uploads are capped at `10 MB`; uploaded files are never extracted to disk; sample selection is validated against a whitelist to prevent path traversal.
- **Safe rendering and UI:** The React frontend avoids `dangerouslySetInnerHTML` and renders all manifest contents as plain text; HTML reports enforce `Content-Security-Policy: default-src 'none'`.
- **Local-only API:** The FastAPI server includes no authentication and should only run on local loopback (`127.0.0.1`).

---

## Synthetic Samples

Three deterministic test samples generated via `scripts/generate_samples.py`:

| File | Scenario | Expected Risk Profile |
| :--- | :--- | :--- |
| `01_temiz_requirements.txt` | Pinned, clean Python dependencies | Low risk |
| `02_supheli_package.json` | Typosquatting (`lodas`, `axois`), suspicious `postinstall` (`curl ... \| sh`), `latest` / `*`, and `git+https://` entry | High risk |
| `03_karisik_requirements.txt` | `--extra-index-url`, `--trusted-host`, `reqeusts`, and unpinned versions | Medium / High risk |

---

## Installation Guide

### Prerequisites

- **Python `3.11+`** (`pyproject.toml` parsing relies on the standard-library `tomllib` module.)
- **Git** (for cloning or installing via `pip install git+...`)
- **Node.js (LTS) and npm** *(required only for the Web UI)*

### Method A — Full Setup (CLI + Web UI)

**Windows (PowerShell):**

```powershell
git clone [https://github.com/AsutayPoyraz/SafePKG.git](https://github.com/AsutayPoyraz/SafePKG.git)
cd SafePKG
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Backend setup
cd backend
pip install -e .
cd ..

# Frontend setup (for the Web UI)
cd frontend
npm install
cd ..
```

**macOS / Linux:**

```bash
git clone [https://github.com/AsutayPoyraz/SafePKG.git](https://github.com/AsutayPoyraz/SafePKG.git)
cd SafePKG
python3 -m venv .venv
source .venv/bin/activate

# Backend setup
cd backend && pip install -e . && cd ..

# Frontend setup (for the Web UI)
cd frontend && npm install && cd ..
```

### Method B — CLI Only

If you do not need the Web UI, install the CLI directly in one command:

```powershell
pip install "git+[https://github.com/AsutayPoyraz/SafePKG.git#subdirectory=backend](https://github.com/AsutayPoyraz/SafePKG.git#subdirectory=backend)"
```

### Verify Installation

```powershell
safepkg --help
```

### Common Troubleshooting

- **PowerShell `Activate.ps1` execution blocked:** Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` for the current session, then re-run the activation script.
- **`ModuleNotFoundError: No module named 'tomllib'`:** An older Python version (pre-3.11) may be your default interpreter; recreate the virtual environment using Python 3.11+.
- **Port conflict:** Pass a custom `--port` flag to Uvicorn or Vite if the default port is already in use.

---

## Usage Guide

### CLI Command Reference

| Command | Description | Key Flags |
| :--- | :--- | :--- |
| `safepkg scan <file>` | Scans a manifest or lockfile | `--json`, `--format cyclonedx`, `--output <path>`, `--rules <json>`, `--fail-on <level>`, `--fail-on-score <0-100>` |
| `safepkg diff <old> <new>` | Compares two manifest files | `--json`, `--output <path>` |
| `safepkg check <package>` | Runs a dry-run check on a single package name | `--ecosystem pypi\|npm` |
| `safepkg init-hook` | Generates a Git pre-commit hook template | `--output <path>`, `--force` |

### Example Commands

```powershell
# 1. Basic scan
safepkg scan samples/02_supheli_package.json

# 2. Save a JSON report to disk
safepkg scan samples/02_supheli_package.json --json --output report.json

# 3. CI/CD threshold check (exits with code 1 when risk_score >= 70)
safepkg scan samples/02_supheli_package.json --fail-on-score 70

# 4. Scan with a custom rule and allowlist JSON file
safepkg scan samples/03_karisik_requirements.txt --rules rules.json

# 5. Quick single-package dry-run check (never executes install)
safepkg check reqeusts --ecosystem pypi
safepkg check lodash --ecosystem npm

# 6. Compare two manifest files (Diff)
safepkg diff samples/01_temiz_requirements.txt samples/03_karisik_requirements.txt --json --output diff.json

# 7. Export a CycloneDX 1.5 SBOM
safepkg scan samples/01_temiz_requirements.txt --format cyclonedx --output sbom.json

# 8. Generate a Git pre-commit hook template
safepkg init-hook --output .git/hooks/pre-commit
```

### CI/CD Integration (GitHub Actions Example)

To automatically audit modified dependency files on every Pull Request, add a workflow such as `.github/workflows/safepkg.yml`:

```yaml
name: SafePKG Dependency Audit

on:
  pull_request:
    paths:
      - "**/requirements.txt"
      - "**/pyproject.toml"
      - "**/package.json"
      - "**/package-lock.json"

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install SafePKG
        run: pip install "git+[https://github.com/AsutayPoyraz/SafePKG.git#subdirectory=backend](https://github.com/AsutayPoyraz/SafePKG.git#subdirectory=backend)"
      - name: Scan dependencies
        run: safepkg scan requirements.txt --fail-on-score 70
```

### Starting the Web UI

Open two separate terminal windows:

**Terminal 1 — FastAPI Backend (with `.venv` active):**

```powershell
cd backend
uvicorn main:app --host 127.0.0.1 --reload
```

*(Depending on your backend package layout, the module path may be `app.main:app`.)*

**Terminal 2 — React Frontend:**

```powershell
cd frontend
npm run dev
```

Open the local URL printed in the terminal to:
- Drag-and-drop manifest files or paste raw text
- Run one-click demos against the 3 synthetic samples (`01`–`03`)
- Inspect the risk score card, severity-filtered findings, and dependency table
- Preview suspicious scripts inside `package.json`
- Compare two manifests side-by-side in the **Diff** view
- Download **CycloneDX JSON** and formula-injection-safe **CSV** reports

---

## REST API Reference

All endpoints are designed for local loopback (`127.0.0.1`) use and include no authentication.

| Method | Endpoint | Description | Key Rules / Parameters |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/scan` | Scans an uploaded file or raw text + filename | Max `10 MB`; optional `rules` (JSON string; returns `400` if invalid) |
| `POST` | `/api/diff` | Compares two files or two synthetic samples | Returns added/removed/changed packages + risk score delta |
| `GET` | `/api/samples` | Lists available synthetic samples | Whitelist-backed |
| `POST` | `/api/samples/{sample_name}` | Scans the selected synthetic sample | Traversal-protected catalog validation |

---

## Testing and Verification

To run local checks across the repository:

```powershell
# Deterministic synthetic sample generation
python scripts/generate_samples.py

# Backend test suite
pytest

# Frontend type check and production build
cd frontend
npx tsc --noEmit
npm run build
```

---

## Known Limitations

- **No online vulnerability or reputation lookups:** Live PyPI/npm metadata queries, CVE database matching, and package publish-date checks are out of scope; detections rely on local package lists and static heuristics.
- **No installation or script execution:** No command — including `safepkg check` — executes `pip` or `npm`; suggested install commands are printed strictly as plain text.
- **Possible false positives / misses:** Private internal package names that closely resemble popular public packages may trigger typosquatting warnings (use `allowed_packages` in `--rules` to exempt them).
- **Local-only API:** The FastAPI server has no authentication or rate limiting and should not be exposed directly to the public internet.

---

## License and Author

Licensed under the **MIT License** — see `LICENSE` for details (`Copyright (c) 2026 Asutay Poyraz`). See `CHANGELOG.md` for release notes.

Author: **Asutay Poyraz** · [GitHub — SafePKG](https://github.com/AsutayPoyraz/SafePKG)
