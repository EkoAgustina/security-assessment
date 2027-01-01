# OSS Security Assessment (Local Native Web UI)

A local, on-demand, cross-platform (macOS / Linux / Windows) web application ($0, no Docker, no external CDNs) for running static security, SAST, and capability assessments on public GitHub repositories via `http://127.0.0.1:8000`.

## Capabilities
1. **Repository Collector:** Safe `git clone` with `core.hooksPath=/dev/null`, submodules disabled, and sanitized environment.
2. **OpenSSF Scorecard & Release Provenance (`gh` / `cosign`):** Optional `FETCH`-phase supply-chain governance checks and GitHub Artifact Attestation / Cosign signature verification on the latest public release (missing provenance is recorded as a `LOW` supply-chain warning, never an automatic malware verdict).
3. **OSV-Scanner:** Strict offline dependency advisory scanning (`scan source --offline`); database updates run as a separate fetch step.
4. **Syft (`v1.58.0`) & Grype (`v0.124.0`):** Offline CycloneDX SBOM generation (downloadable via `/assessments/{id}/export/sbom`) and SBOM-backed vulnerability matching against a local offline Grype database (with cross-scanner CVE deduplication against OSV-Scanner).
5. **Trivy (`v0.77.0`):** Adaptive offline IaC & container misconfiguration scanning (`trivy fs --scanners misconfig --offline-scan`) for Dockerfiles, Compose files, Terraform, Helm, and Kubernetes manifests (explicitly blocks CVE-2026-33634 impacted `v0.69.4`).
6. **Gitleaks:** Redacted secret and credential leak detection across repository history.
7. **`zizmor` & `actionlint`:** Adaptive GitHub Actions workflow security and syntax linting (runs when `.github/workflows` exists).
8. **Opengrep SAST (`v2.3.0`):** 100% offline SAST using local bundled YAML rules (`src/oss_assess/rules/opengrep/`) covering supply-chain backdoors, obfuscated execution, and credential exfiltration.
9. **Malcontent (`mal`) & Malcontent Behavioral Diff (`malcontent-diff`):** Optional offline file capability analysis plus release-over-release behavioral capability diff when an optional **Base Ref / Tag** is provided (macOS/Linux via Homebrew; automatically marked `SKIPPED` when not installed or on Windows).
10. **GuardDog (`guarddog`):** Optional offline supply-chain malware heuristics for detected `npm`, `PyPI`, and `Go` repositories (`SKIPPED` when unsupported or binary absent).
11. **Selective Scanning, History Management & Reports:** Choose which of the 13 scanners to run before starting an assessment (`NOT_SELECTED` recorded honestly), single/bulk/delete-all history controls with active-job protection and automatic SBOM cleanup, 4-facet Executive Summary, and a transparent **Multi-Domain Probabilistic Risk Model** ([docs/RISK_SCORING_METHODOLOGY.md](docs/RISK_SCORING_METHODOLOGY.md)) with JSON, Markdown, and CycloneDX SBOM exports.

**Scanner Dependency Distribution (No Docker):**
- `zizmor==1.34.0` is installed from PyPI via `requirements.lock.txt` into `.venv`.
- `osv-scanner` (`v2.8.1`), `gitleaks` (`v8.30.1`), `actionlint` (`v1.7.12`), `trivy` (`v0.77.0`), `syft` (`v1.58.0`), `grype` (`v0.124.0`), `opengrep` (`v2.3.0`), `gh` (`v2.108.0`), `cosign` (`v3.1.7`), and optional `scorecard` (`v5.7.0`) are downloaded automatically from official GitHub Releases and verified via SHA-256 by `bootstrap.py` into `data_dir/bin/`.
  > Note on `windows/arm64`: Upstream releases for `trivy v0.77.0`, `grype v0.124.0`, `opengrep v2.3.0`, and `cosign v3.1.7` do not yet publish `windows/arm64` assets; `bootstrap.py` skips them gracefully with an informational note (`gh` is available on `windows/arm64` for provenance verification).
- `malcontent` (`mal`) and `guarddog` are **optional** and not downloaded by `bootstrap.py`. On macOS/Linux you may install `malcontent` via Homebrew (`brew install malcontent`), and `guarddog` can be installed in an isolated Python virtual environment with its `guarddog` executable linked into `data_dir/bin/`. When absent, the application marks them `SKIPPED` cleanly.

## Project Structure
```text
docs/
└── RISK_SCORING_METHODOLOGY.md  # Standards-aligned probabilistic scoring specification
scripts/
└── setup.py                     # One-command cross-platform setup (.venv, lockfile, bootstrap)
src/oss_assess/
├── main.py                      # FastAPI & uvicorn (bound strictly to 127.0.0.1)
├── config.py                    # Cross-platform data/bin paths, timeouts, output/report limits
├── bootstrap.py                 # SHA-256 verified binary installer into data_dir/bin
├── osv_db.py                    # Separate fetch CLI for offline OSV databases (no GITHUB_TOKEN)
├── security.py                  # Strict URL/ref validation, Host/Origin, CSRF, env sanitization
├── subprocess_runner.py         # Safe subprocess.run(shell=False) & data_dir/bin > .venv > PATH lookup
├── collector.py                 # Safe git clone, commit SHA, ecosystem & workflow detection
├── scoring.py                   # Multi-Domain Probabilistic Risk Model (CVSS v3.1 + Noisy-OR)
├── summary.py                   # Deterministic English Executive Summary & 4-facet Key Findings
├── report.py                    # JSON & Markdown report exporters
├── db.py                        # Local SQLite store with safe migrations & bulk history deletion
├── worker.py                    # Non-blocking background queue with selective scanner execution
├── scanners/                    # Modular scanner adapters
├── rules/opengrep/              # Bundled 100% offline YAML SAST rules
└── frontend/
    ├── templates/               # Jinja2 HTML templates (autoescape enabled, zero external CDNs)
    └── static/                  # Local plain CSS & minimal CSP-safe vanilla JS
```

## Prerequisites & Quick Start
**Prerequisites:** Python `>= 3.11` and `git`.

**macOS / Linux:**
```bash
python3 scripts/setup.py
.venv/bin/python -m oss_assess.main
```

**Windows (PowerShell / Command Prompt):**
```powershell
python scripts/setup.py
.venv\Scripts\python.exe -m oss_assess.main
```

Open `http://127.0.0.1:8000` in your browser.

**Setup Options:**
- `--with-scorecard`: also download the optional OpenSSF Scorecard binary (`v5.7.0`).
- `--skip-osv-db`: skip initial offline OSV database seeding during setup.
- `--skip-grype-db`: skip initial offline Grype vulnerability database seeding during setup.
- `--dry-run`: preview planned binary downloads and DB seeding without writing files.
- `--force`: re-download pinned binaries and refresh offline OSV and Grype databases.

To install OpenSSF Scorecard later:
```bash
# macOS / Linux
.venv/bin/python -m oss_assess.bootstrap --with-scorecard
# Windows
.venv\Scripts\python.exe -m oss_assess.bootstrap --with-scorecard
```

> Platform note: Full end-to-end execution has been verified on macOS; Linux and Windows code paths are verified via cross-platform unit tests.

## Updating Offline OSV-Scanner Databases
Initial offline database seeding (`npm` and `crates.io`) runs automatically during `scripts/setup.py` (unless `--skip-osv-db` is passed). To refresh databases manually later (separate fetch phase, without `GITHUB_TOKEN`):
```bash
# macOS / Linux
.venv/bin/python -m oss_assess.osv_db --ecosystems npm,crates.io

# Windows
.venv\Scripts\python.exe -m oss_assess.osv_db --ecosystems npm,crates.io
```
> Verified synthetic seed lockfiles on `osv-scanner 2.8.1`: **`npm`** (`package-lock.json` `lockfileVersion: 3`) and **`crates.io`** (`Cargo.lock` `version = 3`). Other ecosystems (e.g., `PyPI`, `Go`) require manual verification.

## Testing
```bash
# macOS / Linux
.venv/bin/python -m ruff check . && .venv/bin/python -m pytest -q

# Windows (PowerShell)
.venv\Scripts\python.exe -m ruff check . ; .venv\Scripts\python.exe -m pytest -q
```

## Optional Configuration
See `.env.example`. Default application data directories (isolated outside `Desktop`/`Documents`):
- **macOS:** `~/Library/Application Support/oss-security-assessment`
- **Linux:** `$XDG_DATA_HOME/oss-security-assessment` (fallback `~/.local/share/oss-security-assessment`)
- **Windows:** `%LOCALAPPDATA%\oss-security-assessment` (fallback `AppData\Local\oss-security-assessment` under the user's home directory)

Verified scanner binaries are stored in the `bin/` subdirectory inside the data directory. Override the data directory via `OSS_ASSESS_DATA_DIR` and the maximum OSV/Opengrep/Malcontent JSON report size via `OSS_ASSESS_MAX_REPORT_BYTES` (default `32 MiB`).
