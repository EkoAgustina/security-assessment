# OSS Security Assessment (Local Native Web UI)

A local, on-demand, cross-platform (macOS / Linux / Windows) web application for running static security, SAST, and capability assessments on public GitHub repositories via `http://127.0.0.1:8000`.

## Contextual security review

Choose an intended use and the Git history depth before starting a scan. The default snapshot requests one commit. Recent requests depth 100. Full follows the selected branch. Provide a base ref for upgrade comparisons. For release binaries, select a tag and exact artifact filename.

The **Adoption review** panel is experimental. Look at evidence gaps and unresolved groups before using the priority index. The existing policy remains active. Neither a low score nor a successful scanner run certifies runtime safety. See [implementation, coverage matrix and validation](docs/IMPLEMENTATION_PROGRESS.md) for configuration, benchmarks, review expiry, limitations and rollback.

To try the changes with separate SQLite history on macOS or Linux, run the application with OSS_ASSESS_PREVIEW=1. For fully separate scanner and cache directories, choose a new OSS_ASSESS_DATA_DIR. Back up existing data before opening the main database.

## Local patch review (opt in)

Set `OSS_ASSESS_REMEDIATION=1` on a supported POSIX host, then select
**Keep a private snapshot** for a new assessment. See the
[offline trust setup and review guide](docs/AUTOMATED_SECURITY_REMEDIATION.md)
before planning fixes. Critical and High items without a safe transformation
remain visible as **SKIPPED** with manual next steps. Review and paired
static validation are required before local output. The app never pushes
changes to assessed projects. Remote enrichment is disabled on retained scans.

## Capabilities
1. **Repository Collector:** Safe `git clone` with `core.hooksPath=/dev/null`, submodules disabled, and sanitized environment.
2. **OpenSSF Scorecard & Release Provenance (`gh` / `cosign`):** Optional `FETCH`-phase supply-chain governance checks and GitHub Artifact Attestation / Cosign signature verification for the requested release tag or latest release when no ref is supplied (missing provenance is recorded as a `LOW` supply-chain warning, never an automatic malware verdict).
3. **OSV-Scanner:** Strict offline dependency advisory scanning (`scan source --offline`); database updates run as a separate fetch step.
4. **Syft (`v1.58.0`) & Grype (`v0.124.0`):** Offline CycloneDX SBOM generation (downloadable via `/assessments/{id}/export/sbom`) and SBOM-backed vulnerability matching against a local offline Grype database (with cross-scanner CVE deduplication against OSV-Scanner).
5. **Trivy (`v0.77.0`):** Adaptive offline IaC & container misconfiguration scanning (`trivy fs --scanners misconfig --offline-scan`) for Dockerfiles, Compose files, Terraform, Helm, and Kubernetes manifests (explicitly blocks CVE-2026-33634 impacted `v0.69.4`).
6. **Gitleaks:** Redacted secret and credential leak detection across the selected Git history.
7. **`zizmor` & `actionlint`:** Adaptive GitHub Actions workflow security and syntax linting (runs when `.github/workflows` exists).
8. **Opengrep SAST (`v2.3.0`):** 100% offline SAST using local bundled YAML rules (`src/oss_assess/rules/opengrep/`) covering supply-chain backdoors, obfuscated execution, and credential exfiltration.
9. **Malcontent (`mal`) & Malcontent Behavioral Diff (`malcontent-diff`):** Optional offline file capability analysis plus release-over-release behavioral capability diff when an optional **Base Ref / Tag** is provided (macOS/Linux via Homebrew; automatically marked `SKIPPED` when not installed or on Windows).
10. **GuardDog (`guarddog`):** Optional offline supply-chain malware heuristics for detected `npm`, `PyPI`, and `Go` repositories (`SKIPPED` when unsupported or binary absent).
11. **Selective Scanning, Policy Gate, Drift Comparison & Enterprise Reports:** Choose which of the 13 scanners to run before starting an assessment (`NOT_SELECTED` recorded honestly), evaluate results against deterministic **Policy Gate** compliance profiles (`standard`, `strict`, `advisory`) without altering the risk score, compare any two completed assessments for **Historical Drift** (risk score, Policy Gate transitions, scanner coverage mismatches, introduced/resolved/persistent findings, and CycloneDX SBOM component/license drift), manage history (single/bulk/delete-all with active-job protection and automatic SBOM cleanup), review the 4-facet Executive Summary and **legacy multi-domain risk index** ([docs/RISK_SCORING_METHODOLOGY.md](docs/RISK_SCORING_METHODOLOGY.md)), and export reports as **OASIS SARIF 2.1.0**, **Self-Contained Printable HTML**, **JSON**, **Markdown**, and **CycloneDX SBOM**.

**Scanner Dependency Distribution:**
- `zizmor==1.34.0` is installed from PyPI via `requirements.lock.txt` into `.venv`.
- `osv-scanner` (`v2.8.1`), `gitleaks` (`v8.30.1`), `actionlint` (`v1.7.12`), `trivy` (`v0.77.0`), `syft` (`v1.58.0`), `grype` (`v0.124.0`), `opengrep` (`v2.3.0`), `gh` (`v2.108.0`), `cosign` (`v3.1.7`), and optional `scorecard` (`v5.7.0`) are downloaded automatically from official GitHub Releases and verified via SHA-256 by `bootstrap.py` into `data_dir/bin/`.
  > Note on `windows/arm64`: Upstream releases for `trivy v0.77.0`, `grype v0.124.0`, `opengrep v2.3.0`, and `cosign v3.1.7` do not yet publish `windows/arm64` assets; `bootstrap.py` skips them gracefully with an informational note (`gh` is available on `windows/arm64` for provenance verification).
- `malcontent` (`mal`) and `guarddog` are **optional** and not downloaded by `bootstrap.py`. On macOS/Linux you may install `malcontent` via Homebrew (`brew install malcontent`), and `guarddog` can be installed in an isolated Python virtual environment with its `guarddog` executable linked into `data_dir/bin/`. When absent, the application marks them `SKIPPED` cleanly.

## Project Structure
```text
.
├── .env.example                     # Secret-free sample environment configuration
├── .gitignore                       # Ignores .venv, caches, SQLite DBs, and local runtime artifacts
├── AGENTS.md                        # Project architecture, phased scope, and security rules
├── LICENSE                          # MIT License
├── README.md                        # Project overview, setup, policy gate, and usage guide
├── pyproject.toml                   # Python package metadata, dependencies, and Ruff/pytest config
├── requirements.lock.txt            # Locked Python dependencies (including zizmor==1.34.0)
├── docs/
│   └── RISK_SCORING_METHODOLOGY.md  # Standards-aligned probabilistic risk scoring specification
├── scripts/
│   └── setup.py                     # One-command cross-platform setup (.venv, lockfile, bootstrap)
├── src/oss_assess/
│   ├── __init__.py                  # Package version and metadata
│   ├── main.py                      # FastAPI & uvicorn entrypoint (strictly bound to 127.0.0.1)
│   ├── config.py                    # Cross-platform data/bin/SBOM paths, timeouts, and policy defaults
│   ├── models.py                    # Shared Pydantic schemas for repos, findings, runs, and scores
│   ├── bootstrap.py                 # SHA-256 verified binary installer and offline DB seeder
│   ├── bootstrap_catalog.py         # Pinned official GitHub Release catalog and SHA-256 checksums
│   ├── osv_db.py                    # Separate fetch CLI for offline OSV DBs (npm, crates.io, PyPI, Go)
│   ├── security.py                  # Strict URL/ref validation, Host/Origin, CSRF, env sanitization
│   ├── subprocess_runner.py         # Safe subprocess.run(shell=False) & data_dir/bin > .venv > PATH
│   ├── collector.py                 # Safe git clone (no hooks/submodules), commit SHA & repo profiling
│   ├── scoring.py                   # legacy multi-domain risk index (CVSS v3.1 + Noisy-OR)
│   ├── policy.py                    # Deterministic Policy Gate evaluator (standard / strict / advisory)
│   ├── compare.py                   # Deterministic Base vs. Target drift & CycloneDX SBOM diff engine
│   ├── summary.py                   # Deterministic English Executive Summary & 4-facet Key Findings
│   ├── report.py                    # JSON, Markdown, SARIF 2.1.0, HTML, and comparison diff exporters
│   ├── db.py                        # Local SQLite store with safe migrations & bulk history deletion
│   ├── worker.py                    # Non-blocking background queue with selective scanner execution
│   ├── scanners/                    # Base contract, registry & 13 modular adapters (scorecard, provenance,
│   │                                # osv_scanner, syft, grype, gitleaks, zizmor, actionlint, trivy,
│   │                                # opengrep, malcontent, malcontent_diff, guarddog)
│   ├── rules/opengrep/              # 3 bundled offline YAML SAST rules (backdoors, obfuscation, exfil)
│   └── frontend/
│       ├── templates/               # Jinja2 HTML views (base, index, detail, compare, export_report)
│       └── static/                  # Local plain CSS (style.css) & CSP-safe vanilla JS (app.js)
└── tests/
    ├── conftest.py                  # Shared offline pytest fixtures and isolated TestClient setup
    ├── fixtures/                    # Offline scanner JSON samples (osv_scanner, gitleaks, scorecard,
    │                                # zizmor, actionlint)
    ├── test_bootstrap.py            # Cross-OS bootstrapper, SHA-256, archive safety & setup.py tests
    ├── test_collector_and_worker.py # Collector, OSV DB seeding, selective worker & dual-clone tests
    ├── test_compare.py              # Risk/policy/coverage/finding/SBOM drift & diff export tests
    ├── test_parsers_and_scoring.py  # Scanner JSON/SARIF parsers, CVSS v3.1 & Noisy-OR scoring tests
    ├── test_policy_and_exports.py   # Policy Gate profiles, SARIF 2.1.0 & standalone HTML report tests
    ├── test_security_invariants.py  # Static/AST invariants (shell=False, no Docker, no XSS/CDN, offline)
    ├── test_summary.py              # 4-facet Executive Summary narrative and edge-case tests
    └── test_web_and_api.py          # FastAPI route, CSRF/Host/Origin, XSS, history & compare API tests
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
Initial offline database seeding (`npm`, `crates.io`, `PyPI`, and `Go`) runs automatically during `scripts/setup.py` (unless `--skip-osv-db` is passed). To refresh databases manually later (separate fetch phase, without `GITHUB_TOKEN`):
```bash
# macOS / Linux
.venv/bin/python -m oss_assess.osv_db --ecosystems npm,crates.io,PyPI,Go

# Windows
.venv\Scripts\python.exe -m oss_assess.osv_db --ecosystems npm,crates.io,PyPI,Go
```
> Built-in synthetic seed lockfiles for `osv-scanner 2.8.1`: **`npm`** (`package-lock.json` `lockfileVersion: 3`), **`crates.io`** (`Cargo.lock` `version = 3`), **`PyPI`** (`requirements.txt`), and **`Go`** (`go.mod` with a `require` entry).

## Testing
```bash
# macOS / Linux
.venv/bin/python -m ruff check . && .venv/bin/python -m pytest -q

# Windows (PowerShell)
.venv\Scripts\python.exe -m ruff check . ; .venv\Scripts\python.exe -m pytest -q
```

## Policy Gate & Report Exports
Every completed assessment is evaluated deterministically against a built-in compliance profile (without altering its academic risk score):
- **`standard` (default):** Fails on any `CRITICAL` finding, actionable exposed secret, or `CRITICAL` `malcontent-diff` behavioral escalation; warns on incomplete scanner coverage, `HIGH` findings, `HIGH` `malcontent-diff` escalations, or strong-copyleft SBOM licenses (`GPL`, `AGPL`, `SSPL`, `EUPL`).
- **`strict` (Strict / Production):** Fails on incomplete scanner coverage, any `CRITICAL`/`HIGH` finding, actionable secrets, `HIGH`/`CRITICAL` `malcontent-diff` escalations, or copyleft/`LGPL` SBOM licenses; warns on `MEDIUM` findings or missing release provenance.
- **`advisory` (Advisory / Research):** Downgrades all blocking conditions to `WARN` for exploratory triage while preserving the fail-safe invariant (incomplete coverage or critical/high/secret findings never evaluate to `PASS`).

Switch profiles in the UI via `?policy=standard|strict|advisory` or configure the default with `OSS_ASSESS_DEFAULT_POLICY`.

Available download endpoints for any completed assessment:
- **OASIS SARIF 2.1.0:** `GET /assessments/{id}/export/sarif` (`application/sarif+json`)
- **Self-Contained Printable HTML Executive Report:** `GET /assessments/{id}/export/html?policy=standard` (zero `<script>` tags, zero external CDNs, print-to-PDF ready)
- **JSON / Markdown / CycloneDX SBOM:** `/export/json`, `/export/markdown`, `/export/sbom`

## Assessment Comparison & Historical Drift
Select any two completed (`DONE`) assessments from the **Assessment History** table on the dashboard and click **Compare Selected** (older run defaults to `Base`, newer run to `Target`, with one-click swap and Policy Gate profile switching).

Comparison & drift endpoints:
- **Interactive Drift View:** `GET /compare?base=<base_id>&target=<target_id>&policy=standard`
- **Comparison JSON API:** `GET /api/compare?base=<base_id>&target=<target_id>&policy=standard`
- **Export Diff JSON / Markdown:** `GET /compare/export/json?...` and `GET /compare/export/markdown?...`

If scanner coverage differs between Base and Target (for example, a scanner failed, timed out, or was unselected on one side), the comparison displays an explicit **Coverage Mismatch Warning** and flags affected findings as `Coverage Changed` so missing coverage is never mistaken for a fix.

## Optional Configuration
See `.env.example`. Default application data directories (isolated outside `Desktop`/`Documents`):
- **macOS:** `~/Library/Application Support/oss-security-assessment`
- **Linux:** `$XDG_DATA_HOME/oss-security-assessment` (fallback `~/.local/share/oss-security-assessment`)
- **Windows:** `%LOCALAPPDATA%\oss-security-assessment` (fallback `AppData\Local\oss-security-assessment` under the user's home directory)

Verified scanner binaries are stored in the `bin/` subdirectory inside the data directory. Override the data directory via `OSS_ASSESS_DATA_DIR`, the default Policy Gate profile via `OSS_ASSESS_DEFAULT_POLICY` (`standard`, `strict`, or `advisory`), and the maximum JSON report size via `OSS_ASSESS_MAX_REPORT_BYTES` (default `32 MiB`).

## License

[MIT LICENSE](LICENSE)
