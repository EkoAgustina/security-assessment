cat <<'EOF' > AGENTS.md
# AGENTS.md — Local Open Source Security Assessment (Native Web UI)

## 1. Project Purpose & Core Principles
This project is a local, on-demand web application where users paste a public GitHub repository URL into their browser to run security assessments (malware indicators, backdoors, supply-chain attacks, dependency vulnerabilities, secrets, and misconfigurations) and inspect results directly in a native web UI.

Mandatory principles:
- **Zero cost ($0 / Rp 0):** All libraries, scanners, and services must be open source, local, or free public services. Never add paid AI SDKs, paid cloud API keys, or subscription SaaS integrations.
- **Native, on-demand & Docker-free (Cross-OS):** Designed to run natively on macOS, Linux, and Windows on demand (not a 24/7 service and **zero Docker dependency** in Phase 1 and Phase 2).
- **Fail-safe & honest reporting:** If a scanner fails, times out, lacks a binary/prerequisite, or is unselected by the user, mark its status explicitly as `ERROR`, `TIMEOUT`, `SKIPPED`, or `NOT_SELECTED` in both the UI and exports—**never** treat it as `CLEAN`/`PASS`.
- **100% English consistency:** All user-facing UI text, labels, buttons, notifications, API validation errors, worker stages, scanner reasons/titles/descriptions, Opengrep YAML rule messages, Executive Summary narratives, exports (JSON/Markdown), and project documentation MUST be written strictly in clear, professional English. Never introduce Indonesian strings into user-facing output.

## 2. Architecture & Technology Stack (Mandatory)
- **Primary language:** **Python** only (do not introduce Go, Rust, or Node.js for the core application).
- **Web backend:** **FastAPI** + `uvicorn`, structured with modular scanner adapters/plugins.
- **Frontend:** Server-rendered **HTML** via **Jinja2** (`TemplateResponse(request=request, name=..., context=...)`) + plain local **CSS**.
  - **Forbidden:** React, Next.js, Vue, Svelte, Tailwind build steps, npm, or JavaScript bundlers.
  - **Forbidden:** External CDN assets (CSS, JS, fonts) so the app stays offline-capable and CSP-compliant.
  - **Minimalist UI:** Keep the header clean (`OSS Security Assessment` brand link only—do not add phase/environment badges such as `Tahap 1` or `No Docker`).
  - **Vanilla JS only:** Keep `app.js` minimal (live status polling, finding filters, scanner selection helpers, and accessible HTML5 `<dialog>` confirmation modals).
- **Storage & export:** Local **SQLite** for assessment history, selected scanner scopes, and job states, with detail views in the browser and **JSON** + **Markdown** report exports.
- **Non-blocking execution:** Run assessments in a local background worker queue (`QUEUED` -> `RUNNING` -> `DONE` / `FAILED`) with explicit per-scanner timeouts so the web server stays responsive.
- **Native scanner execution (no Docker):** Invoke every scanner binary via `subprocess.run(..., shell=False)` with a dedicated clone working directory, explicit `timeout`, bounded `stdout`/`stderr` capture, and a sanitized minimal `env` stripped of host credentials.
- **Selective & adaptive scanning:**
  - Users can select any subset of scanners before starting a scan (minimum 1 scanner required). Unselected scanners MUST NOT spawn subprocesses and must be recorded as `NOT_SELECTED`, marking assessment coverage as partial.
  - Each scanner declares its ecosystem prerequisites (e.g., skip `zizmor`/`actionlint` if `.github/workflows` is absent, skip `guarddog` if not npm/PyPI/Go, mark `SKIPPED` if the binary is unavailable).
- **Unified normalization:** Normalize all scanner outputs (JSON/SARIF) into a single finding schema (`finding_id`, `scanner`, `severity`, `category`, `title`, `description`, `file_path`, `line_number`, `evidence`, `execution_status`, `metadata`) before risk scoring.
- **Executive Summary standard:** Never use the term `Non-Technical`. Present an **Executive Summary** where every Key Finding includes four structured facets:
  1. `what_found` (concrete counts, top affected packages/rules/files, fix availability)
  2. `significance` (scale, severity distribution, actionable vs. low-signal/placeholder breakdown)
  3. `potential_impact` (context-aware real-world consequences if unaddressed)
  4. `why_it_matters` (actionable rationale before running, integrating, or deploying the repo)
- **Academically defensible Risk Scoring (`docs/RISK_SCORING_METHODOLOGY.md`):**
  - Risk scores MUST follow the documented **Multi-Domain Probabilistic Risk Model** grounded in **FIRST CVSS v3.1/v4.0** (exact CVSS v3.x vector base-score calculation + official qualitative band midpoints), **OWASP Risk Rating Methodology** (per-finding static-analysis likelihood/confidence factor $L_i$), **Noisy-OR diminishing-returns probabilistic aggregation** (Pearl, 1988) across **NIST SP 800-218 (SSDF)** security domains, and **NIST SP 800-30 Rev. 1** qualitative bands + evidence gates.
  - **Every new scanner** added in Phase 2B or Phase 3 MUST register its security domain, impact mapping, and documented confidence factor $L_i$ in both `src/oss_assess/scoring.py` and `docs/RISK_SCORING_METHODOLOGY.md`. Never introduce ad-hoc additive point weights or unverified citations.

## 3. Phased Scope Control
Build incrementally. **Only implement the phase/items explicitly requested in the current session**—do not build unrequested components ahead of schedule.

- **Phase 1 — MVP Web UI & Static Assessment (Completed):**
  1. Repository Collector (safe shallow clone, ecosystem detection, commit SHA, GitHub public metadata)
  2. OpenSSF Scorecard (optional, `FETCH` phase)
  3. OSV-Scanner (`--offline` mode with separate offline DB download step)
  4. Gitleaks (redacted secret detection + placeholder/keymap low-signal classification)
  5. `zizmor` & `actionlint` (`.github/workflows` security & syntax linting)
  6. SQLite storage, HTML UI, JSON/Markdown export, and Cross-OS binary bootstrapper (`bootstrap.py` with SHA-256 verification)
- **Phase 2A & Phase 2 Refactor — SAST, Capability Analysis & Platform Polish (Completed, `v0.2.0`):**
  7. Opengrep (`v2.3.0` cross-OS bootstrap + local YAML rule packs for supply-chain backdoors, obfuscated execution, and credential exfiltration)
  8. Malcontent (`analyze` mode via optional `mal` binary, excluding `.git/` metadata)
  9. Full English UI/logic/docs standardization, minimalist header, selective scanner execution (`NOT_SELECTED`), history management (Bulk Delete + Delete All with `<dialog>` confirmation and active-job protection), Executive Summary, and Academic Probabilistic Risk Scoring (`docs/RISK_SCORING_METHODOLOGY.md`)
- **Phase 2B — Deep Supply Chain & Artifact Verification (Completed, `v0.3.0`):**
  10. Malcontent `diff` mode (behavioral capability diff between two refs/tags)
  11. GuardDog (supply-chain heuristics for npm, PyPI, Go)
  12. Syft & Grype (SBOM generation in SPDX/CycloneDX and SBOM-based CVE matching)
  13. Trivy (IaC/Dockerfile misconfiguration via `trivy fs --scanners misconfig`; container image scanning optional)
  14. Cosign & GitHub Artifact Attestations (`gh attestation verify`)
- **Phase 3 — Policy Governance, Enterprise Exports & Drift Analysis (Completed):**
  15. **Batch 1 (Completed):** Deterministic Policy Gate (`standard`, `strict`, `advisory` compliance profiles), OASIS SARIF 2.1.0 export, and self-contained printable HTML Executive Report
  16. **Batch 2 (Completed):** Assessment Comparison & Historical Drift Analysis across runs (risk/policy/scanner coverage/finding/SBOM drift + JSON/Markdown diff exports)
- **Phase 4 — Optional Local AI Triage & Runtime Sandbox (Future):**
  17. AI-Assisted Triage via local native Ollama (`http://localhost:11434`)—send only filtered findings + targeted snippets, never the full repository
  18. Optional Runtime Monitoring (eBPF tools such as Falco/Tetragon via lightweight Linux VM like Lima—never mandatory Docker)

## 4. Non-Negotiable Security Rules
These rules apply across all phases and MUST NEVER be weakened to make tests pass:

### A. Safe Native Scanning & Execution (No Docker)
1. **No Docker dependency:** Do not add `Dockerfile`, `docker-compose`, Docker SDKs, or `docker run` invocations in Phase 1 or Phase 2.
2. **Never execute target code:** Neither the application nor any scanner may run `npm install`, `pip install`, `cargo build`, `make`, README install scripts, or automated remediation on target repositories.
3. **Safe Git cloning without hooks:** All `git clone` calls MUST pass `--config core.hooksPath=/dev/null`, disable automatic submodules, and use `subprocess.run(..., shell=False)` with explicit argument lists and `--` before URLs/paths. **Never** use `shell=True` or `curl | bash`.
4. **Strict `FETCH` vs. `SCAN` separation & `env` sanitization:**
   - Only repo cloning, GitHub metadata API calls, OpenSSF Scorecard, `gh attestation verify`, and advisory/YARA DB updates may access the network.
   - Local code scanners MUST run in strict offline mode whenever supported—e.g., **`osv-scanner --offline`** (never `--offline-vulnerabilities` alone, which can trigger network dependency resolution). Keep DB updates (`--download-offline-databases`) as an explicit fetch/bootstrap step.
   - Pass a minimal allowlisted `env` to every local scanner (strip `GITHUB_TOKEN`, API keys, cloud tokens, and other host secrets; retain only basic paths and controlled local cache directories).
   - Never read, copy, or expose `~/.ssh`, `~/.aws`, `~/.git-credentials`, or the user's host `.env` to scanner processes.
5. **Directory containment, `.git/` hygiene & resource limits:**
   - All clones and temporary files MUST stay inside the dedicated application data directory (validated via `Path.resolve()`), outside `Desktop`/`Documents`, and be cleaned up automatically after scanning.
   - Filesystem/capability/IaC scanners (such as `malcontent`, `opengrep`, `trivy`) MUST exclude `.git/` metadata so default Git hook samples are never reported as repository findings.
   - Every subprocess MUST enforce an explicit `timeout` and cap captured `stdout`/`stderr` and report file sizes to prevent memory exhaustion.
   - Do not rely on macOS `/usr/bin/sandbox-exec` as a mandatory or sole security boundary (deprecated by Apple).
6. **Pinned & verified native binaries (Cross-OS):**
   - Record exact binary versions (`<scanner> --version`) in assessment reports and avoid silent auto-updates.
   - Install binaries only from official verified sources: pinned official GitHub releases with verified SHA-256 checksums via `bootstrap.py` (macOS/Linux/Windows) or official Homebrew core formulae (never unknown custom taps). Never fabricate versions or checksums.
   - **Mandatory Trivy supply-chain exclusion:** Avoid Trivy `v0.69.4` and legacy custom taps impacted by **CVE-2026-33634**. Use only verified safe releases (`v0.77.0` or newer) from official signed GitHub releases or official Homebrew core.
7. **Credential hygiene:**
   - Public read-only `GITHUB_TOKEN` is read only from environment variables for Collector metadata, OpenSSF Scorecard, and `gh attestation verify`.
   - Never pass `GITHUB_TOKEN` to offline scanners, write secrets into `AGENTS.md`, render them in HTML/logs, or commit them to Git. Always redact detected secret values (`--redact`) and host clone paths in findings and error tails.
8. **Provenance assessment:** Missing Cosign signatures or attestations are recorded as risk signals/warnings, **never** as an automatic malware verdict.

### B. Local Web Application Security
9. **Localhost bind only:** `uvicorn` MUST bind strictly to `127.0.0.1` (never `0.0.0.0`).
10. **Strict GitHub URL & ref validation (anti-SSRF & argument injection):**
    - Accept only `https://github.com/<owner>/<repo>` (optional `.git` suffix normalized) and optional ref/tag matching a strict safe allowlist regex.
    - Reject non-HTTPS schemes (`http://`, `file://`, `ssh://`, `git@`), IP addresses, `localhost`, userinfo (`user@`), control characters, and leading `-` arguments.
11. **Prevent XSS from untrusted repositories:**
    - Keep Jinja2 autoescape enabled; **never** use `|safe` or `Markup()` for repository names, file paths, error messages, or code snippets.
    - In vanilla JS, **never** use `innerHTML`, `outerHTML`, or `insertAdjacentHTML` for server/repo data—always use `textContent` and safe DOM node APIs.
    - Enforce strict HTTP security headers: strict `Content-Security-Policy` (no inline scripts/styles, no external sources), `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
12. **CSRF, DNS rebinding & safe history deletion:**
    - Validate `Host` and `Origin` headers (`127.0.0.1`/`localhost` only) and require valid CSRF tokens on all state-changing `POST` routes (start scan, single delete, bulk delete, delete all).
    - Validate all assessment IDs and redirect query parameters (strict non-negative integers only; never reflect arbitrary query strings into banners).
    - Protect active `QUEUED`/`RUNNING` assessments from deletion during Single Delete, Bulk Delete, and Delete All operations, and require explicit confirmation via an accessible `<dialog>` modal.
13. **Path traversal protection:** Verify all filesystem paths for clone cleanup, report reads, and exports remain within the application data directory (`Path.resolve()`).

## 5. Scanner Role Division (Avoid Duplication)
- **OSV-Scanner:** Primary lockfile/dependency vulnerability scanner (`--offline` mode).
- **Syft + Grype:** SBOM generation (SPDX/CycloneDX) and SBOM-backed CVE correlation.
- **Trivy:** IaC and Dockerfile misconfiguration scanning (`trivy fs --scanners misconfig`; container images optional).
- **Gitleaks:** Redacted secret detection across repository files and Git history (with placeholder and keymap low-signal hints).
- **zizmor & actionlint:** GitHub Actions workflow security audit and syntax validation (`.github/workflows`).
- **Malcontent:** File/binary capability analysis (Mach-O, ELF, PE, scripts) and cross-release behavioral `diff`.
- **GuardDog:** Ecosystem-specific supply-chain malware heuristics (npm, PyPI, Go).
- **Opengrep:** Offline SAST with local curated YAML rules (backdoors, obfuscation, credential exfiltration).
- **AI-Assisted Triage (Phase 4):** Filtered findings + high-risk snippets sent to local Ollama only—never the entire repo.

## 6. Coding Standards, Testing & Quality Gates
- **Environment management:** Use a Python virtual environment (`.venv` / `uv`) with locked dependencies.
- **Unit & integration tests (`pytest`):**
  - Test JSON/SARIF parsers, normalizers, probabilistic risk scoring (including exact CVSS v3.1 calculation, Noisy-OR bounds, and evidence gates), Executive Summary facets, selective scanning (`NOT_SELECTED`), history management (Bulk Delete / Delete All / active-job protection), and FastAPI endpoints (`TestClient`) using local offline mocks/fixtures.
  - Test failure, timeout, and missing-binary scenarios to guarantee `ERROR`/`TIMEOUT`/`SKIPPED` (never `CLEAN`).
- **Security & quality invariant tests:** Maintain automated tests verifying:
  - All `git` and scanner invocations use `shell=False`, `--`, `core.hooksPath=/dev/null`, explicit `timeout`, and zero `docker` usage in Phase 1–2.
  - Local scanner `env` is stripped of `GITHUB_TOKEN` and synthetic secret env vars.
  - `osv-scanner` uses `--offline` (not `--offline-vulnerabilities` alone).
  - URL validator rejects non-GitHub URLs, `file://`, `http://`, IPs, and argument-injection payloads.
  - HTML templates escape XSS payloads (`<script>alert(1)</script>`) in repo names and mock findings.
  - UI templates, reports, and scanner outputs remain 100% English (no Indonesian UI phrases, no `Non-Technical` label, no phase badge in header).
- **No shortcuts to make tests pass:** Never disable tests, remove assertions, swallow exceptions silently, or relax security invariants.
- **Clean configuration:** Provide a secret-free `.env.example`; keep `.env`, SQLite databases, and cache/clone directories in `.gitignore`.
- **Pre-completion verification:** Run `.venv/bin/python -m ruff check . && .venv/bin/python -m pytest -q` before reporting any task complete.

## 7. Agent Workflow (Antigravity)
- **Plan before execution:** For multi-file changes, present a concise plan before editing code.
- **Request explicit permission before:** running commands outside the sandbox, installing host tools (Homebrew, `uv`, Ollama, Lima), or downloading scanner binaries, advisory databases, or large AI model weights.
- **Stay scoped & quota-efficient:** Focus strictly on the requested phase/items and batch verification commands cleanly.
- **Required final report format for every session:**
  1. List of created/modified files.
  2. Short command to start the local web UI and URL (`http://127.0.0.1:8000`).
  3. Test & lint commands executed with exact pass/fail results.
  4. Required scanner binaries with local status/version (or items not yet verified).
  5. Concise manual review checklist for `/diff`.
EOF
