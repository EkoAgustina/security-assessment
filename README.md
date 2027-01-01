# OSS Security Assessment (Local Native Web UI) — Tahap 1

Aplikasi web lokal (*on-demand*, tanpa Docker, Rp 0) untuk menjalankan asesmen keamanan statis pada repositori GitHub melalui browser di `http://127.0.0.1:8000`.

## Cakupan Tahap 1
1. Repository Collector (`git clone` aman tanpa hooks/submodule)
2. OpenSSF Scorecard (dilewati/SKIPPED bila biner atau `GITHUB_TOKEN` tidak tersedia)
3. OSV-Scanner (`scan source --offline`; pembaruan database dipisah ke langkah *fetch* tersendiri)
4. Gitleaks (mode `--redact` pada repositori lokal)
5. `zizmor` & `actionlint` (adaptif: hanya bila ada `.github/workflows`)
6. Risk Scoring, SQLite lokal, tampilan HTML Jinja2, dan ekspor JSON/Markdown

## Struktur Folder Utama
```text
src/oss_assess/
├── main.py              # FastAPI & uvicorn (bind 127.0.0.1)
├── config.py            # Path data aplikasi, timeout, batas output & laporan
├── osv_db.py            # Helper CLI unduh DB offline OSV (tanpa GITHUB_TOKEN)
├── security.py          # Validasi URL/ref, Host/Origin, CSRF, sanitasi env
├── subprocess_runner.py # Wrapper aman subprocess.run(shell=False)
├── collector.py         # Clone aman, commit SHA, deteksi ekosistem & workflow
├── scoring.py           # Risk scoring terkalibrasi & fail-safe
├── report.py            # Ekspor JSON & Markdown
├── db.py                # SQLite lokal + migrasi kolom aman
├── worker.py            # Antrean lokal non-blocking
├── scanners/            # Adapter scanner Tahap 1
└── frontend/
    ├── templates/       # Template HTML Jinja2 (autoescape aktif)
    └── static/          # CSS polos lokal & vanilla JS minimal
```

## Cara Menjalankan
```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m oss_assess.main
```
Buka `http://127.0.0.1:8000` di browser.

## Pembaruan Database Offline OSV-Scanner
Database offline `osv-scanner` diperbarui secara terpisah (fase *fetch*, tanpa `GITHUB_TOKEN`, memakai `--offline --download-offline-databases --no-resolve`) agar pemindaian kode lokal tetap 100% *offline*:
```bash
.venv/bin/python -m oss_assess.osv_db
# Opsi ekosistem / direktori target (tanpa GITHUB_TOKEN):
.venv/bin/python -m oss_assess.osv_db --ecosystems npm,crates.io --target-dir "/path/ke/osv-db"
```
> Catatan: Seed lockfile sintetis terverifikasi pada `osv-scanner 2.8.1` untuk ekosistem **`npm`** (`package-lock.json` `lockfileVersion: 3`) dan **`crates.io`** (`Cargo.lock` `version = 3`). Seed ekosistem lainnya (mis. `PyPI`, `Go`) masih perlu diverifikasi manual.

## Pengujian
```bash
.venv/bin/ruff check . && .venv/bin/pytest -q
```

## Konfigurasi Opsional
Lihat `.env.example`. Folder data default berada di `~/Library/Application Support/oss-security-assessment` (terpisah dari `Desktop`/`Documents`) dan dapat diubah lewat `OSS_ASSESS_DATA_DIR`. Batas ukuran file laporan JSON OSV dapat diatur lewat `OSS_ASSESS_MAX_REPORT_BYTES` (default 32 MiB).
