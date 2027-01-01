# OSS Security Assessment (Local Native Web UI) — Tahap 1

Aplikasi web lokal (*on-demand*, lintas OS macOS / Linux / Windows, tanpa Docker, tanpa Homebrew, Rp 0) untuk menjalankan asesmen keamanan statis pada repositori GitHub melalui browser di `http://127.0.0.1:8000`.

## Cakupan Tahap 1
1. Repository Collector (`git clone` aman tanpa hooks/submodule)
2. OpenSSF Scorecard (opsional via `--with-scorecard`; dilewati/SKIPPED bila biner atau `GITHUB_TOKEN` tidak tersedia)
3. OSV-Scanner (`scan source --offline`; pembaruan database dipisah ke langkah *fetch* tersendiri)
4. Gitleaks (mode `--redact` pada repositori lokal)
5. `zizmor` & `actionlint` (adaptif: hanya bila ada `.github/workflows`)
6. Risk Scoring, SQLite lokal, tampilan HTML Jinja2, dan ekspor JSON/Markdown

**Pembagian dependensi scanner (tanpa Homebrew & tanpa Docker):**
- `zizmor==1.34.0` dipasang melalui PyPI lewat `requirements.lock.txt` ke dalam `.venv`.
- `osv-scanner` (`v2.8.1`), `gitleaks` (`v8.30.1`), `actionlint` (`v1.7.12`), serta opsional `scorecard` (`v5.7.0`) diunduh otomatis dari GitHub Releases resmi dan diverifikasi checksum SHA-256 oleh `bootstrap.py` ke `data_dir/bin/`.

## Struktur Folder Utama
```text
scripts/
└── setup.py                 # Setup 1 perintah lintas OS (.venv, lockfile, bootstrap biner & osv-db)
src/oss_assess/
├── main.py                  # FastAPI & uvicorn (bind 127.0.0.1)
├── config.py                # Path data/bin lintas OS, timeout, batas output & laporan
├── bootstrap.py             # Unduh & verifikasi SHA-256 biner scanner ke data_dir/bin
├── osv_db.py                # Helper CLI unduh DB offline OSV (tanpa GITHUB_TOKEN)
├── security.py              # Validasi URL/ref, Host/Origin, CSRF, sanitasi env lintas OS
├── subprocess_runner.py     # Wrapper subprocess.run(shell=False) & prioritas data_dir/bin > .venv > PATH
├── collector.py             # Clone aman, commit SHA, deteksi ekosistem & workflow
├── scoring.py               # Risk scoring terkalibrasi & fail-safe
├── report.py                # Ekspor JSON & Markdown
├── db.py                    # SQLite lokal + migrasi kolom aman
├── worker.py                # Antrean lokal non-blocking
├── scanners/                # Adapter scanner Tahap 1
└── frontend/
    ├── templates/           # Template HTML Jinja2 (autoescape aktif)
    └── static/              # CSS polos lokal & vanilla JS minimal
```

## Prasyarat & Cara Menjalankan
**Prasyarat minimal:** Python `>= 3.11` dan `git` (untuk melakukan `git clone` repositori target).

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

Lalu buka `http://127.0.0.1:8000` di browser.

**Opsi setup yang tersedia:**
- `--with-scorecard`: ikut mengunduh biner opsional OpenSSF Scorecard (`v5.7.0`).
- `--skip-osv-db`: lewati seed database offline OSV-Scanner saat setup awal.
- `--dry-run`: lihat rencana instalasi biner & database tanpa mengunduh atau menulis file.
- `--force`: unduh ulang biner scanner dan database offline OSV meski sudah terpasang.

Untuk menambahkan OpenSSF Scorecard belakangan:
```bash
# macOS / Linux
.venv/bin/python -m oss_assess.bootstrap --with-scorecard
# Windows
.venv\Scripts\python.exe -m oss_assess.bootstrap --with-scorecard
```

> Catatan dukungan OS: Eksekusi penuh (*end-to-end*) baru diuji langsung di macOS, sedangkan jalur Linux dan Windows saat ini diverifikasi melalui unit test lintas OS.

## Pembaruan Database Offline OSV-Scanner
Seed awal database offline (`npm` dan `crates.io`) sudah ikut dijalankan otomatis oleh `scripts/setup.py` (kecuali bila memakai `--skip-osv-db`). Untuk pembaruan manual berikutnya (fase *fetch* terpisah, tanpa `GITHUB_TOKEN`, memakai `--offline --download-offline-databases --no-resolve`) agar pemindaian kode lokal tetap 100% *offline*:
```bash
# macOS / Linux
.venv/bin/python -m oss_assess.osv_db
.venv/bin/python -m oss_assess.osv_db --ecosystems npm,crates.io --target-dir "/path/ke/osv-db"

# Windows
.venv\Scripts\python.exe -m oss_assess.osv_db --ecosystems npm,crates.io
```
> Catatan: Seed lockfile sintetis terverifikasi pada `osv-scanner 2.8.1` untuk ekosistem **`npm`** (`package-lock.json` `lockfileVersion: 3`) dan **`crates.io`** (`Cargo.lock` `version = 3`). Seed ekosistem lainnya (mis. `PyPI`, `Go`) masih perlu diverifikasi manual.

## Pengujian
```bash
# macOS / Linux
.venv/bin/python -m ruff check . && .venv/bin/python -m pytest -q

# Windows (PowerShell)
.venv\Scripts\python.exe -m ruff check . ; .venv\Scripts\python.exe -m pytest -q
```

## Konfigurasi Opsional
Lihat `.env.example`. Lokasi folder data default (terpisah dari `Desktop`/`Documents`) mengikuti konvensi tiap OS:
- **macOS:** `~/Library/Application Support/oss-security-assessment`
- **Linux:** `$XDG_DATA_HOME/oss-security-assessment` (fallback `~/.local/share/oss-security-assessment`)
- **Windows:** `%LOCALAPPDATA%\oss-security-assessment` (fallback `AppData\Local\oss-security-assessment` di folder home pengguna)

Biner scanner hasil verifikasi SHA-256 disimpan di subdirektori `bin/` di dalam folder data tersebut. Folder data dapat diubah lewat `OSS_ASSESS_DATA_DIR`, dan batas ukuran file laporan JSON OSV dapat diatur lewat `OSS_ASSESS_MAX_REPORT_BYTES` (default 32 MiB).
