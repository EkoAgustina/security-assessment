# AGENTS.md — Local Open Source Security Assessment (Native Web UI)

## 1. Tujuan & Prinsip Utama Proyek
Proyek ini adalah aplikasi web lokal (*on-demand*) agar pengguna cukup menempelkan URL repositori GitHub di browser, lalu aplikasi menjalankan asesmen keamanan (Malware, Backdoor, Supply Chain Attack, kerentanan, dan miskonfigurasi) dan menampilkan hasilnya langsung di antarmuka web.

Prinsip wajib:
- **Rp 0 (tanpa biaya ekstra):** Seluruh *library*, *scanner*, dan layanan harus *open source*, lokal, atau layanan publik gratis. Dilarang menambahkan SDK AI berbayar, API key cloud berbayar, atau SaaS berlangganan.
- **On-demand & tanpa Docker di macOS:** Dirancang berjalan langsung secara *native* di MacBook saat dibuka (bukan *service* 24/7 dan **tanpa dependensi Docker**).
- **Fail-safe & jujur:** Jika sebuah *scanner* gagal, *timeout*, atau biner belum terpasang, tandai statusnya sebagai `ERROR` atau `SKIPPED` di tampilan web dan laporan—**jangan pernah** menganggapnya `CLEAN`/`PASS`.

## 2. Arsitektur & Tumpukan Teknologi (Wajib Patuhi)
- **Bahasa utama:** **Python** saja (jangan gunakan Golang, Rust, atau Node.js untuk aplikasi utama).
- **Backend web:** **FastAPI** + `uvicorn`, memakai pola modular (*adapter/plugin* per *scanner*).
- **Frontend:** **HTML sederhana** yang dirender dari server menggunakan **Jinja2** (`TemplateResponse(request=request, name=..., context=...)`) + **CSS polos** lokal.
  - **Dilarang** menggunakan React, Next.js, Vue, Svelte, Tailwind build step, npm, atau bundler JavaScript apa pun.
  - **Dilarang** memuat CSS/JS/font dari CDN eksternal agar aplikasi tetap berfungsi *offline* dan aman.
  - JavaScript murni (*vanilla JS*) hanya boleh dipakai minimal (misalnya *polling* status progres pemindaian atau filter tabel temuan).
- **Penyimpanan & ekspor:** **SQLite** lokal untuk riwayat asesmen dan status job, dengan tampilan detail langsung di browser serta tombol ekspor laporan **JSON** dan **Markdown**.
- **Eksekusi non-blocking:** Proses pemindaian dijalankan di *background worker* / antrean lokal dengan status `QUEUED` -> `RUNNING` -> `DONE` / `FAILED` dan batas *timeout* per *scanner*, sehingga halaman web tidak macet.
- **Eksekusi *scanner* *native* (tanpa Docker):** Setiap *scanner* dipanggil sebagai biner lokal lewat `subprocess.run(..., shell=False)` dengan *working directory* khusus hasil *clone*, batas `timeout`, batas baca *stdout/stderr*, dan `env` minimal yang sudah dibersihkan dari kredensial host.
- **Pemindaian adaptif:** Setiap *scanner* mendeklarasikan syarat ekosistemnya (misalnya lewati `GuardDog` jika bukan npm/PyPI/Go, lewati `zizmor`/`actionlint` jika tidak ada `.github/workflows`, tandai `SKIPPED` jika biner belum tersedia).
- **Normalisasi tunggal:** Seluruh output *scanner* (JSON/SARIF) dinormalisasi ke satu skema data (ID, scanner, severity, kategori, file/baris, bukti, dan status eksekusi) sebelum masuk ke kalkulator *risk scoring*.

## 3. Cakupan Bertahap (Scope Control)
Bangun proyek secara bertahap. **Hanya kerjakan tahap yang diminta secara eksplisit di sesi saat ini**—jangan membangun seluruh komponen sekaligus.

- **Tahap 1 — MVP Web UI & Asesmen Statis:**
  - Halaman utama HTML sederhana (form URL GitHub, pilihan ref/tag opsional, daftar riwayat asesmen, serta panel status ketersediaan biner *scanner*).
  - Halaman progres & detail hasil (skor risiko, ringkasan status tiap scanner, tabel temuan terfilter, ekspor JSON/Markdown).
  - Modul inti:
    1. Repository Collector
    2. OpenSSF Scorecard
    3. OSV-Scanner (mode `--offline`)
    4. Gitleaks
    5. `zizmor` & `actionlint`
    6. Report Generator & Risk Scoring (SQLite + render HTML)
- **Tahap 2 — Deep Supply Chain & Artifact Verification:**
  7. Malcontent (termasuk mode `diff` antar rilis/tag)
  8. GuardDog (npm, PyPI, Go)
  9. Opengrep (aturan YAML kustom/komunitas, atau aturan internal non-komersial sesuai lisensi)
  10. Syft & Grype (SBOM & CVE dari SBOM)
  11. Trivy (fokus IaC/Dockerfile & `fs --scanners misconfig`; pemindaian *container image* bersifat opsional)
  12. Cosign & GitHub Artifact Attestations (`gh attestation verify`)
- **Tahap 3 — AI Triage & Runtime Sandbox Opsional:**
  13. AI-Assisted Analysis (Ollama lokal *native* di `http://localhost:11434`)
  14. Runtime Monitoring (opsional; alat eBPF seperti Falco/Tetragon memerlukan kernel Linux lewat VM ringan seperti Lima—bukan wajib Docker)

## 4. Aturan Keamanan Wajib (Non-Negotiable)
Aturan berikut berlaku di semua tahap dan tidak boleh dilonggarkan demi membuat *test* lulus:

### A. Keamanan Pemindaian & Eksekusi Native (Tanpa Docker)
1. **Tanpa dependensi Docker:** Dilarang menambahkan `Dockerfile`, `docker-compose`, SDK Docker, atau panggilan `docker run` pada Tahap 1 maupun Tahap 2.
2. **Dilarang mengeksekusi kode target:** Aplikasi dan *scanner* tidak boleh menjalankan `npm install`, `pip install`, `cargo build`, `make`, skrip instalasi dari README, maupun *guided remediation* otomatis pada repo target.
3. **Clone aman tanpa Git hooks:** Semua `git clone` wajib memakai `--config core.hooksPath=/dev/null`, menonaktifkan submodule otomatis, dan dilakukan lewat `subprocess.run(..., shell=False)` dengan daftar argumen eksplisit (pakai pemisah `--` sebelum URL/path). **Dilarang** memakai `shell=True` atau pola `curl | bash`.
4. **Pisahkan fase `fetch` dan fase `scan` + sanitasi `env`:**
   - Hanya pengunduhan repo, panggilan metadata GitHub API, OpenSSF Scorecard, `gh attestation verify`, dan pembaruan database (*advisory*/YARA) yang boleh mengakses internet.
   - Saat memindai kode lokal, gunakan mode *offline* ketat bila didukung—misalnya **`osv-scanner --offline`** (dilarang menggantinya dengan `--offline-vulnerabilities` karena mode itu masih dapat memicu akses jaringan untuk resolusi dependensi transitif). Pastikan proses pembaruan database (`--download-offline-databases`) dipisahkan sebagai langkah *fetch* tersendiri.
   - Kirim `env` minimal yang sudah disanitasi ke setiap proses *scanner* (wajib buang `GITHUB_TOKEN`, API key, token cloud, dan variabel rahasia lain; sisakan hanya variabel dasar seperti `PATH` dan direktori *cache* lokal yang terkontrol).
   - Jangan pernah membaca, menyalin, atau meneruskan akses ke `~/.ssh`, `~/.aws`, `~/.git-credentials`, maupun `.env` pengguna ke proses *scanner*.
5. **Batas direktori, sumber daya & *sandbox* opsional:**
   - Semua hasil *clone* dan berkas kerja sementara wajib berada di dalam folder data khusus aplikasi (terpisah dari `Desktop`/`Documents`), divalidasi dengan `Path.resolve()` agar tetap di dalam batas folder tersebut, dan dibersihkan otomatis setelah pemindaian selesai (atau sesuai kebijakan retensi).
   - Setiap *subprocess* wajib memakai `timeout` eksplisit dan membatasi ukuran *stdout/stderr* yang disimpan/diproses agar output jebakan tidak memicu kehabisan memori.
   - Jangan menjadikan `/usr/bin/sandbox-exec` macOS sebagai pengaman tunggal atau syarat wajib karena Apple menandainya *deprecated*.
6. **Pin & verifikasi versi biner *native*:**
   - Catat versi biner yang dipakai pada hasil laporan (`<scanner> --version`) dan hindari mekanisme *auto-update* diam-diam.
   - Arahkan instalasi hanya ke jalur resmi: formula inti Homebrew resmi (bukan *custom tap* tak dikenal) atau rilis resmi GitHub dengan verifikasi *checksum* SHA-256 dan tanda tangan Cosign/Sigstore bila tersedia. Jangan mengarang versi atau nilai *checksum*.
   - **Pengecualian wajib Trivy:** Hindari rilis biner `v0.69.4` dan *custom tap* lama yang terdampak kompromi rantai pasok **CVE-2026-33634**. Gunakan rilis aman terbaru yang terverifikasi (`v0.77.0` per Desember 2026 atau lebih baru) dari formula inti Homebrew resmi atau rilis resmi GitHub bertanda tangan.
7. **Kebersihan kredensial:**
   - Token GitHub personal bersifat *read-only* publik dan hanya dibaca dari *environment variable* pada proses Collector, OpenSSF Scorecard, serta `gh attestation verify`.
   - Jangan pernah meneruskan token GitHub ke *scanner* lain, menuliskannya di `AGENTS.md`, menampilkannya di halaman HTML/log, atau memasukkannya ke Git.
8. **Penilaian *provenance*:** Absennya tanda tangan Cosign/attestation dinilai sebagai `WARNING` / sinyal risiko tambahan, **bukan** vonis otomatis *malware*.

### B. Keamanan Khusus Aplikasi Web Lokal
9. **Bind khusus localhost:** Server `uvicorn` wajib berjalan hanya pada `127.0.0.1` (jangan pernah `0.0.0.0`).
10. **Validasi ketat URL GitHub (anti-SSRF & injection):**
    - Terima hanya URL HTTPS dengan format `https://github.com/<owner>/<repo>` (opsional akhiran `.git` yang dinormalisasi) dan *ref/tag* opsional berkarakter aman (*allowlist regex*).
    - Tolak protokol lain (`http://`, `file://`, `ssh://`, `git@`), alamat IP, `localhost`, *userinfo* (`user@`), serta karakter kontrol atau argumen yang diawali `-`.
11. **Cegah XSS dari isi repo asing:**
    - Pertahankan *autoescape* Jinja2 aktif; **dilarang** memakai filter `|safe` atau `Markup()` untuk menampilkan nama repo, path file, pesan error, maupun potongan kode temuan.
    - Pada *vanilla JS*, **dilarang** memakai `innerHTML`, `outerHTML`, atau `insertAdjacentHTML` untuk data dari server/repo—selalu gunakan `textContent` dan pembuatan elemen DOM aman.
    - Kirim header keamanan HTTP dasar: `Content-Security-Policy` ketat (tanpa skrip *inline* maupun sumber eksternal), `X-Content-Type-Options: nosniff`, dan `X-Frame-Options: DENY`.
12. **Proteksi CSRF & *DNS rebinding*:** Validasi header `Host` dan `Origin` (hanya `127.0.0.1`/`localhost`) serta gunakan token CSRF sederhana pada semua aksi `POST` (mulai pemindaian, hapus riwayat).
13. **Path traversal:** Pastikan semua akses file untuk pembersihan *clone*, pembacaan laporan, atau ekspor berada di dalam folder data khusus aplikasi (`Path.resolve()`).

## 5. Pembagian Peran Scanner (Hindari Duplikasi)
- **OSV-Scanner:** Kerentanan *lockfile* utama (mode `--offline`).
- **Syft + Grype:** Pembuatan SBOM (SPDX/CycloneDX) dan pencocokan CVE berbasis SBOM.
- **Trivy:** Miskonfigurasi IaC (Dockerfile, Kubernetes, Terraform) melalui `trivy fs --scanners misconfig` (pemindaian *container image* opsional).
- **Gitleaks:** Deteksi kredensial bocor di kode dan riwayat *commit* Git.
- **zizmor & actionlint:** Validasi sintaks dan celah keamanan `.github/workflows`.
- **Malcontent:** Analisis kapabilitas kode/biner (Mach-O, ELF, PE) dan *diff* perilaku antar rilis.
- **GuardDog:** Deteksi indikator paket rantai pasok berbahaya (npm, PyPI, Go).
- **Opengrep:** Pola SAST dan aturan YAML kustom (*eval*, *obfuscation*, akses path sensitif).
- **AI-Assisted Analysis (Tahap 3):** Hanya mengirim ringkasan temuan yang sudah difilter + potongan kode berisiko ke Ollama lokal—**jangan** mengirim seluruh repositori.

## 6. Standar Kode, Testing & Quality Gate
- **Manajemen lingkungan:** Gunakan *virtual environment* Python (`venv` atau `uv`) dengan dependensi terkunci.
- **Unit & integration test (`pytest`):**
  - Uji *parser* JSON/SARIF, normalizer, kalkulator *risk scoring*, dan *endpoint* FastAPI (`TestClient`) menggunakan *mock/fixture* lokal tanpa akses internet.
  - Uji skenario gagal, *timeout*, atau biner tidak ditemukan untuk memastikan status tetap `ERROR`/`SKIPPED` (bukan `CLEAN`).
- **Security invariant tests:** Wajib ada tes otomatis yang memverifikasi:
  - Semua panggilan `git` dan *scanner* memakai `shell=False`, pemisah `--`, `core.hooksPath=/dev/null`, `timeout` eksplisit, dan tidak ada kode/perintah `docker` pada Tahap 1–2.
  - `env` yang dikirim ke *scanner* lokal bersih dari `GITHUB_TOKEN` dan variabel rahasia tiruan lainnya.
  - `osv-scanner` memakai flag `--offline` (bukan `--offline-vulnerabilities` saja).
  - Validator URL menolak URL non-GitHub, `file://`, `http://`, IP, dan payload injeksi argumen.
  - Render HTML melakukan *escaping* terhadap string XSS seperti `<script>alert(1)</script>` yang disisipkan pada nama repo atau temuan *mock*.
- **Dilarang curang agar tes hijau:** Jangan menonaktifkan tes, menghapus *assertion*, menelan *exception* diam-diam, atau melonggarkan aturan keamanan.
- **Konfigurasi rapi:** Sediakan `.env.example` tanpa rahasia; masukkan `.env`, file SQLite, dan folder *cache*/*clone* ke `.gitignore`.
- **Verifikasi sebelum selesai:** Jalankan `pytest` (dan `ruff check .` jika tersedia) sebelum menyatakan pekerjaan selesai.

## 7. Alur Kerja Agent (Antigravity)
- **Rencana sebelum eksekusi:** Untuk perubahan lintas beberapa file, tampilkan rencana ringkas terlebih dahulu sebelum menulis kode.
- **Minta izin eksplisit sebelum:** menjalankan perintah di luar *sandbox*, memasang *tool* di host macOS (Homebrew, `uv`, Ollama, Lima), atau mengunduh biner *scanner*, database *advisory*, maupun bobot model AI berukuran besar.
- **Hemat konteks:** Fokus hanya pada tahap yang diminta.
- **Format laporan akhir tiap sesi:**
  1. Daftar file yang dibuat/diubah.
  2. Cara menjalankan aplikasi web lokal secara singkat (perintah start & URL `http://127.0.0.1:8000`).
  3. Perintah tes yang dijalankan beserta hasilnya.
  4. Daftar biner *scanner* yang diperlukan beserta status/versi lokalnya (atau hal yang belum terverifikasi).
  5. Poin pemeriksaan manual singkat yang perlu ditinjau pengguna pada `/diff`.