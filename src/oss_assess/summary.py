"""Penyusun ringkasan eksekutif berbahasa Indonesia yang ramah non-teknis.

100% deterministik (tanpa AI/LLM, Rp 0) dari hasil pemindaian yang sudah dideduplikasi.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

LOCAL_PATH_RE = re.compile(r"(?:/Users/|/private/|/var/|/tmp/|[A-Za-z]:\\)[^\s,;\"']+")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_text(value: Any, max_len: int = 80) -> str:
    raw = str(value if value is not None else "")
    cleaned = CONTROL_CHAR_RE.sub(" ", raw)
    cleaned = LOCAL_PATH_RE.sub("[lokasi-lokal]", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _format_package_list(items: list[tuple[str, int]]) -> str:
    parts = [f"{_clean_text(name, 60)} ({count})" for name, count in items[:3]]
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return f"{parts[0]} dan {parts[1]}"
    return f"{parts[0]}, {parts[1]}, dan {parts[2]}"


def build_executive_summary(assessment: dict[str, Any]) -> dict[str, Any]:
    """Bangun ringkasan non-teknis terstruktur untuk UI dan ekspor laporan."""
    owner = _clean_text(assessment.get("owner") or "", 40)
    repo_name = _clean_text(assessment.get("repo_name") or "", 60)
    repo_label = f"{owner}/{repo_name}".strip("/") or "repositori ini"

    findings: list[dict[str, Any]] = list(assessment.get("findings") or [])
    runs: list[dict[str, Any]] = list(assessment.get("scanner_runs") or [])
    sev_counts: dict[str, int] = dict(assessment.get("severity_counts") or {})
    coverage_complete = bool(assessment.get("coverage_complete"))
    risk_level = str(assessment.get("risk_level") or "INCOMPLETE").upper()

    osv_findings = [f for f in findings if f.get("scanner") == "osv-scanner"]
    secret_findings = [f for f in findings if f.get("scanner") == "gitleaks"]
    ci_findings = [f for f in findings if f.get("scanner") in {"zizmor", "actionlint"}]
    sast_findings = [f for f in findings if f.get("scanner") == "opengrep"]
    behavior_findings = [f for f in findings if f.get("scanner") == "malcontent"]
    scorecard_run = next((r for r in runs if r.get("scanner_name") == "scorecard"), None)

    placeholder_secrets = [
        f for f in secret_findings if (f.get("metadata") or {}).get("possible_placeholder") is True
    ]
    low_signal_secrets = [
        f
        for f in secret_findings
        if (f.get("metadata") or {}).get("possible_placeholder") is not True
        and (f.get("metadata") or {}).get("low_signal_hint") is True
    ]
    active_secrets = [
        f
        for f in secret_findings
        if (f.get("metadata") or {}).get("possible_placeholder") is not True
        and (f.get("metadata") or {}).get("low_signal_hint") is not True
    ]

    osv_with_fix = sum(1 for f in osv_findings if (f.get("metadata") or {}).get("fixed_version"))
    osv_pkg_counter: Counter[str] = Counter()
    for f in osv_findings:
        meta = f.get("metadata") or {}
        pkg_name = str(meta.get("package_name") or "").strip() or "komponen tidak bernama"
        osv_pkg_counter[pkg_name] += 1
    top_osv_pkgs = osv_pkg_counter.most_common(3)

    ci_with_fix = sum(1 for f in ci_findings if (f.get("metadata") or {}).get("has_fix"))

    incomplete_runs = [
        _clean_text(r.get("scanner_name") or "pemeriksa", 40)
        for r in runs
        if str(r.get("status") or "").upper() in {"ERROR", "TIMEOUT", "SKIPPED"}
    ]

    critical_count = int(sev_counts.get("CRITICAL", 0))
    high_count = int(sev_counts.get("HIGH", 0))
    has_serious_risk = (
        critical_count > 0 or len(active_secrets) > 0 or risk_level in {"CRITICAL", "HIGH"}
    )

    # Jangan pernah klaim aman/bersih/CLEAN bila tak lengkap atau ada risiko tinggi
    if not coverage_complete and has_serious_risk:
        headline = "Ditemukan hal penting yang perlu segera ditinjau (pemeriksaan belum lengkap)."
        overview = (
            f"Pemeriksaan terhadap {repo_label} menemukan catatan berisiko tinggi yang sebaiknya "
            "ditinjau sebelum proyek ini dipakai di lingkungan nyata. "
            "Selain itu, belum semua pemeriksa selesai berjalan sehingga masih ada bagian yang "
            "perlu dicek secara terpisah."
        )
    elif not coverage_complete and not findings:
        headline = "Hasil belum lengkap — jangan anggap proyek ini bebas masalah."
        overview = (
            f"Pemeriksaan terhadap {repo_label} belum menemukan catatan dari pemeriksa yang "
            "berhasil dijalankan. Namun, beberapa pemeriksaan dilewati atau mengalami kendala, "
            "sehingga hasil ini tidak bisa dijadikan jaminan bahwa proyek sudah bebas risiko."
        )
    elif not coverage_complete:
        headline = "Ada beberapa catatan ringan hingga sedang (pemeriksaan belum lengkap)."
        overview = (
            f"Pemeriksaan awal terhadap {repo_label} menemukan {len(findings)} catatan yang "
            "sebaiknya dibaca oleh pengelola proyek. "
            "Karena sebagian pemeriksa belum berjalan penuh, tinjauan tambahan masih diperlukan."
        )
    elif risk_level == "CRITICAL" or critical_count > 0:
        headline = "Perlu perhatian segera — ada masalah serius pada pemeriksaan."
        overview = (
            f"Pemeriksaan lengkap terhadap {repo_label} mencatat {len(findings)} temuan, "
            f"termasuk {critical_count} catatan sangat serius yang berpotensi membahayakan bila "
            "tidak diperbaiki. Sebaiknya periksa bagian utama di bawah ini sebelum memakai "
            "atau memperbarui proyek."
        )
    elif risk_level == "HIGH" or high_count > 0 or active_secrets:
        headline = "Perlu ditinjau — ditemukan risiko cukup tinggi."
        overview = (
            f"Pemeriksaan lengkap terhadap {repo_label} mencatat {len(findings)} temuan yang "
            "memerlukan perhatian sebelum digunakan secara luas. "
            "Fokuskan pengecekan pada area yang disorot di bawah ini."
        )
    elif findings:
        headline = "Terdapat catatan perbaikan ringan hingga sedang."
        overview = (
            f"Pemeriksaan lengkap terhadap {repo_label} tidak menemukan risiko sangat serius, "
            f"tetapi mencatat {len(findings)} hal yang layak dirapikan. "
            "Langkah perbaikan yang disarankan cukup ringan dan dapat dijadwalkan bertahap."
        )
    else:
        headline = "Tidak ditemukan masalah pada pemeriksaan statis saat ini."
        overview = (
            f"Seluruh pemeriksa yang dijalankan pada {repo_label} selesai tanpa mencatat masalah. "
            "Meskipun begitu, pemeriksaan statis tidak menjalankan aplikasi sehingga tetap "
            "bijak untuk memantau pembaruan dan reputasi proyek secara berkala."
        )

    highlights: list[str] = []
    if osv_findings:
        pkg_text = f" Paket yang paling banyak muncul: {_format_package_list(top_osv_pkgs)}."
        fix_text = (
            f" Sebanyak {osv_with_fix} catatan sudah memiliki versi perbaikan yang tersedia."
            if osv_with_fix > 0
            else " Belum ada informasi versi perbaikan otomatis pada daftar ini."
        )
        highlights.append(
            f"Komponen pihak ketiga: ditemukan {len(osv_findings)} catatan kelemahan yang "
            "diketahui pada pustaka pendukung (ini bukan otomatis tanda program berbahaya / "
            f"malware).{pkg_text}{fix_text}"
        )

    if secret_findings:
        secret_parts = [
            f"{len(active_secrets)} perlu dicek serius / bukan contoh",
            f"{len(placeholder_secrets)} kemungkinan hanya contoh atau placeholder",
        ]
        if low_signal_secrets:
            secret_parts.append(
                f"{len(low_signal_secrets)} kemungkinan bukan rahasia (konfigurasi keymap)"
            )
        detail_text = f"{', '.join(secret_parts[:-1])}, dan {secret_parts[-1]}"
        highlights.append(
            f"Dugaan kunci rahasia: ditemukan {len(secret_findings)} lokasi "
            f"({detail_text}). "
            "Nilai asli tidak pernah disimpan atau ditampilkan."
        )

    if ci_findings:
        fix_ci_text = (
            f" ({ci_with_fix} di antaranya memiliki saran perbaikan)."
            if ci_with_fix > 0
            else "."
        )
        highlights.append(
            f"Pengaturan otomatisasi: ditemukan {len(ci_findings)} catatan untuk memperketat "
            f"alur kerja otomatis repositori{fix_ci_text}"
        )

    if sast_findings:
        high_sast = sum(
            1
            for f in sast_findings
            if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
        )
        highlights.append(
            f"Pola kode mencurigakan: ditemukan {len(sast_findings)} lokasi dari aturan lokal "
            f"({high_sast} berisiko tinggi/kritis) yang perlu dicek apakah perilaku sah atau "
            "potensi backdoor."
        )

    if behavior_findings:
        highlights.append(
            f"Indikasi kapabilitas/perilaku berkas: ditemukan {len(behavior_findings)} sinyal "
            "perilaku berisiko sedang hingga tinggi (indikasi kapabilitas untuk ditinjau, "
            "bukan vonis otomatis program berbahaya / malware)."
        )

    if scorecard_run is not None:
        sc_status = str(scorecard_run.get("status") or "").upper()
        sc_details = scorecard_run.get("details") or {}
        overall = sc_details.get("overall_score")
        if sc_status in {"PASS", "FINDINGS"} and overall is not None:
            highlights.append(
                f"Praktik pemeliharaan proyek: penilaian eksternal memberi skor {overall}/10."
            )
        elif sc_status in {"SKIPPED", "ERROR", "TIMEOUT"}:
            highlights.append(
                "Praktik pemeliharaan proyek: penilaian eksternal belum dijalankan atau dilewati."
            )

    if not highlights:
        highlights.append("Belum ada area berisiko menonjol dari pemeriksa yang selesai berjalan.")

    next_steps: list[str] = []
    if active_secrets:
        next_steps.append(
            "Periksa dugaan kunci rahasia non-contoh terlebih dahulu; jika masih aktif, "
            "segera ganti atau cabut aksesnya."
        )
    serious_code_signals = [
        f
        for f in (*sast_findings, *behavior_findings)
        if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
    ]
    if serious_code_signals and len(next_steps) < 2:
        next_steps.append(
            "Tinjau baris kode atau berkas yang ditandai berpola/berperilaku berisiko "
            "sebelum menjalankan proyek ini."
        )
    if osv_findings and osv_with_fix > 0 and len(next_steps) < 2:
        top_names = ", ".join(_clean_text(name, 40) for name, _ in top_osv_pkgs[:3])
        next_steps.append(
            f"Perbarui komponen pihak ketiga yang sudah punya versi perbaikan (mulai dari "
            f"{top_names})."
        )
    elif osv_findings and len(next_steps) < 2:
        next_steps.append(
            "Tinjau apakah komponen pihak ketiga yang bermasalah benar-benar dipakai saat "
            "aplikasi berjalan, lalu pantau rilis perbaikan dari pengembangnya."
        )
    if ci_findings and len(next_steps) < 2:
        next_steps.append(
            "Tinjau saran perbaikan pada pengaturan otomatisasi repositori agar proses rilis "
            "lebih sulit disalahgunakan."
        )
    if incomplete_runs and len(next_steps) < 2:
        next_steps.append(
            "Lengkapi pemeriksaan yang dilewati atau gagal sebelum mengambil keputusan akhir."
        )
    if not next_steps:
        next_steps.append(
            "Ulangi pemeriksaan secara berkala setiap kali ada pembaruan besar pada proyek ini."
        )

    limitations: list[str] = [
        "Pemeriksaan ini bersifat statis (tidak menjalankan kode proyek), sehingga tidak dapat "
        "menjamin 100% bebas dari program berbahaya (malware) yang tersembunyi saat dijalankan."
    ]
    if incomplete_runs:
        limitations.append(
            "Beberapa pemeriksa belum selesai atau dilewati sehingga cakupan belum penuh: "
            + ", ".join(incomplete_runs)
            + "."
        )

    return {
        "headline": headline,
        "overview": overview,
        "highlights": highlights,
        "next_steps": next_steps[:2],
        "limitations": limitations,
    }
