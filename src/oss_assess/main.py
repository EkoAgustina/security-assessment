"""Entrypoint FastAPI & uvicorn (bind khusus 127.0.0.1) untuk Tahap 1."""

from __future__ import annotations

import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from oss_assess.config import DEFAULT_BIND_HOST, DEFAULT_BIND_PORT, AppSettings
from oss_assess.db import AssessmentStore
from oss_assess.report import render_json_report, render_markdown_report
from oss_assess.scanners import collect_scanner_availability
from oss_assess.security import (
    SecurityError,
    generate_csrf_token,
    is_allowed_host_header,
    is_allowed_origin_header,
    security_headers,
    validate_github_url,
    verify_csrf_token,
)
from oss_assess.summary import build_executive_summary
from oss_assess.worker import AssessmentWorker

PACKAGE_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = PACKAGE_DIR / "frontend"
TEMPLATES_DIR = FRONTEND_DIR / "templates"
STATIC_DIR = FRONTEND_DIR / "static"
CSRF_COOKIE_NAME = "oss_csrf"
ASSESSMENT_ID_RE = re.compile(r"^[a-f0-9]{32}$")
SEVERITY_ORDER = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}


def _compute_top_osv_packages(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Hitung ringkasan paket terdampak bila temuan OSV-Scanner > 10."""
    osv_findings = [f for f in findings if f.get("scanner") == "osv-scanner"]
    if len(osv_findings) <= 10:
        return []
    buckets: dict[str, dict[str, Any]] = {}
    for item in osv_findings:
        meta = item.get("metadata") or {}
        pkg_name = str(meta.get("package_name") or item.get("evidence") or "unknown")
        sev = str(item.get("severity") or "INFO").upper()
        entry = buckets.get(pkg_name)
        if entry is None:
            buckets[pkg_name] = {
                "package": pkg_name,
                "count": 1,
                "max_severity": sev,
            }
        else:
            entry["count"] += 1
            if SEVERITY_ORDER.get(sev, 9) < SEVERITY_ORDER.get(entry["max_severity"], 9):
                entry["max_severity"] = sev
    ranked = sorted(
        buckets.values(),
        key=lambda row: (SEVERITY_ORDER.get(row["max_severity"], 9), -row["count"], row["package"]),
    )
    return ranked[:10]


def _compute_category_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Hitung jumlah temuan per tombol filter cepat kategori."""
    return {
        "all": len(findings),
        "crit_high": sum(
            1 for f in findings if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
        ),
        "secrets": sum(1 for f in findings if f.get("scanner") == "gitleaks"),
        "ci": sum(1 for f in findings if f.get("scanner") in {"zizmor", "actionlint"}),
        "deps": sum(1 for f in findings if f.get("scanner") == "osv-scanner"),
        "code": sum(1 for f in findings if f.get("scanner") in {"opengrep", "malcontent"}),
    }


def _validate_assessment_id(assessment_id: str) -> str:
    if not ASSESSMENT_ID_RE.fullmatch(assessment_id):
        raise HTTPException(status_code=400, detail="ID asesmen tidak valid.")
    return assessment_id


def _get_or_issue_csrf_token(request: Request) -> tuple[str, bool]:
    existing = request.cookies.get(CSRF_COOKIE_NAME)
    if existing and len(existing) >= 32:
        return existing, False
    return generate_csrf_token(), True


def _set_csrf_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=False,  # Aplikasi lokal berjalan di http://127.0.0.1
        path="/",
    )


def _check_csrf(request: Request, submitted_token: str | None) -> None:
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    header_token = request.headers.get("x-csrf-token")
    candidate = submitted_token or header_token
    if not verify_csrf_token(cookie_token, candidate):
        raise HTTPException(status_code=403, detail="Token CSRF tidak valid atau tidak ada.")


def create_app(settings: AppSettings | None = None) -> FastAPI:
    """Bangun instance FastAPI dengan isolasi settings untuk produksi dan tes."""
    active_settings = settings or AppSettings.from_env()
    active_settings.ensure_dirs()
    store = AssessmentStore(active_settings.db_path)
    worker = AssessmentWorker(active_settings, store)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.autoescape = True

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if active_settings.start_worker:
            worker.start()
        try:
            yield
        finally:
            if active_settings.start_worker:
                worker.stop()

    app = FastAPI(
        title="OSS Security Assessment (Tahap 1)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = active_settings
    app.state.store = store
    app.state.worker = worker
    app.state.templates = templates
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        host_header = request.headers.get("host")
        if not is_allowed_host_header(host_header):
            resp = PlainTextResponse("Host tidak diizinkan.", status_code=403)
            for k, v in security_headers().items():
                resp.headers[k] = v
            return resp

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            referer = request.headers.get("referer")
            if origin is not None and not is_allowed_origin_header(
                origin, host_header, allow_path=False
            ):
                resp = PlainTextResponse("Origin tidak diizinkan.", status_code=403)
                for k, v in security_headers().items():
                    resp.headers[k] = v
                return resp
            if (
                origin is None
                and referer is not None
                and not is_allowed_origin_header(referer, host_header, allow_path=True)
            ):
                resp = PlainTextResponse("Referer tidak diizinkan.", status_code=403)
                for k, v in security_headers().items():
                    resp.headers[k] = v
                return resp

        response = await call_next(request)
        for k, v in security_headers().items():
            response.headers[k] = v
        return response

    def _render_index(
        request: Request,
        *,
        status_code: int = 200,
        error_message: str | None = None,
        repo_url_value: str = "",
        ref_value: str = "",
    ) -> Response:
        csrf_token, is_new = _get_or_issue_csrf_token(request)
        context: dict[str, Any] = {
            "csrf_token": csrf_token,
            "assessments": store.list_assessments(limit=50),
            "scanners": collect_scanner_availability(active_settings),
            "error_message": error_message,
            "repo_url_value": repo_url_value,
            "ref_value": ref_value,
            "github_token_configured": bool(active_settings.github_token),
        }
        response = templates.TemplateResponse(
            request=request,
            name="index.html",
            context=context,
            status_code=status_code,
        )
        if is_new:
            _set_csrf_cookie(response, csrf_token)
        return response

    @app.get("/")
    def home(request: Request) -> Response:
        return _render_index(request)

    @app.post("/assessments")
    def start_assessment(
        request: Request,
        repo_url: str = Form(""),
        ref: str = Form(""),
        csrf_token: str = Form(""),
    ) -> Response:
        _check_csrf(request, csrf_token)
        try:
            parsed_repo = validate_github_url(repo_url, ref or None)
        except SecurityError as exc:
            return _render_index(
                request,
                status_code=400,
                error_message=str(exc),
                repo_url_value=repo_url,
                ref_value=ref,
            )

        assessment_id = store.create_assessment(parsed_repo)
        worker.enqueue(assessment_id, parsed_repo)
        return RedirectResponse(url=f"/assessments/{assessment_id}", status_code=303)

    @app.get("/assessments/{assessment_id}")
    def view_assessment(request: Request, assessment_id: str) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Asesmen tidak ditemukan.")

        csrf_token, is_new = _get_or_issue_csrf_token(request)
        findings = assessment.get("findings", [])
        scanners = sorted({f["scanner"] for f in findings})
        is_done = assessment.get("status") == "DONE"
        top_packages = _compute_top_osv_packages(findings) if is_done else []
        executive_summary = build_executive_summary(assessment) if is_done else None
        category_counts = _compute_category_counts(findings) if is_done else {}
        response = templates.TemplateResponse(
            request=request,
            name="detail.html",
            context={
                "csrf_token": csrf_token,
                "assessment": assessment,
                "finding_scanners": scanners,
                "top_packages": top_packages,
                "executive_summary": executive_summary,
                "category_counts": category_counts,
            },
        )
        if is_new:
            _set_csrf_cookie(response, csrf_token)
        return response

    @app.post("/assessments/{assessment_id}/delete")
    def delete_assessment(
        request: Request,
        assessment_id: str,
        csrf_token: str = Form(""),
    ) -> Response:
        _check_csrf(request, csrf_token)
        safe_id = _validate_assessment_id(assessment_id)
        deleted = store.delete_assessment(safe_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Asesmen tidak ditemukan.")
        return RedirectResponse(url="/", status_code=303)

    @app.get("/api/assessments/{assessment_id}")
    def api_get_assessment(assessment_id: str) -> JSONResponse:
        safe_id = _validate_assessment_id(assessment_id)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Asesmen tidak ditemukan.")
        return JSONResponse(content=assessment)

    @app.get("/assessments/{assessment_id}/export/json")
    def export_json(assessment_id: str) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Asesmen tidak ditemukan.")
        body = render_json_report(assessment)
        filename = f"assessment-{safe_id[:8]}.json"
        return Response(
            content=body,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/assessments/{assessment_id}/export/markdown")
    def export_markdown(assessment_id: str) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Asesmen tidak ditemukan.")
        body = render_markdown_report(assessment)
        filename = f"assessment-{safe_id[:8]}.md"
        return Response(
            content=body,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/api/scanners")
    def api_scanners() -> JSONResponse:
        availability = collect_scanner_availability(active_settings)
        return JSONResponse(content=[item.model_dump() for item in availability])

    return app


def run() -> None:
    """Jalankan server lokal hanya pada 127.0.0.1."""
    settings = AppSettings.from_env()
    app = create_app(settings)
    uvicorn.run(
        app,
        host=DEFAULT_BIND_HOST,
        port=DEFAULT_BIND_PORT,
        reload=False,
    )


if __name__ == "__main__":
    run()
