"""FastAPI & uvicorn entrypoint (localhost-only bind on 127.0.0.1)."""

from __future__ import annotations

import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

import uvicorn
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from oss_assess.compare import compare_assessments
from oss_assess.config import DEFAULT_BIND_HOST, DEFAULT_BIND_PORT, AppSettings
from oss_assess.db import AssessmentStore
from oss_assess.policy import (
    POLICY_PROFILES,
    PROFILE_LABELS,
    evaluate_policy,
    normalize_policy_profile,
)
from oss_assess.report import (
    public_record,
    render_comparison_json,
    render_comparison_markdown,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_sarif_report,
)
from oss_assess.scanners import build_stage1_scanners, collect_scanner_availability
from oss_assess.security import (
    SecurityError,
    ensure_within_base,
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
    """Summarize top affected packages when OSV-Scanner reports more than 10 findings."""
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
    """Compute finding counts for quick category filter chips."""
    return {
        "all": len(findings),
        "crit_high": sum(
            1 for f in findings if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
        ),
        "secrets": sum(1 for f in findings if f.get("scanner") == "gitleaks"),
        "ci": sum(1 for f in findings if f.get("scanner") in {"zizmor", "actionlint"}),
        "deps": sum(1 for f in findings if f.get("scanner") in {"osv-scanner", "grype"}),
        "iac": sum(
            1
            for f in findings
            if f.get("scanner") == "trivy" or f.get("category") == "iac-misconfiguration"
        ),
        "code": sum(
            1
            for f in findings
            if f.get("scanner") in {"opengrep", "malcontent", "malcontent-diff", "guarddog"}
        ),
    }


def _parse_nonneg_int(raw: str | None) -> int | None:
    if raw is None:
        return None
    stripped = raw.strip()
    if not stripped or not (stripped.isascii() and stripped.isdigit()):
        return None
    value = int(stripped)
    return value if value >= 0 else None


def _build_history_notice(deleted_raw: str | None, skipped_raw: str | None) -> str | None:
    deleted = _parse_nonneg_int(deleted_raw)
    skipped = _parse_nonneg_int(skipped_raw)
    if deleted is None and skipped is None:
        return None
    d = deleted or 0
    s = skipped or 0
    if d > 0 and s > 0:
        return f"Deleted {d} assessment(s); {s} active assessment(s) skipped."
    if d > 0:
        return f"Deleted {d} assessment(s)."
    if s > 0:
        return f"No assessments deleted; {s} active assessment(s) skipped."
    return None


def _validate_assessment_id(assessment_id: str) -> str:
    if not ASSESSMENT_ID_RE.fullmatch(assessment_id):
        raise HTTPException(status_code=400, detail="Invalid assessment ID.")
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
        secure=False,  # Local application runs on http://127.0.0.1
        path="/",
    )


def _check_csrf(request: Request, submitted_token: str | None) -> None:
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    header_token = request.headers.get("x-csrf-token")
    candidate = submitted_token or header_token
    if not verify_csrf_token(cookie_token, candidate):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")


def create_app(settings: AppSettings | None = None) -> FastAPI:
    """Create a FastAPI instance with isolated settings for runtime and testing."""
    active_settings = settings or AppSettings.from_env()
    active_settings.ensure_dirs()
    if active_settings.remediation:
        import logging
        from dataclasses import replace

        from oss_assess.remediation.workspace import Unsafe, Vault

        try:
            Vault(active_settings)
        except (Unsafe, OSError):
            logging.getLogger(__name__).warning(
                "Remediation disabled. Use a private POSIX data directory outside Git."
            )
            active_settings = replace(active_settings, remediation=False)
    store = AssessmentStore(active_settings.db_path, sboms_dir=active_settings.sboms_dir)
    worker = AssessmentWorker(active_settings, store)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.autoescape = True
    templates.env.globals["remediation_enabled"] = active_settings.remediation
    registered_scanner_names = [adapter.name for adapter in build_stage1_scanners()]
    registered_scanner_set = set(registered_scanner_names)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if active_settings.start_worker:
            if active_settings.remediation:
                from oss_assess.remediation.workspace import Vault

                Vault(active_settings).recover()
            worker.start()
        try:
            yield
        finally:
            if active_settings.start_worker:
                worker.stop()

    app = FastAPI(
        title="OSS Security Assessment",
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

    if active_settings.remediation:
        from oss_assess.remediation.routes import register

        register(app, active_settings, store, _check_csrf)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        host_header = request.headers.get("host")
        if not is_allowed_host_header(host_header):
            resp = PlainTextResponse("Host not allowed.", status_code=403)
            for k, v in security_headers().items():
                resp.headers[k] = v
            return resp

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            referer = request.headers.get("referer")
            if origin is not None and not is_allowed_origin_header(
                origin, host_header, allow_path=False
            ):
                resp = PlainTextResponse("Origin not allowed.", status_code=403)
                for k, v in security_headers().items():
                    resp.headers[k] = v
                return resp
            if (
                origin is None
                and referer is not None
                and not is_allowed_origin_header(referer, host_header, allow_path=True)
            ):
                resp = PlainTextResponse("Referer not allowed.", status_code=403)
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
        notice_message: str | None = None,
        repo_url_value: str = "",
        ref_value: str = "",
        base_ref_value: str = "",
        selected_scanners_value: list[str] | None = None,
    ) -> Response:
        csrf_token, is_new = _get_or_issue_csrf_token(request)
        availability = collect_scanner_availability(active_settings)
        if selected_scanners_value is not None:
            checked_scanners = set(selected_scanners_value)
        else:
            ready_names = [item.name for item in availability if item.ready]
            checked_scanners = set(ready_names or [item.name for item in availability])

        assessments = store.list_assessments(limit=50)
        deletable_count = sum(
            1 for item in assessments if item.get("status") not in {"QUEUED", "RUNNING"}
        )

        context: dict[str, Any] = {
            "csrf_token": csrf_token,
            "assessments": assessments,
            "deletable_count": deletable_count,
            "scanners": availability,
            "checked_scanners": checked_scanners,
            "error_message": error_message,
            "notice_message": notice_message,
            "repo_url_value": repo_url_value,
            "ref_value": ref_value,
            "base_ref_value": base_ref_value,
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
    def home(
        request: Request,
        deleted: str | None = None,
        skipped: str | None = None,
    ) -> Response:
        notice_message = _build_history_notice(deleted, skipped)
        return _render_index(request, notice_message=notice_message)

    @app.post("/assessments")
    def start_assessment(
        request: Request,
        repo_url: Annotated[str, Form()] = "",
        retain_snapshot: Annotated[str, Form()] = "",
        ref: Annotated[str, Form()] = "",
        base_ref: Annotated[str, Form()] = "",
        usage: Annotated[str, Form()] = "unspecified",
        history: Annotated[str, Form()] = "snapshot",
        artifact: Annotated[str, Form()] = "",
        target_platform: Annotated[str, Form()] = "",
        target_arch: Annotated[str, Form()] = "",
        target_format: Annotated[str, Form()] = "",
        csrf_token: Annotated[str, Form()] = "",
        scanners: Annotated[list[str] | None, Form()] = None,
    ) -> Response:
        _check_csrf(request, csrf_token)

        cleaned_scanners = [item.strip() for item in (scanners or []) if item and item.strip()]
        unknown = [name for name in cleaned_scanners if name not in registered_scanner_set]
        if unknown:
            return _render_index(
                request,
                status_code=400,
                error_message="Unknown scanner selected. Please choose from the listed scanners.",
                repo_url_value=repo_url,
                ref_value=ref,
                base_ref_value=base_ref,
                selected_scanners_value=[
                    name for name in cleaned_scanners if name in registered_scanner_set
                ],
            )

        selected_ordered = [
            name for name in registered_scanner_names if name in set(cleaned_scanners)
        ]
        if not selected_ordered:
            return _render_index(
                request,
                status_code=400,
                error_message="Please select at least one scanner before starting an assessment.",
                repo_url_value=repo_url,
                ref_value=ref,
                base_ref_value=base_ref,
                selected_scanners_value=[],
            )

        try:
            parsed_repo = validate_github_url(repo_url, ref or None, base_ref or None)
        except SecurityError as exc:
            return _render_index(
                request,
                status_code=400,
                error_message=str(exc),
                repo_url_value=repo_url,
                ref_value=ref,
                base_ref_value=base_ref,
                selected_scanners_value=selected_ordered,
            )

        try:
            parsed_repo = type(parsed_repo).model_validate(
                {
                    **parsed_repo.model_dump(),
                    "usage": usage,
                    "history": history,
                    "artifact": artifact.strip(),
                    "target_platform": target_platform,
                    "target_arch": target_arch,
                    "target_format": target_format,
                }
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="Invalid profile, history or asset name."
            ) from exc
        if active_settings.remediation and retain_snapshot == "yes":
            from oss_assess.remediation.workspace import digest

            if not request.headers.get("origin"):
                raise HTTPException(403, "Missing origin")
            parsed_repo.snapshot_owner = digest(csrf_token.encode())
        assessment_id = store.create_assessment(parsed_repo, selected_scanners=selected_ordered)
        worker.enqueue(assessment_id, parsed_repo, selected_scanners=selected_ordered)
        return RedirectResponse(url=f"/assessments/{assessment_id}", status_code=303)

    @app.post("/assessments/bulk-delete")
    def bulk_delete_assessments(
        request: Request,
        csrf_token: Annotated[str, Form()] = "",
        assessment_ids: Annotated[list[str] | None, Form()] = None,
    ) -> Response:
        _check_csrf(request, csrf_token)
        validated_ids = [
            _validate_assessment_id(item.strip()) for item in (assessment_ids or []) if item
        ]
        result = store.delete_assessments_bulk(validated_ids)
        return RedirectResponse(
            url=f"/?deleted={result['deleted']}&skipped={result['skipped_active']}",
            status_code=303,
        )

    @app.post("/assessments/delete-all")
    def delete_all_assessments(
        request: Request,
        csrf_token: str = Form(""),
    ) -> Response:
        _check_csrf(request, csrf_token)
        result = store.delete_all_assessments()
        return RedirectResponse(
            url=f"/?deleted={result['deleted']}&skipped={result['skipped_active']}",
            status_code=303,
        )

    def _resolve_policy_param(raw_policy: str | None) -> str:
        try:
            return normalize_policy_profile(raw_policy, default=active_settings.default_policy)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    def _load_comparison(
        base: str,
        target: str,
        policy: str | None,
    ) -> tuple[str, str, dict[str, Any]]:
        safe_base = _validate_assessment_id(base)
        safe_target = _validate_assessment_id(target)
        if safe_base == safe_target:
            raise HTTPException(
                status_code=400,
                detail="Base and target assessments must be different.",
            )
        active_policy = _resolve_policy_param(policy)
        base_assessment = public_record(store.get_assessment(safe_base))
        if base_assessment is None:
            raise HTTPException(status_code=404, detail="Base assessment not found.")
        target_assessment = public_record(store.get_assessment(safe_target))
        if target_assessment is None:
            raise HTTPException(status_code=404, detail="Target assessment not found.")
        if base_assessment.get("status") in {"QUEUED", "RUNNING"} or target_assessment.get(
            "status"
        ) in {"QUEUED", "RUNNING"}:
            raise HTTPException(
                status_code=409,
                detail="Cannot compare assessments while either job is still queued or running.",
            )
        comparison = compare_assessments(
            base_assessment,
            target_assessment,
            policy_profile=active_policy,
            sboms_dir=active_settings.sboms_dir,
        )
        return safe_base, safe_target, comparison

    @app.get("/compare")
    def view_comparison(
        request: Request,
        base: str = "",
        target: str = "",
        policy: str | None = None,
    ) -> Response:
        _safe_base, _safe_target, comparison = _load_comparison(base, target, policy)
        csrf_token, is_new = _get_or_issue_csrf_token(request)
        policy_profiles = [(p, PROFILE_LABELS[p]) for p in POLICY_PROFILES]
        response = templates.TemplateResponse(
            request=request,
            name="compare.html",
            context={
                "csrf_token": csrf_token,
                "comparison": comparison,
                "base": comparison["base"],
                "target": comparison["target"],
                "policy_profile": comparison["policy_profile"],
                "policy_profiles": policy_profiles,
            },
        )
        if is_new:
            _set_csrf_cookie(response, csrf_token)
        return response

    @app.get("/api/compare")
    def api_compare(
        base: str = "",
        target: str = "",
        policy: str | None = None,
    ) -> JSONResponse:
        _safe_base, _safe_target, comparison = _load_comparison(base, target, policy)
        return JSONResponse(content=comparison)

    @app.get("/compare/export/json")
    def export_comparison_json(
        base: str = "",
        target: str = "",
        policy: str | None = None,
    ) -> Response:
        safe_base, safe_target, comparison = _load_comparison(base, target, policy)
        body = render_comparison_json(comparison)
        filename = f"assessment-diff-{safe_base[:8]}-vs-{safe_target[:8]}.json"
        return Response(
            content=body,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/compare/export/markdown")
    def export_comparison_markdown(
        base: str = "",
        target: str = "",
        policy: str | None = None,
    ) -> Response:
        safe_base, safe_target, comparison = _load_comparison(base, target, policy)
        body = render_comparison_markdown(comparison)
        filename = f"assessment-diff-{safe_base[:8]}-vs-{safe_target[:8]}.md"
        return Response(
            content=body,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/assessments/{assessment_id}")
    def view_assessment(
        request: Request,
        assessment_id: str,
        policy: str | None = None,
    ) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        active_policy = _resolve_policy_param(policy)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found.")

        csrf_token, is_new = _get_or_issue_csrf_token(request)
        assessment = public_record(assessment)
        findings = assessment.get("findings", [])
        scanners = sorted({f["scanner"] for f in findings})
        is_done = assessment.get("status") == "DONE"
        top_packages = _compute_top_osv_packages(findings) if is_done else []
        executive_summary = build_executive_summary(assessment) if is_done else None
        policy_evaluation = (
            evaluate_policy(assessment, profile_name=active_policy).model_dump()
            if is_done
            else None
        )
        policy_profiles = [(p, PROFILE_LABELS[p]) for p in POLICY_PROFILES]
        category_counts = _compute_category_counts(findings) if is_done else {}

        scanner_runs = assessment.get("scanner_runs") or []
        selected_list = assessment.get("selected_scanners") or []
        total_scanners = max(len(registered_scanner_names), len(scanner_runs))
        if selected_list:
            selected_count = len(selected_list)
            selected_csv = ",".join(selected_list)
        elif scanner_runs:
            selected_count = sum(1 for r in scanner_runs if r.get("status") != "NOT_SELECTED")
            selected_csv = ",".join(
                str(r.get("scanner_name"))
                for r in scanner_runs
                if r.get("status") != "NOT_SELECTED"
            )
        else:
            selected_count = total_scanners
            selected_csv = ",".join(registered_scanner_names)

        sbom_path = ensure_within_base(
            active_settings.sboms_dir / f"{safe_id}.cdx.json",
            active_settings.sboms_dir,
        )
        sbom_available = is_done and sbom_path.is_file()

        response = templates.TemplateResponse(
            request=request,
            name="detail.html",
            context={
                "csrf_token": csrf_token,
                "assessment": assessment,
                "finding_scanners": scanners,
                "top_packages": top_packages,
                "executive_summary": executive_summary,
                "policy_evaluation": policy_evaluation,
                "policy_profiles": policy_profiles,
                "category_counts": category_counts,
                "selected_count": selected_count,
                "total_scanners": total_scanners,
                "selected_scanners_csv": selected_csv,
                "sbom_available": sbom_available,
            },
        )
        if is_new:
            _set_csrf_cookie(response, csrf_token)
        return response

    @app.post("/assessments/{assessment_id}/reviews")
    def review(
        request: Request,
        assessment_id: str,
        csrf_token: str = Form(""),
        fingerprint: str = Form(""),
        action: str = Form(""),
        reviewer: str = Form(""),
        reason: str = Form(""),
        days: int = Form(30),
    ):
        _check_csrf(request, csrf_token)
        safe_id = _validate_assessment_id(assessment_id)
        try:
            store.record_review(safe_id, fingerprint, action, reviewer, reason, days)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="Check the finding, review options and expiry."
            ) from exc
        return RedirectResponse(url=f"/assessments/{safe_id}", status_code=303)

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
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return RedirectResponse(url="/?deleted=1&skipped=0", status_code=303)

    @app.get("/api/assessments/{assessment_id}")
    def api_get_assessment(
        assessment_id: str,
        policy: str | None = None,
    ) -> JSONResponse:
        safe_id = _validate_assessment_id(assessment_id)
        active_policy = _resolve_policy_param(policy)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        payload = public_record(assessment)
        payload["policy_evaluation"] = evaluate_policy(
            assessment, profile_name=active_policy
        ).model_dump()
        return JSONResponse(content=payload)

    @app.get("/assessments/{assessment_id}/export/json")
    def export_json(assessment_id: str, policy: str | None = None) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        body = render_json_report(assessment, policy_profile=_resolve_policy_param(policy))
        filename = f"assessment-{safe_id[:8]}.json"
        return Response(
            content=body,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/assessments/{assessment_id}/export/markdown")
    def export_markdown(
        assessment_id: str,
        policy: str | None = None,
    ) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        active_policy = _resolve_policy_param(policy)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        body = render_markdown_report(assessment, policy_profile=active_policy)
        filename = f"assessment-{safe_id[:8]}.md"
        return Response(
            content=body,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/assessments/{assessment_id}/export/sarif")
    def export_sarif(assessment_id: str) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        body = render_sarif_report(assessment)
        filename = f"assessment-{safe_id[:8]}.sarif"
        return Response(
            content=body,
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/assessments/{assessment_id}/export/html")
    def export_html(
        assessment_id: str,
        policy: str | None = None,
    ) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        active_policy = _resolve_policy_param(policy)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        policy_eval = evaluate_policy(assessment, profile_name=active_policy).model_dump()
        body = render_html_report(assessment, policy_evaluation=policy_eval)
        filename = f"assessment-{safe_id[:8]}.html"
        return Response(
            content=body,
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/assessments/{assessment_id}/export/sbom")
    def export_sbom(assessment_id: str) -> Response:
        safe_id = _validate_assessment_id(assessment_id)
        assessment = store.get_assessment(safe_id)
        if assessment is None:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        try:
            sbom_path = ensure_within_base(
                active_settings.sboms_dir / f"{safe_id}.cdx.json",
                active_settings.sboms_dir,
            )
        except SecurityError as exc:
            raise HTTPException(status_code=400, detail="Invalid SBOM path.") from exc
        if not sbom_path.is_file():
            raise HTTPException(status_code=404, detail="SBOM not available for this assessment.")
        body = sbom_path.read_bytes()
        filename = f"sbom-{safe_id[:8]}.cdx.json"
        return Response(
            content=body,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/api/scanners")
    def api_scanners() -> JSONResponse:
        availability = collect_scanner_availability(active_settings)
        return JSONResponse(content=public_record([item.model_dump() for item in availability]))

    return app


def run() -> None:
    """Run local server strictly bound to 127.0.0.1."""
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
