"""No request bodies, user paths, free-form patches or remote URLs."""

import re
import sqlite3

from fastapi import BackgroundTasks, HTTPException, Request
from fastapi.responses import JSONResponse

from .findings import counts, targets
from .service import preview, public, review
from .verify import export, mark, run_validation
from .workspace import Unsafe, Vault, digest, require


def register(app, settings, store, csrf):
    def context(request, assessment, write=False):
        require(re.fullmatch("[0-9a-f]{32}", assessment), "NOT_FOUND")
        if write:
            csrf(request, None)
            if not request.headers.get("origin"):
                raise HTTPException(403, "Missing origin")
            if (
                request.headers.get("content-length", "0") != "0"
                or "transfer-encoding" in request.headers
            ):
                raise HTTPException(413, "No request body accepted")
        cookie = request.cookies.get("oss_csrf", "")
        if len(cookie) < 32:
            raise HTTPException(403, "Missing session")
        report = store.get_assessment(assessment)
        require(report and report["status"] == "DONE", "NOT_FOUND")
        obs = report["repo_profile"].get("observations", {})
        if not write and not obs.get("snapshot"):
            return None, None, report
        vault = Vault(settings)
        vault.sweep()
        try:
            item = vault.load(assessment, digest(cookie.encode()))
        except Unsafe:
            if not write and obs.get("snapshot") == "UNAVAILABLE":
                return None, None, report
            raise
        return vault, item, report

    @app.middleware("http")
    async def no_cache(request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/remediation/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def failure(exc):
        code = str(exc) if isinstance(exc, Unsafe) else "LOCAL_STORAGE_ERROR"
        if not re.fullmatch("[A-Z_]+", code):
            code = "LOCAL_STORAGE_ERROR"
        return JSONResponse({"error": code}, status_code=404 if code == "NOT_FOUND" else 409)

    @app.get("/remediation/{assessment}")
    def read(request: Request, assessment: str):
        try:
            _, item, report = context(request, assessment)
            if not item:
                rows = targets(report, "SNAPSHOT_UNAVAILABLE")
                return dict(
                    state="UNAVAILABLE",
                    rows=rows,
                    patches=[],
                    counts=counts(rows),
                    events=[],
                    version=0,
                    repo=report["display_url"],
                    baseline_score=report["risk_score"],
                )
            return public(item, report)
        except (ValueError, OSError, sqlite3.Error) as exc:
            return failure(exc)

    @app.get("/remediation/{assessment}/diff/{pid}")
    def diff(request: Request, assessment: str, pid: str):
        try:
            args = context(request, assessment)
            require(args[1], "NOT_FOUND")
            return preview(*args, pid)
        except (ValueError, OSError, sqlite3.Error) as exc:
            return failure(exc)

    @app.post("/remediation/{assessment}/{version}/{action}")
    def mutate(
        request: Request, assessment: str, version: int, action: str, tasks: BackgroundTasks
    ):
        try:
            vault, item, report = context(request, assessment, True)
            require(item["version"] == version, "STALE")
            data = item["payload"]
            if action == "validate":
                require(
                    item["state"] in {"REVIEW", "VALIDATED", "FAILED", "CANCELLED"}
                    and any(p["review"] == "APPROVED" for p in data["patches"]),
                    "NO_APPROVED_PATCH",
                )
                mark(item, "PROPOSED")
                data.pop("validation", None)
                data["publication"] = "NOT_EXPORTED"
                vault.save(item, "RUNNING", "validating selection")
                tasks.add_task(run_validation, vault, item, report)
                return public(item, report)
            if action == "cancel":
                require(item["state"] == "RUNNING", "STALE")
                mark(item, "SKIPPED", "CANCELLED")
                vault.save(item, "CANCELLED", "cancelled")
                return public(item, report)
            if action in {"export", "copy"}:
                require(request.headers.get("x-confirm") == "accept-residual-risk", "CONFIRM_FIRST")
                export(vault, item, report, action)
                return public(vault.load(assessment, item["owner"]), report)
            if action == "delete":
                vault.discard(item)
                return {"state": "DELETED"}
            review(
                vault,
                item,
                report,
                action,
                request.headers.get("x-patch"),
                request.headers.get("x-receipt"),
            )
            return public(vault.load(assessment, item["owner"]), report)
        except (ValueError, OSError, sqlite3.Error) as exc:
            return failure(exc)
