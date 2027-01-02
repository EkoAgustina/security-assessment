"""No request bodies, user paths, free-form patches or remote URLs."""

import re
import sqlite3

from fastapi import BackgroundTasks, HTTPException, Request
from fastapi.responses import JSONResponse

from .service import preview, public, review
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
        vault = Vault(settings)
        vault.sweep()
        item = vault.load(assessment, digest(cookie.encode()))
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
            return public(item, report)
        except (ValueError, OSError, sqlite3.Error) as exc:
            return failure(exc)

    @app.get("/remediation/{assessment}/diff/{pid}")
    def diff(request: Request, assessment: str, pid: str):
        try:
            return preview(*context(request, assessment), pid)
        except (ValueError, OSError, sqlite3.Error) as exc:
            return failure(exc)

    @app.post("/remediation/{assessment}/{version}/{action}")
    def mutate(
        request: Request, assessment: str, version: int, action: str, tasks: BackgroundTasks
    ):
        try:
            vault, item, report = context(request, assessment, True)
            require(item["version"] == version, "STALE")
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
