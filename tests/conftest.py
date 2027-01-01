"""Fixture pytest bersama; selalu memakai tmp_path dan tidak pernah menyentuh data asli host."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from oss_assess.config import AppSettings
from oss_assess.db import AssessmentStore
from oss_assess.main import create_app

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES_DIR


@pytest.fixture
def test_settings(tmp_path: Path) -> AppSettings:
    settings = AppSettings(
        data_dir=tmp_path / "oss-app-data",
        github_token=None,
        start_worker=False,
    )
    settings.ensure_dirs()
    return settings


@pytest.fixture
def test_store(test_settings: AppSettings) -> AssessmentStore:
    return AssessmentStore(test_settings.db_path)


@pytest.fixture
def client(test_settings: AppSettings) -> TestClient:
    app = create_app(test_settings)
    with TestClient(app, base_url="http://127.0.0.1:8000") as test_client:
        yield test_client
