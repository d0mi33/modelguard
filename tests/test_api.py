"""Tests for the ModelGuard API."""
import json
import os
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def _set_storage(tmp_path, monkeypatch):
    monkeypatch.setenv("MODELGUARD_STORAGE", str(tmp_path / "storage"))
    # Force re-import to pick up new env
    import api.jobs
    monkeypatch.setattr(api.jobs, "STORAGE_DIR", tmp_path / "storage")
    (tmp_path / "storage").mkdir()
    (tmp_path / "storage" / "results").mkdir()


@pytest.fixture
def client():
    from api.main import app
    from fastapi.testclient import TestClient
    return TestClient(app)


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert "version" in data


def test_list_scans_empty(client):
    r = client.get("/scans")
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_scan_no_file(client):
    r = client.post("/scan")
    assert r.status_code == 422


def test_scan_with_model(client, tmp_path):
    model_file = tmp_path / "test_model.pt"
    model_file.write_bytes(b"fake model data")

    with open(model_file, "rb") as f:
        with patch("api.jobs.create_scanner_job", return_value="mock-job"):
            r = client.post(
                "/scan",
                files={"model": ("test_model.pt", f, "application/octet-stream")},
                data={"config": json.dumps({"run_adversarial": False})},
            )

    assert r.status_code == 200
    data = r.json()
    assert "scan_id" in data
    assert data["model_name"] == "test_model.pt"
    assert data["status"] in ("queued", "scanning")


def test_scan_not_found(client):
    r = client.get("/scan/nonexistent")
    assert r.status_code == 404


def test_report_not_ready(client, tmp_path):
    model_file = tmp_path / "test.pt"
    model_file.write_bytes(b"fake")

    with open(model_file, "rb") as f:
        with patch("api.jobs.create_scanner_job", return_value="mock-job"):
            r = client.post(
                "/scan",
                files={"model": ("test.pt", f, "application/octet-stream")},
                data={"config": json.dumps({"run_adversarial": False})},
            )

    scan_id = r.json()["scan_id"]
    with patch("api.main.get_job_status", return_value="running"):
        r = client.get(f"/scan/{scan_id}/report")
    assert r.status_code == 409


def test_scan_invalid_config(client, tmp_path):
    model_file = tmp_path / "test.pt"
    model_file.write_bytes(b"fake")

    with open(model_file, "rb") as f:
        r = client.post(
            "/scan",
            files={"model": ("test.pt", f, "application/octet-stream")},
            data={"config": "not json"},
        )
    assert r.status_code == 400
