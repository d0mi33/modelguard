"""ModelGuard API: takes a model, starts the checks, keeps the verdict."""

from __future__ import annotations

import json
import logging
import re
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import PlainTextResponse
from pydantic import ValidationError

from . import jobs
from .models import HealthResponse, ScanConfig, ScanResponse, ScanResult, ScanStatus
from .report import generate_report

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logger = logging.getLogger("modelguard.api")

VERSION = "0.2.0"
MAX_UPLOAD = 500 * 1024 * 1024
STATUS = {"PASS": ScanStatus.PASSED, "WARN": ScanStatus.PASSED, "FAIL": ScanStatus.FAILED}

app = FastAPI(title="ModelGuard", description="ML model security scanning pipeline", version=VERSION)


@app.post("/scan", response_model=ScanResponse)
def start_scan(
    model: UploadFile = File(..., description="Model file (.pt, .pkl, .safetensors, .onnx)"),
    data: UploadFile | None = File(None, description="NPZ with X_train, y_train, X_test, y_test"),
    config: str = Form("{}"),
):
    try:
        options = ScanConfig.model_validate_json(config)
    except ValidationError as e:
        raise HTTPException(
            400, e.errors(include_url=False, include_context=False, include_input=False)
        ) from None
    for upload in (model, data):
        if upload and (upload.size or 0) > MAX_UPLOAD:
            raise HTTPException(413, f"{upload.filename} is over the {MAX_UPLOAD >> 20} MB limit")

    scan_id = uuid.uuid4().hex[:12]
    # model and data get their own folders, so one can't overwrite the other
    model_file = _store(scan_id, "model", model)
    data_file = _store(scan_id, "data", data) if data else None
    scan = {
        "scan_id": scan_id,
        "status": ScanStatus.QUEUED,
        "created_at": _now(),
        "model_name": Path(model_file).name,
        "config": options.model_dump(),
        "jobs": [],
        "results": {},
    }
    _save(scan)

    try:
        if options.run_file_scan:
            scan["jobs"].append("scan")
            jobs.start("scan", scan_id, {"--model": model_file})
        if options.run_adversarial and data_file:
            settings = options.model_dump_json(exclude={"run_file_scan", "run_adversarial"})
            scan["jobs"].append("test")
            jobs.start("test", scan_id, {"--model": model_file, "--data": data_file}, "--config", settings)
    finally:
        # Nobody looks for results while a scan is queued, so this has to come last.
        scan["status"] = ScanStatus.SCANNING
        _save(scan)

    logger.info("scan %s: %s", scan_id, scan["model_name"])
    return scan


@app.get("/scan/{scan_id}", response_model=ScanResult)
def get_scan(scan_id: str):
    scan = _load(scan_id)
    test = scan["results"].get("test") or {}
    findings = scan.get("findings", [])
    return {
        **scan,
        "file_scan": scan["results"].get("scan"),
        "adversarial": test.get("adversarial") or ({"error": test["error"]} if "error" in test else None),
        "membership": test.get("membership"),
        "findings_count": len(findings),
        "atlas_ids": sorted({f["atlas_id"] for f in findings}),
    }


@app.get("/scan/{scan_id}/report", response_class=PlainTextResponse)
def get_report(scan_id: str):
    scan = _load(scan_id)
    if "report" not in scan:
        raise HTTPException(409, f"scan is still {scan['status']}")
    return PlainTextResponse(scan["report"], media_type="text/markdown")


@app.get("/scans")
def list_scans(limit: int = 20):
    records = sorted(jobs.STORAGE_DIR.glob("*/record.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    keys = ("scan_id", "status", "model_name", "created_at", "verdict")
    return [
        {k: scan.get(k) for k in keys} for scan in (_load(p.parent.name) for p in records[: min(limit, 100)])
    ]


@app.get("/health", response_model=HealthResponse)
def health():
    return HealthResponse(version=VERSION)


def _store(scan_id: str, folder: str, upload: UploadFile) -> str:
    """Save an upload and return its path inside the scan's input folder."""
    name = re.sub(r"[^\w.-]", "_", Path(upload.filename or "").name).lstrip(".-")[-100:] or "upload.bin"
    path = jobs.STORAGE_DIR / scan_id / "input" / folder / name
    path.parent.mkdir(parents=True)
    with path.open("wb") as f:
        shutil.copyfileobj(upload.file, f)
    return f"{folder}/{name}"


def _record(scan_id: str) -> Path:
    return jobs.STORAGE_DIR / scan_id / "record.json"


def _save(scan: dict) -> None:
    path = _record(scan["scan_id"])
    partial = path.with_suffix(f".{uuid.uuid4().hex}")
    partial.write_text(json.dumps(scan))
    partial.replace(path)


def _load(scan_id: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{12}", scan_id) or not _record(scan_id).exists():
        raise HTTPException(404, f"scan {scan_id} not found")
    scan = json.loads(_record(scan_id).read_text())
    if scan["status"] in (ScanStatus.SCANNING, ScanStatus.TESTING):
        _refresh(scan)
    return scan


def _refresh(scan: dict) -> None:
    """Collect whatever the jobs have finished, and write the report once nothing is left to wait for."""
    for kind in scan["jobs"]:
        if kind in scan["results"]:
            continue
        state = jobs.state(
            kind, scan["scan_id"]
        )  # before looking for the file, or a job could finish in between
        result = jobs.STORAGE_DIR / scan["scan_id"] / kind / "result.json"
        if result.exists():
            scan["results"][kind] = json.loads(result.read_text())
        elif state == "failed":
            scan["results"][kind] = {"error": f"the {kind} job left no result"}

    waiting = set(scan["jobs"]) - set(scan["results"])
    if waiting:
        scan["status"] = ScanStatus.SCANNING if "scan" in waiting else ScanStatus.TESTING
        _save(scan)
        return

    file_scan, test = scan["results"].get("scan"), scan["results"].get("test")
    adversarial = test if test and "error" in test else (test or {}).get("adversarial")
    report, verdict, summary, findings = generate_report(
        scan["scan_id"], scan["model_name"], file_scan, adversarial, (test or {}).get("membership")
    )
    scan.update(
        report=report,
        verdict=verdict,
        summary=summary,
        findings=findings,
        sha256=(file_scan or {}).get("sha256"),
        status=STATUS.get(verdict, ScanStatus.ERROR),
        completed_at=_now(),
    )
    _save(scan)
    shutil.rmtree(jobs.STORAGE_DIR / scan["scan_id"] / "input", ignore_errors=True)
    logger.info("scan %s: %s, %s", scan["scan_id"], verdict, summary)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
