"""ModelGuard API server."""
from __future__ import annotations

import json
import logging
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import PlainTextResponse

from .jobs import STORAGE_DIR, create_scanner_job, create_tester_job, get_job_status
from .models import HealthResponse, ScanConfig, ScanResponse, ScanResult, ScanStatus
from .report import generate_report

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logger = logging.getLogger("modelguard.api")

VERSION = "0.1.0"
MAX_UPLOAD = 500 * 1024 * 1024  # 500 MB

app = FastAPI(
    title="ModelGuard",
    description="ML model security scanning pipeline",
    version=VERSION,
)

_scans: dict[str, dict] = {}


@app.post("/scan", response_model=ScanResponse)
async def start_scan(
    model: UploadFile = File(..., description="Model file to scan (.pt, .pkl, .safetensors, .onnx)"),
    data: UploadFile | None = File(None, description="Test data file (CSV or NPZ) for adversarial tests"),
    config: str = Form("{}"),
):

    try:
        scan_config = ScanConfig(**json.loads(config))
    except (json.JSONDecodeError, ValueError) as e:
        raise HTTPException(400, f"Invalid config: {e}")

    scan_id = uuid.uuid4().hex[:12]
    scan_dir = STORAGE_DIR / scan_id
    scan_dir.mkdir(parents=True, exist_ok=True)
    results_dir = STORAGE_DIR / "results" / scan_id
    results_dir.mkdir(parents=True, exist_ok=True)

    # Sanitize filename to prevent path traversal
    safe_name = Path(model.filename).name
    if not safe_name or safe_name.startswith("."):
        safe_name = f"{scan_id}.bin"
    model_path = scan_dir / safe_name
    with model_path.open("wb") as f:
        shutil.copyfileobj(model.file, f)
    fsize = model_path.stat().st_size
    if fsize > MAX_UPLOAD:
        model_path.unlink()
        raise HTTPException(413, f"Model file too large ({fsize} bytes, max {MAX_UPLOAD})")
    logger.info("Scan %s: saved model to %s (%d bytes)", scan_id, model_path, fsize)

    # Save test data if provided
    data_path = None
    if data:
        data_name = Path(data.filename).name
        if not data_name or data_name.startswith("."):
            data_name = f"{scan_id}_data.bin"
        data_path = scan_dir / data_name
        with data_path.open("wb") as f:
            shutil.copyfileobj(data.file, f)

    now = datetime.now(timezone.utc)
    scan_record = {
        "scan_id": scan_id,
        "status": ScanStatus.QUEUED,
        "created_at": now,
        "model_name": safe_name,
        "model_path": str(model_path),
        "data_path": str(data_path) if data_path else None,
        "config": scan_config,
        "jobs": {},
        "file_scan": None,
        "adversarial": None,
        "membership": None,
        "verdict": None,
        "report": None,
    }

    # Launch scanner job
    if scan_config.run_file_scan:
        job_name = create_scanner_job(scan_id, str(model_path), scan_config.model_dump())
        scan_record["jobs"]["scanner"] = job_name
        scan_record["status"] = ScanStatus.SCANNING

    # Launch tester job
    if scan_config.run_adversarial and data_path:
        job_name = create_tester_job(scan_id, str(model_path), str(data_path), scan_config.model_dump())
        scan_record["jobs"]["tester"] = job_name
        if scan_record["status"] == ScanStatus.QUEUED:
            scan_record["status"] = ScanStatus.TESTING

    _scans[scan_id] = scan_record
    logger.info("Scan %s: queued with status %s", scan_id, scan_record["status"])

    return ScanResponse(
        scan_id=scan_id,
        status=scan_record["status"],
        created_at=now,
        model_name=safe_name,
        config=scan_config,
    )


@app.get("/scan/{scan_id}", response_model=ScanResult)
async def get_scan(scan_id: str):

    if scan_id not in _scans:
        raise HTTPException(404, f"Scan {scan_id} not found")

    scan = _scans[scan_id]
    _refresh_scan(scan)

    return ScanResult(
        scan_id=scan["scan_id"],
        status=scan["status"],
        created_at=scan["created_at"],
        completed_at=scan.get("completed_at"),
        model_name=scan["model_name"],
        file_scan=scan["file_scan"],
        adversarial=scan["adversarial"],
        membership=scan["membership"],
        verdict=scan["verdict"],
        findings_count=len(scan.get("findings", [])),
        atlas_ids=scan.get("atlas_ids", []),
    )


@app.get("/scan/{scan_id}/report", response_class=PlainTextResponse)
async def get_report(scan_id: str):

    if scan_id not in _scans:
        raise HTTPException(404, f"Scan {scan_id} not found")

    scan = _scans[scan_id]
    _refresh_scan(scan)

    if scan["status"] not in (ScanStatus.PASSED, ScanStatus.FAILED):
        raise HTTPException(409, f"Scan is still {scan['status'].value}")

    if not scan.get("report"):
        raise HTTPException(500, "Report not generated")

    return PlainTextResponse(scan["report"], media_type="text/markdown")


@app.get("/scans")
async def list_scans(limit: int = 20):

    scans = sorted(_scans.values(), key=lambda s: s["created_at"], reverse=True)[:limit]
    return [
        {"scan_id": s["scan_id"], "status": s["status"].value, "model_name": s["model_name"],
         "created_at": s["created_at"].isoformat(), "verdict": s.get("verdict")}
        for s in scans
    ]


@app.get("/health", response_model=HealthResponse)
async def health():

    active = sum(1 for s in _scans.values() if s["status"] in (ScanStatus.QUEUED, ScanStatus.SCANNING, ScanStatus.TESTING))
    return HealthResponse(status="ok", version=VERSION, scans_total=len(_scans), scans_active=active)


def _refresh_scan(scan: dict) -> None:

    if scan["status"] in (ScanStatus.PASSED, ScanStatus.FAILED, ScanStatus.ERROR):
        return

    results_dir = STORAGE_DIR / "results" / scan["scan_id"]
    all_done = True

    # Check scanner job
    if "scanner" in scan["jobs"] and scan["file_scan"] is None:
        status = get_job_status(scan["jobs"]["scanner"])
        if status == "succeeded":
            scan_file = results_dir / "scan.json"
            if scan_file.exists():
                scan["file_scan"] = json.loads(scan_file.read_text())
        elif status == "failed":
            scan["file_scan"] = {"error": "Scanner job failed"}
        else:
            all_done = False

    # Check tester job
    if "tester" in scan["jobs"] and scan["adversarial"] is None:
        status = get_job_status(scan["jobs"]["tester"])
        if status == "succeeded":
            test_file = results_dir / "test.json"
            if test_file.exists():
                data = json.loads(test_file.read_text())
                scan["adversarial"] = data.get("adversarial")
                scan["membership"] = data.get("membership")
        elif status == "failed":
            scan["adversarial"] = {"error": "Tester job failed"}
        else:
            all_done = False

    if all_done and scan["status"] not in (ScanStatus.PASSED, ScanStatus.FAILED, ScanStatus.ERROR):
        # Generate report
        try:
            report_text, verdict, findings, atlas_ids = generate_report(
                scan["scan_id"], scan["model_name"],
                scan["file_scan"], scan["adversarial"], scan["membership"],
            )
            scan["report"] = report_text
            scan["verdict"] = verdict
            scan["findings"] = findings
            scan["atlas_ids"] = atlas_ids
            scan["status"] = ScanStatus.PASSED if verdict == "PASS" else ScanStatus.FAILED
            scan["completed_at"] = datetime.now(timezone.utc)
            logger.info("Scan %s: completed with verdict %s (%d findings)",
                        scan["scan_id"], verdict, len(findings))
        except Exception as e:
            logger.exception("Report generation failed for scan %s", scan["scan_id"])
            scan["status"] = ScanStatus.ERROR
            scan["verdict"] = "ERROR"
