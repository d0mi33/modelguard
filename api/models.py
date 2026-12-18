
from __future__ import annotations

import enum
from datetime import datetime

from pydantic import BaseModel, Field


class ScanConfig(BaseModel):

    model_format: str = Field("pytorch", description="Model format: pytorch, safetensors, pickle, onnx")
    run_file_scan: bool = Field(True, description="Run supply chain file scanners")
    run_adversarial: bool = Field(True, description="Run adversarial robustness tests")
    run_membership: bool = Field(False, description="Run membership inference tests")
    threat_model: dict | None = Field(None, description="Custom threat model for adversarial tests")
    n_evasion_targets: int = Field(50, ge=10, le=500, description="Number of targets for evasion test")
    blackbox_budget: int = Field(50, ge=10, le=500, description="Query budget for black-box attack")


class ScanStatus(str, enum.Enum):
    QUEUED = "queued"
    SCANNING = "scanning"
    TESTING = "testing"
    REPORTING = "reporting"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"


class ScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    created_at: datetime
    model_name: str
    config: ScanConfig


class ScanResult(BaseModel):
    scan_id: str
    status: ScanStatus
    created_at: datetime
    completed_at: datetime | None = None
    model_name: str
    file_scan: dict | None = None
    adversarial: dict | None = None
    membership: dict | None = None
    verdict: str | None = None
    findings_count: int = 0
    atlas_ids: list[str] = []


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str
    scans_total: int
    scans_active: int
