from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo here should not quietly switch a check off

    run_file_scan: bool = Field(True, description="Run the four file scanners")
    run_adversarial: bool = Field(True, description="Attack the model, needs a data file")
    run_membership: bool = Field(True, description="Also test for training data leaks")
    n_evasion_targets: int = Field(50, ge=10, le=500, description="Samples to attack")
    blackbox_budget: int = Field(50, ge=10, le=500, description="Queries per sample for the black-box attack")
    eps: float = Field(0.1, gt=0, le=3, description="How far a feature may move, in standard deviations")
    # Without a limit the attacks only report what they found.
    max_evasion: float | None = Field(None, ge=0, le=1, description="Fail if more samples than this flip")
    max_leak: float | None = Field(None, ge=0, le=1, description="Fail if more training records stand out")


class ScanStatus(StrEnum):
    QUEUED = "queued"
    SCANNING = "scanning"
    TESTING = "testing"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"


class ScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    created_at: datetime
    model_name: str
    sha256: str
    config: ScanConfig


class ScanResult(BaseModel):
    scan_id: str
    status: ScanStatus
    created_at: datetime
    completed_at: datetime | None = None
    model_name: str
    sha256: str
    verdict: str | None = None
    summary: str | None = None
    file_scan: dict | None = None
    attacks: dict | None = None
    findings_count: int = 0
    atlas_ids: list[str] = []


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str
