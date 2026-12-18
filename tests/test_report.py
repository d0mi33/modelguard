"""Tests for the report generator."""
from api.report import generate_report


def test_pass_report():
    text, verdict, findings, atlas_ids = generate_report(
        "abc123", "model.pt",
        file_scan={"files": {"model.pt": {"verdict": "clean", "scanners": {}}}},
        adversarial={"evasion": {"constrained_success_rate": 0.05, "n_targets": 50}},
        membership=None,
    )
    assert verdict == "PASS"
    assert "PASS" in text
    assert len(findings) == 0


def test_fail_malicious_file():
    text, verdict, findings, atlas_ids = generate_report(
        "abc123", "model.pt",
        file_scan={"files": {"model.pt": {"verdict": "malicious", "scanners": {"picklescan": {"verdict": "malicious", "findings": ["os.system"]}}}}},
        adversarial=None,
        membership=None,
    )
    assert verdict == "FAIL"
    assert any("AML.T0011.000" in f["atlas_id"] for f in findings)


def test_fail_evasion():
    text, verdict, findings, atlas_ids = generate_report(
        "abc123", "model.pt",
        file_scan=None,
        adversarial={"evasion": {"constrained_success_rate": 0.95, "unconstrained_success_rate": 1.0, "n_targets": 200, "median_edits": 2}},
        membership=None,
    )
    assert verdict == "FAIL"
    assert "AML.T0015" in atlas_ids


def test_empty_scan():
    text, verdict, findings, atlas_ids = generate_report(
        "abc123", "model.pt", None, None, None,
    )
    assert verdict == "PASS"
    assert len(findings) == 0
