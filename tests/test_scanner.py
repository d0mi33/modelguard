"""Tests for the scanner parsers."""
from scanner.scan import parse_picklescan, parse_modelscan, parse_fickling, parse_modelaudit


def test_picklescan_malicious():
    stdout = "Scanning test.pt...\nInfected files: 1\nDangerous globals: 1\nSuspicious globals: 0\ndangerous import 'os.system'"
    result = parse_picklescan(stdout, 1)
    assert result["verdict"] == "malicious"
    assert result["dangerous_globals"] == 1
    assert "os.system" in result["findings"]


def test_picklescan_clean():
    stdout = "Scanning test.pt...\nInfected files: 0\nDangerous globals: 0\nSuspicious globals: 0"
    result = parse_picklescan(stdout, 0)
    assert result["verdict"] == "clean"


def test_picklescan_error():
    result = parse_picklescan("", 1)
    assert result["verdict"] == "error"


def test_modelscan_malicious():
    report = {"summary": {"total_issues_by_severity": {"CRITICAL": 1, "HIGH": 0}, "scanned": {"total_scanned": 1}}, "issues": [{"severity": "CRITICAL", "module": "pickle", "operator": "system"}]}
    import json
    result = parse_modelscan(json.dumps(report), 1)
    assert result["verdict"] == "malicious"


def test_modelscan_clean():
    report = {"summary": {"total_issues_by_severity": {}, "scanned": {"total_scanned": 1}}, "issues": []}
    import json
    result = parse_modelscan(json.dumps(report), 0)
    assert result["verdict"] == "clean"


def test_fickling_not_scanned():
    result = parse_fickling("No pickle files detected in archive", 0)
    assert result["verdict"] == "not scanned"


def test_modelaudit_clean():
    import json
    result = parse_modelaudit(json.dumps([]), 0)
    assert result["verdict"] == "clean"


def test_modelaudit_warning():
    import json
    result = parse_modelaudit(json.dumps([{"severity": "WARNING", "message": "suspicious global"}]), 0)
    assert result["verdict"] == "warning"
