"""Run four open source scanners on one model file and combine their answers."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ENV = {
    **os.environ,
    "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
    "PROMPTFOO_DISABLE_TELEMETRY": "1",
    "NO_ANALYTICS": "1",
    "DO_NOT_TRACK": "1",
}
TIMEOUT = 300
MAX_PICKLE = 64 * 1024 * 1024
UNREADABLE = {"S901", "S902", "S903", "S904", "S999"}  # modelaudit: damaged, mislabelled or too big


def _run(*cmd) -> subprocess.CompletedProcess:
    return subprocess.run([str(c) for c in cmd], env=ENV, capture_output=True, text=True, timeout=TIMEOUT)


def picklescan(path: Path, tmp: Path) -> dict:
    proc = _run("picklescan", "-g", "-p", path)
    return parse_picklescan(proc.stdout + proc.stderr, proc.returncode)


def parse_picklescan(text: str, code: int) -> dict:
    dangerous = re.findall(r"^  \* (\S+) - dangerous", text, re.M)
    suspicious = re.findall(r"^  \* (\S+) - suspicious", text, re.M)
    if dangerous:
        return {"verdict": "malicious", "findings": dangerous}
    if code != 0 or "SCAN SUMMARY" not in text:
        return {"verdict": "error", "findings": [_last_line(text)]}
    if "could not parse" in text:
        return {"verdict": "not scanned", "findings": []}
    return {"verdict": "warning" if suspicious else "clean", "findings": suspicious}


def modelscan(path: Path, tmp: Path) -> dict:
    out = tmp / "modelscan.json"
    proc = _run("modelscan", "scan", "-p", path, "-r", "json", "-o", out)
    if not out.exists():
        return {"verdict": "error", "findings": [_last_line(proc.stderr or proc.stdout)]}
    return parse_modelscan(json.loads(out.read_text()))


def parse_modelscan(report: dict) -> dict:
    severity = report["summary"]["total_issues_by_severity"]
    findings = [f"{i['module']}.{i['operator']}" for i in report["issues"]]
    if severity.get("CRITICAL") or severity.get("HIGH"):
        verdict = "malicious"
    elif report["errors"]:
        verdict, findings = "error", [e["description"] for e in report["errors"]]
    elif severity.get("MEDIUM") or severity.get("LOW"):
        verdict = "warning"
    elif report["summary"]["scanned"]["total_scanned"]:
        verdict = "clean"
    else:
        verdict = "not scanned"
    return {"verdict": verdict, "findings": findings}


def fickling(path: Path, tmp: Path) -> dict:
    reports = []
    for i, member in enumerate(_pickles(path, tmp)):
        out = tmp / f"fickling-{i}.json"
        _run("fickling", "--check-safety", "--json-output", out, member)
        if out.exists():
            reports += _documents(out.read_text())
    return parse_fickling(reports)


def parse_fickling(reports: list[dict]) -> dict:
    # No report means fickling can't read the format. The other three still have to.
    if not reports:
        return {"verdict": "not scanned", "findings": []}
    bad = [r for r in reports if r["severity"].endswith("OVERTLY_MALICIOUS")]
    if bad:
        details = [r["detailed_results"].get("AnalysisResult", {}) for r in bad]
        return {
            "verdict": "malicious",
            "findings": [d["OvertlyBadEval"] for d in details if "OvertlyBadEval" in d],
        }
    # Every ordinary PyTorch checkpoint gets LIKELY_UNSAFE here, so on its own it says nothing.
    if any(r["severity"] != "LIKELY_SAFE" for r in reports):
        return {"verdict": "unsure", "findings": []}
    return {"verdict": "clean", "findings": []}


def _documents(text: str) -> list[dict]:
    """Old checkpoints are several pickles in a row, and fickling writes one JSON report for each."""
    decoder, docs, pos = json.JSONDecoder(), [], 0
    text = text.strip()
    while pos < len(text):
        doc, pos = decoder.raw_decode(text, pos)
        docs.append(doc)
    return docs


def _pickles(path: Path, tmp: Path) -> list[Path]:
    """torch.save writes a zip with the pickle inside, fickling only takes the bare pickle."""
    with path.open("rb") as f:
        if f.read(4) != b"PK\x03\x04":  # the same check torch.load does
            return [path]
    members = []
    with zipfile.ZipFile(path) as archive:
        for i, info in enumerate(m for m in archive.infolist() if m.filename.endswith(".pkl")):
            if info.file_size > MAX_PICKLE:
                raise ValueError(f"{info.filename} is {info.file_size} bytes, too big for a checkpoint index")
            member = tmp / f"member-{i}.pkl"
            member.write_bytes(archive.read(info))
            members.append(member)
    return members


def modelaudit(path: Path, tmp: Path) -> dict:
    out = tmp / "modelaudit.json"
    proc = _run("modelaudit", "scan", path, "--format", "json", "--output", out, "--no-cache", "--no-triage")
    if not out.exists():
        return {"verdict": "error", "findings": [_last_line(proc.stderr or proc.stdout)]}
    return parse_modelaudit(json.loads(out.read_text()), proc.returncode)


def parse_modelaudit(report: dict, code: int) -> dict:
    malicious, broken, warnings = [], [], []
    for issue in report["issues"]:
        if issue["severity"] not in ("critical", "warning"):
            continue
        if issue.get("rule_code") in UNREADABLE:
            broken.append(issue["message"])
        elif issue["severity"] == "critical":
            malicious.append(issue["message"])
        # A known safe type like _rebuild_tensor_v2, flagged only because torch isn't installed here.
        elif not (issue.get("details") or {}).get("source_backed_import_initialization_untrusted"):
            warnings.append(issue["message"])
    if malicious:
        return {"verdict": "malicious", "findings": malicious}
    if broken or code == 2:
        return {"verdict": "error", "findings": broken or ["scan was incomplete"]}
    if warnings:
        return {"verdict": "warning", "findings": warnings}
    # pytorch_binary is the fallback for bytes it doesn't recognise.
    understood = set(report["scanner_names"]) - {"pytorch_binary"}
    return {"verdict": "clean" if understood else "not scanned", "findings": []}


def _last_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[-1][:200] if lines else "no output"


SCANNERS = {
    "picklescan": picklescan,
    "modelscan": modelscan,
    "fickling": fickling,
    "modelaudit": modelaudit,
}


def overall(results: dict) -> str:
    verdicts = {r["verdict"] for r in results.values()}
    if "malicious" in verdicts:
        return "malicious"
    if "error" in verdicts:
        return "incomplete"
    if "warning" in verdicts:
        return "warning"
    return "clean" if "clean" in verdicts else "not scanned"


def scan_file(path: Path) -> dict:
    results = {}
    for name, scanner in SCANNERS.items():
        with tempfile.TemporaryDirectory() as tmp:
            try:
                results[name] = scanner(path, Path(tmp))
            except Exception as e:  # missing, crashed or timed out: never count that as clean
                results[name] = {"verdict": "error", "findings": [str(e)[:200]]}
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return {"model": path.name, "sha256": digest, "verdict": overall(results), "scanners": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--output", type=Path, help="where to write the result as JSON")
    parser.add_argument("--exit-code", action="store_true", help="exit 1 if the model should not be deployed")
    args = parser.parse_args()

    if not args.model.is_file():
        sys.exit(f"no such file: {args.model}")

    result = scan_file(args.model)
    for name, r in result["scanners"].items():
        print(f"{name:<12}{r['verdict']:<13}{'; '.join(r['findings'])[:120]}")
    print(f"{'overall':<12}{result['verdict']}")

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        partial = args.output.with_suffix(".tmp")
        partial.write_text(json.dumps(result, indent=2))
        partial.replace(args.output)

    if args.exit_code and result["verdict"] not in ("clean", "warning"):
        sys.exit(1)


if __name__ == "__main__":
    main()
