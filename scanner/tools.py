"""The four scanners: how to run each one and what its answer means.

An answer has a verdict and the findings behind it. Where ModelGuard overrules a scanner, "said" keeps
what the scanner itself would have answered.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import archives

ENV = {
    **os.environ,
    "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
    "PROMPTFOO_DISABLE_TELEMETRY": "1",
    "NO_ANALYTICS": "1",
    "DO_NOT_TRACK": "1",
}
TIMEOUT = 300

# Plain data that PyTorch's own safe loader (weights_only) accepts, so no reason to warn.
PLAIN = re.compile(
    r"torch\.((cuda|sparse|cuda\.sparse)\.)?\w*(Tensor|Storage)"
    r"|torch\.storage\.\w+Storage"
    r"|torch\.(Size|device|bool|per_\w+|q?u?int\d+(x\d)?|b?float\d+(_\w+)?|complex\d+)"
    r"|torch\._utils\._rebuild_\w+"
    r"|torch\.nn\.parameter\.Parameter"
    r"|collections\.(Counter|defaultdict)"
    r"|(__builtin__|builtins)\.(set|long|complex|bytearray)"
)


def _run(*cmd) -> subprocess.CompletedProcess:
    return subprocess.run([str(c) for c in cmd], env=ENV, capture_output=True, text=True, timeout=TIMEOUT)


def _last_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[-1][:200] if lines else "no output"


def picklescan(path: Path, tmp: Path) -> dict:
    proc = _run("picklescan", "-g", "-p", path)
    return parse_picklescan(proc.stdout + proc.stderr, proc.returncode)


def parse_picklescan(text: str, code: int) -> dict:
    dangerous = re.findall(r"^  \* (\S+) - dangerous", text, re.M)
    suspicious = [g for g in re.findall(r"^  \* (\S+) - suspicious", text, re.M) if not PLAIN.fullmatch(g)]
    if dangerous:
        return {"verdict": "malicious", "findings": dangerous}
    if code != 0 or "SCAN SUMMARY" not in text:
        return {"verdict": "error", "findings": [_last_line(text)]}
    if "could not parse" in text:
        return {"verdict": "not scanned", "findings": []}
    return {"verdict": "warning" if suspicious else "clean", "findings": suspicious}


# ModelScan looks for two numpy helpers in the place they had before 2.3, and ModelAudit wants 2.5.
MODELSCAN = """
import numpy.lib._format_impl as new, numpy.lib.format as old
old._check_version, old._read_array_header = new._check_version, new._read_array_header
from modelscan.cli import main
main()
"""


def modelscan(path: Path, tmp: Path) -> dict:
    out = tmp / "modelscan.json"
    proc = _run(sys.executable, "-c", MODELSCAN, "scan", "-p", path, "-r", "json", "-o", out)
    if not out.exists():
        return {"verdict": "error", "findings": [_last_line(proc.stderr or proc.stdout)]}
    return parse_modelscan(json.loads(out.read_text()))


def parse_modelscan(report: dict) -> dict:
    severity = report["summary"]["total_issues_by_severity"]
    findings = [f"{i['module']}.{i['operator']}" for i in report["issues"]]
    # Two errors are no surprise: it skips archives inside the file, which get a scan of their own,
    # and it needs TensorFlow for Keras files, which is not worth 2 GB when ModelAudit reads them too.
    kinds = {e["category"] for e in report["errors"]}
    if severity.get("CRITICAL") or severity.get("HIGH"):
        verdict = "malicious"
    elif kinds - {"NESTED_ZIP", "DEPENDENCY"}:
        verdict, findings = "error", [e["description"] for e in report["errors"]]
    elif severity.get("MEDIUM") or severity.get("LOW"):
        verdict = "warning"
    elif report["summary"]["scanned"]["total_scanned"] and "DEPENDENCY" not in kinds:
        verdict = "clean"
    else:
        verdict = "not scanned"
    return {"verdict": verdict, "findings": findings}


def fickling(path: Path, tmp: Path) -> dict:
    reports = []
    for i, member in enumerate(archives.pickles(path, tmp)):  # it only takes bare pickles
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
        calls = [d["OvertlyBadEval"] for d in details if "OvertlyBadEval" in d]
        return {"verdict": "malicious", "findings": calls}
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


UNREADABLE = {"S410", "S901", "S902", "S903", "S904", "S999"}  # modelaudit: damaged, mislabelled or too big


def modelaudit(path: Path, tmp: Path) -> dict:
    out = tmp / "modelaudit.json"
    proc = _run("modelaudit", "scan", path, "--format", "json", "--output", out, "--no-cache", "--no-triage")
    if not out.exists():
        return {"verdict": "error", "findings": [_last_line(proc.stderr or proc.stdout)]}
    report = json.loads(out.read_text())
    # Most deep networks have a tensor or two that start like some other format by chance.
    covered = set() if report["success"] else archives.raw_tensors(path) | archives.inner_archives(path)
    answer = parse_modelaudit(report, proc.returncode, covered)
    return answer | {"joblib": report["scanner_names"] == ["joblib"]}


def parse_modelaudit(report: dict, code: int, covered: set[str] = frozenset()) -> dict:
    """covered: members of the archive nobody has to worry about if ModelAudit gave up on them."""
    malicious, everyday, broken, warnings = [], [], [], []
    critical = False
    for issue in report["issues"]:
        if issue["severity"] not in ("critical", "warning"):
            continue
        rule, details = issue.get("rule_code"), issue.get("details") or {}
        name = details.get("import_reference") or ""
        critical |= issue["severity"] == "critical" and rule not in UNREADABLE
        if _everyday(rule, name, details):
            everyday.append(name or issue["message"])
        elif rule in UNREADABLE:
            broken.append(issue["message"])
        elif issue["severity"] == "critical":
            malicious.append(issue["message"])
        elif not PLAIN.fullmatch(name):
            warnings.append(name or issue["message"])

    # pytorch_binary is the fallback for bytes it doesn't recognise.
    understood = set(report["scanner_names"]) - {"pytorch_binary"}
    if malicious:
        answer = {"verdict": "malicious", "findings": malicious}
    elif broken or _missed_something(report, covered):
        answer = {"verdict": "error", "findings": broken or ["scan was incomplete"]}
    elif everyday or warnings:
        answer = {"verdict": "warning", "findings": list(dict.fromkeys(everyday + warnings))}
    else:
        answer = {"verdict": "clean" if understood else "not scanned", "findings": []}

    said = "malicious" if critical else "error" if broken or code == 2 else answer["verdict"]
    return answer if said == answer["verdict"] else answer | {"said": said}


def _everyday(rule: str | None, name: str, details: dict) -> bool:
    """Three things it calls critical are in files people save every day. A warning is enough for those."""
    # torch.save(model) names the class from the training script. The file can't bring code for it.
    if re.fullmatch(r"__main__\.\w+", name) and details.get("opcode") in ("NEWOBJ", "BUILD"):
        return True
    # TorchScript keeps source and call stack for its error messages. Any layer with an argument called
    # input is in there, and so is runpy if the script was started with python -m.
    if (details.get("pickle_filename") or "").endswith(".debug_pkl"):
        return rule == "S510" or details.get("source") == "bounded_raw_pickle_window"
    # Arrays are full of bytes that start like another pickle by chance. If there really is one, it names
    # what it calls. And it only runs if something else in the file loads it, which is a finding too.
    nested = any(key.startswith(("nested_", "max_nested_")) for key in details)
    calls = details.get("nested_has_execution_opcode") and not details.get("analysis_incomplete")
    return nested and not name and not calls


# Gaps that aren't any. ModelAudit wants to read the source of every function a pickle names, and gives up if
# that isn't installed here. The nested ones come with a finding of their own. The last two are about a format
# the file doesn't have, and about TorchScript code, which can't run Python.
NO_GAP = {
    "call_graph_source_unavailable",
    "nested_pickle_incomplete",
    "nested_probe_limit",
    "flax_msgpack_routing_incomplete",
    "jit_embedded_python_snippet_limit",
}
# These only pass on that something further in was incomplete. The notes say what.
PASSED_ON = {
    "pickle_analysis_incomplete",
    "zip_analysis_incomplete",
    "pytorch_zip_pickle_discovery_incomplete",
}


def _missed_something(report: dict, covered: set[str]) -> bool:
    """Is there a part of the file ModelAudit didn't get to see? The exit code hides that behind findings."""
    if report["success"]:
        return False
    gaps = list(_gaps(report))
    reasons = {r for f in report["file_metadata"].values() for r in f.get("scan_outcome_reasons") or ()}
    unexplained = reasons - PASSED_ON - {_reason(gap) for gap in gaps}
    if report["has_errors"] or unexplained or not gaps:
        return True
    return not all(_harmless(gap, covered) for gap in gaps)


def _gaps(report: dict):
    for issue in report["issues"]:
        details = issue.get("details") or {}
        if details.get("type") == "analysis_incomplete":  # its notes about TorchScript come wrapped
            details = details["details"]
        if issue["severity"] != "info" or details.get("security_check") == "file_type_validation":
            continue  # the second is about the name of the file, a .mar "should not be a zip" for example
        marked = details.get("analysis_incomplete") or details.get("scan_outcome_reason")
        if marked or issue.get("rule_code") in UNREADABLE:
            yield details


def _reason(gap: dict) -> str | None:
    return gap.get("notice_code") or gap.get("scan_outcome_reason") or gap.get("reason")


def _harmless(gap: dict, covered: set[str]) -> bool:
    outer = gap.get("zip_entry") or gap.get("mar_entry")
    members = [outer] if outer else gap.get("zip_entries") or [None]
    return covered.issuperset(members) or _reason(gap) in NO_GAP


SCANNERS = {
    "picklescan": picklescan,
    "modelscan": modelscan,
    "fickling": fickling,
    "modelaudit": modelaudit,
}


def ask_all(path: Path) -> dict:
    answers = {name: _ask(scanner, path) for name, scanner in SCANNERS.items()}
    # joblib puts raw arrays between the opcodes. ModelAudit steps over them, these two trip.
    if answers.get("modelaudit", {}).pop("joblib", False):
        for name in ("picklescan", "modelscan"):
            if answers[name]["verdict"] == "error":
                answers[name] = {"verdict": "not scanned", "findings": [], "said": "error"}
    return answers


def _ask(scanner, path: Path) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        try:
            return scanner(path, Path(tmp))
        except Exception as e:  # missing, crashed or timed out: never count that as clean
            return {"verdict": "error", "findings": [str(e)[:200]]}
