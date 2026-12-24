"""Turn raw results into findings, a verdict and a markdown report."""

from __future__ import annotations

import re
from datetime import datetime, timezone

ATLAS = {
    "malicious": ("AML.T0011.000", "User Execution: Unsafe AI Artifacts"),
    "suspicious": ("AML.T0010.003", "AI Supply Chain Compromise: Model"),
    "evasion": ("AML.T0015", "Evade AI Model"),
    "blackbox": ("AML.T0040", "AI Model Inference API Access"),
    "membership": ("AML.T0024.000", "Exfiltration via AI Inference API: Infer Training Data Membership"),
}


def generate_report(
    scan_id: str,
    model_name: str,
    file_scan: dict | None,
    adversarial: dict | None = None,
    membership: dict | None = None,
) -> tuple[str, str, str, list[dict]]:
    """Return the report text, the verdict, a one line summary and the findings."""
    findings, gaps, ran = [], [], []

    _check_file(file_scan, findings, gaps, ran)
    _check_adversarial(adversarial, findings, gaps, ran)
    _check_membership(membership, findings, gaps, ran)

    if any(f["severity"] in ("Critical", "High") for f in findings):
        verdict = "FAIL"
    elif gaps:
        verdict = "INCOMPLETE"
    else:
        verdict = "WARN" if findings else "PASS"

    if verdict == "INCOMPLETE":
        summary = gaps[0]
    else:
        summary = findings[0]["finding"] if findings else "nothing found"

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# ModelGuard report",
        "",
        "| | |",
        "|---|---|",
        f"| Verdict | **{verdict}** |",
        f"| Model | {_code(model_name)} |",
        f"| SHA-256 | {_code((file_scan or {}).get('sha256', 'unknown'))} |",
        f"| Scan | {_code(scan_id)} |",
        f"| Date | {now} |",
        "",
    ]
    if findings:
        lines += ["## Findings", "", "| Severity | Finding | MITRE ATLAS |", "|---|---|---|"]
        lines += [
            f"| {f['severity']} | {f['finding']} | {f['atlas_id']} {f['atlas_technique']} |" for f in findings
        ]
        lines.append("")
    if gaps:
        lines += ["## Not checked", ""] + [f"- {g}" for g in gaps] + [""]
    lines += ["## What ran", "", "| Check | Result | Detail |", "|---|---|---|"]
    lines += [f"| {check} | {result} | {detail} |" for check, result, detail in ran]
    return "\n".join(lines) + "\n", verdict, summary, findings


def _check_file(scan: dict | None, findings: list, gaps: list, ran: list) -> None:
    if not scan:
        gaps.append("the file was not scanned")
        return
    if "error" in scan:
        gaps.append(f"file scan failed, {scan['error']}")
        return

    for name, r in scan["scanners"].items():
        ran.append((name, r["verdict"], " ".join(_code(f) for f in r["findings"][:3])))

    def by(verdict):
        return ", ".join(n for n, r in scan["scanners"].items() if r["verdict"] == verdict)

    if scan["verdict"] == "malicious":
        calls = [f for r in scan["scanners"].values() if r["verdict"] == "malicious" for f in r["findings"]]
        call = next((f" ({c})" for c in calls if re.fullmatch(r"[\w.]{1,80}", c)), "")
        findings.append(_finding("malicious", "Critical", f"called malicious by {by('malicious')}{call}"))
    elif scan["verdict"] == "warning":
        findings.append(
            _finding("suspicious", "Medium", f"holds more than plain weights, says {by('warning')}")
        )
    elif scan["verdict"] == "incomplete":
        gaps.append(f"the file could not be read to the end by {by('error')}")
    elif scan["verdict"] != "clean":
        gaps.append("no scanner understands this file format")


def _check_adversarial(result: dict | None, findings: list, gaps: list, ran: list) -> None:
    if result is None:
        ran.append(("adversarial tests", "not run", "no data file, or switched off"))
        return
    if "error" in result:
        gaps.append(f"adversarial tests failed, {result['error']}")
        return

    for kind, label in (("evasion", "white-box evasion"), ("blackbox", "black-box evasion")):
        r = result[kind]
        rate = r["success_rate"]
        ran.append((label, f"{rate:.0%} flipped", f"{r['n_targets']} samples, eps {r['eps']}"))
        if rate > 0.1:
            severity = "High" if rate > 0.5 else "Medium"
            findings.append(_finding(kind, severity, f"{label} flips {rate:.0%} of detected samples"))


def _check_membership(result: dict | None, findings: list, gaps: list, ran: list) -> None:
    if result is None:
        return
    tpr = result["tpr_at_1pct_fpr"]
    ran.append(("membership inference", f"AUC {result['auc']:.2f}", f"{tpr:.1%} TPR at 1% FPR"))
    if tpr > 0.05:
        findings.append(
            _finding("membership", "Medium", f"training records can be told apart, {tpr:.1%} TPR at 1% FPR")
        )


def _finding(kind: str, severity: str, text: str) -> dict:
    atlas_id, technique = ATLAS[kind]
    return {"severity": severity, "finding": text, "atlas_id": atlas_id, "atlas_technique": technique}


def _code(text: str) -> str:
    """Scanner output quotes the model file, so keep it from breaking out into the report's markdown."""
    text = " ".join(str(text).replace("`", "'").replace("|", "/").split())
    return f"`{text[:120]}`"
