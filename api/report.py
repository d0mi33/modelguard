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
    scan: dict, file_scan: dict | None, test: dict | None = None
) -> tuple[str, str, str, list[dict]]:
    """Return the report text, the verdict, a one line summary and the findings."""
    findings, gaps, ran = [], [], []
    _check_file(file_scan, findings, gaps, ran)
    _check_attacks(test, scan["config"], findings, gaps, ran)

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
        f"| Model | {_code(scan['model_name'])} |",
        f"| SHA-256 | {_code(scan['sha256'])} |",
        f"| Scan | {_code(scan['scan_id'])} |",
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


def _check_file(result: dict | None, findings: list, gaps: list, ran: list) -> None:
    if not result:
        gaps.append("the file was not scanned")
        return
    if "error" in result:
        gaps.append(f"the file could not be scanned, {result['error']}")
        return

    for name, r in result["scanners"].items():
        said = f" (it said {r['said']})" if "said" in r else ""
        ran.append((name, r["verdict"] + said, " ".join(_code(f) for f in r["findings"][:3])))

    def by(*verdicts):
        return ", ".join(n for n, r in result["scanners"].items() if r["verdict"] in verdicts)

    if result["verdict"] == "malicious":
        text = f"called malicious by {by('malicious')}{_calls(result, 'malicious', 1)}"
        findings.append(_finding("malicious", "Critical", text))
    elif result["verdict"] == "warning":
        text = (
            f"holds more than plain weights, says {by('warning', 'malicious')}{_calls(result, 'warning', 3)}"
        )
        findings.append(_finding("suspicious", "Medium", text))
    elif result["verdict"] == "incomplete":
        gaps.append(f"the file could not be read to the end by {by('error')}")
    elif result["verdict"] != "clean":
        gaps.append("no scanner understands this file format")


def _calls(result: dict, verdict: str, show: int) -> str:
    """What the file wants to call, as far as the scanners named it."""
    found = [f for r in result["scanners"].values() if r["verdict"] == verdict for f in r["findings"]]
    names = list(dict.fromkeys(f for f in found if re.fullmatch(r"[\w.]{1,80}", f)))
    if not names:
        return ""
    more = f" and {len(names) - show} more" if len(names) > show and show > 1 else ""
    return f" ({', '.join(names[:show])}{more})"


def _check_attacks(result: dict | None, config: dict, findings: list, gaps: list, ran: list) -> None:
    if result is None:
        ran.append(("attacks", "not run", "no data file, or switched off"))
        return
    if "error" in result:
        gaps.append(f"the attacks failed, {result['error']}")
        return

    limit = config["max_evasion"]
    for kind, label in (("evasion", "white-box evasion"), ("blackbox", "black-box evasion")):
        r = result[kind]
        rate = r["success_rate"]
        ran.append((label, f"{rate:.0%} flipped", f"{r['n_targets']} samples, eps {r['eps']}"))
        if limit is not None and rate > limit:
            findings.append(_finding(kind, "High", f"{label} flips {rate:.0%}, the limit is {limit:.0%}"))

    if "membership" not in result:
        return
    limit, r = config["max_leak"], result["membership"]
    rate = r["tpr_at_1pct_fpr"]
    ran.append(("membership inference", f"AUC {r['auc']:.2f}", f"{rate:.1%} TPR at 1% FPR"))
    if limit is not None and rate > limit:
        text = f"{rate:.1%} of the training records stand out, the limit is {limit:.1%}"
        findings.append(_finding("membership", "High", text))


def _finding(kind: str, severity: str, text: str) -> dict:
    atlas_id, technique = ATLAS[kind]
    return {"severity": severity, "finding": text, "atlas_id": atlas_id, "atlas_technique": technique}


def _code(text: str) -> str:
    """Scanner output quotes the model file, so keep it from breaking out into the report's markdown."""
    text = " ".join(str(text).replace("`", "'").replace("|", "/").split())
    return f"`{text[:120]}`"
