
from __future__ import annotations

from datetime import datetime, timezone

ATLAS_MAP = {
    "malicious_file": {
        "id": "AML.T0011.000",
        "technique": "User Execution: Unsafe AI Artifacts",
        "severity": "Critical",
    },
    "evasion": {
        "id": "AML.T0015",
        "technique": "Evade AI Model",
        "severity": "High",
    },
    "blackbox_evasion": {
        "id": "AML.T0040",
        "technique": "AI Model Inference API Access",
        "severity": "High",
    },
    "membership_leak": {
        "id": "AML.T0137.000",
        "technique": "Infer Membership",
        "severity": "Medium",
    },
    "poisoning_vulnerable": {
        "id": "AML.T0020",
        "technique": "Training Data Poisoning",
        "severity": "High",
    },
    "supply_chain": {
        "id": "AML.T0010.003",
        "technique": "Supply Chain Compromise: Model Repository",
        "severity": "Critical",
    },
}


def generate_report(scan_id: str, model_name: str, file_scan: dict | None,
                    adversarial: dict | None, membership: dict | None) -> str:

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    findings = []
    atlas_ids = []

    lines = [
        f"# ModelGuard security report",
        f"",
        f"**Scan ID:** `{scan_id}`  ",
        f"**Model:** `{model_name}`  ",
        f"**Date:** {now}  ",
        f"",
        f"## Summary",
        f"",
    ]


    if file_scan:
        for fname, result in file_scan.get("files", {}).items():
            verdict = result.get("verdict", "unknown")
            if verdict == "malicious":
                atlas = ATLAS_MAP["malicious_file"]
                findings.append({
                    "finding": f"Malicious payload detected in `{fname}`",
                    "atlas_id": atlas["id"],
                    "atlas_technique": atlas["technique"],
                    "severity": atlas["severity"],
                    "detail": _scanner_detail(result),
                })
                atlas_ids.append(atlas["id"])
            elif verdict == "warning":
                atlas = ATLAS_MAP["supply_chain"]
                findings.append({
                    "finding": f"Warning on `{fname}`: suspicious content detected",
                    "atlas_id": atlas["id"],
                    "atlas_technique": atlas["technique"],
                    "severity": "Medium",
                    "detail": _scanner_detail(result),
                })
                atlas_ids.append(atlas["id"])


    if adversarial:
        evasion = adversarial.get("evasion", {})
        success_rate = evasion.get("constrained_success_rate", 0)
        if success_rate > 0.5:
            atlas = ATLAS_MAP["evasion"]
            findings.append({
                "finding": f"Model is {success_rate*100:.0f}% evadable under constrained attacks",
                "atlas_id": atlas["id"],
                "atlas_technique": atlas["technique"],
                "severity": atlas["severity"],
                "detail": _evasion_detail(evasion),
            })
            atlas_ids.append(atlas["id"])
        elif success_rate > 0.1:
            findings.append({
                "finding": f"Model shows partial evasion vulnerability ({success_rate*100:.0f}%)",
                "atlas_id": "AML.T0015",
                "atlas_technique": "Evade AI Model",
                "severity": "Medium",
                "detail": _evasion_detail(evasion),
            })
            atlas_ids.append("AML.T0015")

        bb = adversarial.get("blackbox", {})
        if bb.get("success_at_budget", 0) > 0.5:
            atlas = ATLAS_MAP["blackbox_evasion"]
            findings.append({
                "finding": f"Black-box evasion succeeds {bb['success_at_budget']*100:.0f}% within query budget",
                "atlas_id": atlas["id"],
                "atlas_technique": atlas["technique"],
                "severity": atlas["severity"],
                "detail": f"Budget: {bb.get('budget', '?')} queries. "
                          f"Score-guided: {bb.get('score_success', 0)*100:.0f}%. "
                          f"Label-only: {bb.get('label_success', 0)*100:.0f}%.",
            })
            atlas_ids.append(atlas["id"])


    if membership:
        tpr = membership.get("tpr_at_1pct_fpr", 0)
        if tpr > 0.05:
            atlas = ATLAS_MAP["membership_leak"]
            findings.append({
                "finding": f"Membership inference leaks at {tpr*100:.1f}% TPR at 1% FPR",
                "atlas_id": atlas["id"],
                "atlas_technique": atlas["technique"],
                "severity": atlas["severity"],
                "detail": f"AUC: {membership.get('auc', 0):.3f}.",
            })
            atlas_ids.append(atlas["id"])

    # Build the summary
    if not findings:
        verdict = "PASS"
        lines.append("**Verdict: PASS** — no critical or high findings.")
    else:
        severities = [f["severity"] for f in findings]
        if "Critical" in severities:
            verdict = "FAIL"
        elif "High" in severities:
            verdict = "FAIL"
        else:
            verdict = "WARN"
        lines.append(f"**Verdict: {verdict}** — {len(findings)} finding(s).")

    lines.append("")
    lines.append(f"| # | Finding | MITRE ATLAS | Severity |")
    lines.append(f"|---|---------|-------------|----------|")
    for i, f in enumerate(findings, 1):
        lines.append(f"| {i} | {f['finding']} | {f['atlas_id']} {f['atlas_technique']} | {f['severity']} |")

    lines.append("")
    lines.append("## Details")
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines.append(f"### Finding {i}: {f['finding']}")
        lines.append(f"")
        lines.append(f"**MITRE ATLAS:** {f['atlas_id']} — {f['atlas_technique']}  ")
        lines.append(f"**Severity:** {f['severity']}  ")
        lines.append(f"")
        lines.append(f"{f['detail']}")
        lines.append(f"")

    lines.append("---")
    lines.append(f"*Generated by ModelGuard v0.1.0*")

    return "\n".join(lines), verdict, findings, atlas_ids


def _scanner_detail(result: dict) -> str:
    parts = []
    for scanner_name in ["picklescan", "modelscan", "fickling", "modelaudit"]:
        r = result.get("scanners", {}).get(scanner_name, {})
        v = r.get("verdict", "not run")
        parts.append(f"- **{scanner_name}:** {v}")
        for f in r.get("findings", []):
            parts.append(f"  - {f}")
    return "\n".join(parts)


def _evasion_detail(evasion: dict) -> str:
    parts = [
        f"- Constrained success: {evasion.get('constrained_success_rate', 0)*100:.1f}%",
        f"- Unconstrained success: {evasion.get('unconstrained_success_rate', 0)*100:.1f}%",
        f"- Targets tested: {evasion.get('n_targets', '?')}",
    ]
    if "median_edits" in evasion:
        parts.append(f"- Median edits to evade: {evasion['median_edits']}")
    return "\n".join(parts)
