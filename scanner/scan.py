
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ENV = {**os.environ, "PROMPTFOO_DISABLE_TELEMETRY": "1", "NO_ANALYTICS": "1", "DO_NOT_TRACK": "1"}


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=ENV, capture_output=True, text=True, timeout=timeout)


def parse_picklescan(stdout: str, returncode: int) -> dict:
    def num(label):
        m = re.search(rf"{label}:\s*(\d+)", stdout)
        return int(m.group(1)) if m else None

    infected = num("Infected files")
    dangerous = num("Dangerous globals")
    suspicious = num("Suspicious globals")
    findings = re.findall(r"dangerous import '([^']+)'", stdout)
    if infected is None:
        verdict = "error"
    elif dangerous:
        verdict = "malicious"
    elif suspicious:
        verdict = "warning"
    else:
        verdict = "clean"
    return {"verdict": verdict, "dangerous_globals": dangerous, "suspicious_globals": suspicious,
            "findings": findings, "exit_code": returncode}


def parse_modelscan(stdout: str, returncode: int) -> dict:
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError:
        return {"verdict": "error", "raw": stdout[:500], "exit_code": returncode}

    sev = report.get("summary", {}).get("total_issues_by_severity", {})
    scanned = report.get("summary", {}).get("scanned", {}).get("total_scanned", 0)
    if sev.get("CRITICAL", 0) or sev.get("HIGH", 0):
        verdict = "malicious"
    elif sev.get("MEDIUM", 0) or sev.get("LOW", 0):
        verdict = "warning"
    elif scanned == 0:
        verdict = "not scanned"
    else:
        verdict = "clean"
    findings = [f"{i.get('severity')}: {i.get('module')}.{i.get('operator')}"
                for i in report.get("issues", [])]
    return {"verdict": verdict, "issues_by_severity": sev, "files_scanned": scanned,
            "findings": findings, "exit_code": returncode}


def parse_fickling(stdout: str, returncode: int) -> dict:
    if "No pickle files detected" in stdout:
        return {"verdict": "not scanned", "exit_code": returncode}
    malicious = "severity: HIGH" in stdout.lower() or "dangerous" in stdout.lower()
    if malicious:
        verdict = "malicious"
    elif "suspicious" in stdout.lower() or "warning" in stdout.lower():
        verdict = "warning"
    elif returncode == 0:
        verdict = "clean"
    else:
        verdict = "error"
    return {"verdict": verdict, "raw": stdout[:1000], "exit_code": returncode}


def parse_modelaudit(stdout: str, returncode: int) -> dict:
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError:
        return {"verdict": "error", "raw": stdout[:500], "exit_code": returncode}

    findings = report if isinstance(report, list) else report.get("results", [])
    severities = [f.get("severity", "").upper() for f in findings if isinstance(f, dict)]
    if "CRITICAL" in severities or "HIGH" in severities:
        verdict = "malicious"
    elif "MEDIUM" in severities or "WARNING" in severities:
        verdict = "warning"
    elif not findings:
        verdict = "clean"
    else:
        verdict = "warning"
    summary = [f"{f.get('severity', '?')}: {f.get('message', str(f))[:90]}"
               for f in findings if isinstance(f, dict)]
    return {"verdict": verdict, "findings": summary, "exit_code": returncode}


SCANNERS = {
    "picklescan": {
        "cmd": lambda path: ["picklescan", "-p", str(path)],
        "parser": parse_picklescan,
    },
    "modelscan": {
        "cmd": lambda path: ["modelscan", "scan", "-p", str(path), "-r", "json"],
        "parser": parse_modelscan,
    },
    "fickling": {
        "cmd": lambda path: ["fickling", "--scan", str(path)],
        "parser": parse_fickling,
    },
    "modelaudit": {
        "cmd": lambda path: ["modelaudit", str(path), "--json"],
        "parser": parse_modelaudit,
    },
}


def scan_file(model_path: Path) -> dict:

    results = {}
    overall_verdict = "clean"

    for name, spec in SCANNERS.items():
        try:
            cmd = spec["cmd"](model_path)
            proc = _run(cmd, timeout=300)
            result = spec["parser"](proc.stdout, proc.returncode)
        except FileNotFoundError:
            result = {"verdict": "not installed", "findings": []}
        except subprocess.TimeoutExpired:
            result = {"verdict": "timeout", "findings": []}
        except Exception as e:
            result = {"verdict": "error", "error": str(e)}

        results[name] = result

        # Escalate overall verdict
        v = result.get("verdict", "error")
        if v == "malicious":
            overall_verdict = "malicious"
        elif v == "warning" and overall_verdict == "clean":
            overall_verdict = "warning"

    return {"verdict": overall_verdict, "scanners": results}


def main():
    parser = argparse.ArgumentParser(description="ModelGuard file scanner")
    parser.add_argument("--model", required=True, help="Path to model file")
    parser.add_argument("--output", required=True, help="Path to write results JSON")
    parser.add_argument("--config", default="{}", help="JSON config string")
    args = parser.parse_args()

    model_path = Path(args.model)
    if not model_path.exists():
        print(f"Error: model file not found: {model_path}", file=sys.stderr)
        sys.exit(1)

    print(f"Scanning {model_path.name}...")
    result = scan_file(model_path)

    output = {"files": {model_path.name: result}}
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(output, indent=2))
    print(f"Results written to {out_path}")
    print(f"Verdict: {result['verdict']}")

    sys.exit(0 if result["verdict"] != "malicious" else 1)


if __name__ == "__main__":
    main()
