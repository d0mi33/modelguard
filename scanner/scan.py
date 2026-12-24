"""Run four open source scanners on one model file and combine their answers."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path

from .archives import with_inner_archives
from .tools import SCANNERS, ask_all

# From good to bad. "unsure" and "not scanned" say nothing, so any real answer beats them.
ANSWERS = ("not scanned", "unsure", "clean", "warning", "error", "malicious")
VERDICTS = ("clean", "warning", "not scanned", "incomplete", "malicious")


def overall(answers: dict) -> str:
    verdicts = {a["verdict"] for a in answers.values()}
    # Fickling distrusts whole modules, argparse for one, so alone it is only good for a warning.
    if any(a["verdict"] == "malicious" for name, a in answers.items() if name != "fickling"):
        return "malicious"
    if "error" in verdicts:
        return "incomplete"
    if verdicts & {"malicious", "warning"}:
        return "warning"
    return "clean" if "clean" in verdicts else "not scanned"


def scan_file(path: Path) -> dict:
    with path.open("rb") as f:
        result = {"model": path.name, "sha256": hashlib.file_digest(f, "sha256").hexdigest()}
        f.seek(0)
        if f.read(24) == b"version https://git-lfs.":
            return result | _unread("this is a Git LFS pointer, not the model itself")
    with tempfile.TemporaryDirectory() as tmp:
        try:
            parts = with_inner_archives(path, Path(tmp))
        except Exception as e:  # a damaged or encrypted archive, or one that unpacks to far too much
            return result | _unread(str(e)[:200])
        scans = [ask_all(part) for part in parts]
    # Each part needs a verdict of its own, or a clean one could cover for one nobody understood.
    return result | {
        "verdict": max(map(overall, scans), key=VERDICTS.index),
        "scanners": {
            name: max((scan[name] for scan in scans), key=lambda a: ANSWERS.index(a["verdict"]))
            for name in SCANNERS
        },
    }


def _unread(why: str) -> dict:
    return {"verdict": "incomplete", "scanners": {}, "error": why}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--output", type=Path, help="where to write the result as JSON")
    parser.add_argument("--exit-code", action="store_true", help="exit 1 unless the file is clean")
    parser.add_argument("--allow-warnings", action="store_true", help="with --exit-code, let warnings pass")
    args = parser.parse_args()

    if not args.model.is_file():
        sys.exit(f"no such file: {args.model}")

    result = scan_file(args.model)
    for name, answer in result["scanners"].items():
        said = f"(it said {answer['said']}) " if "said" in answer else ""
        print(f"{name:<12}{answer['verdict']:<13}{said}{'; '.join(answer['findings'])[:120]}".rstrip())
    print(f"{'overall':<12}{result['verdict']:<13}{result.get('error', '')}".rstrip())

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        partial = args.output.with_suffix(".tmp")
        partial.write_text(json.dumps(result, indent=2))
        partial.replace(args.output)

    fine = ("clean", "warning") if args.allow_warnings else ("clean",)
    if args.exit_code and result["verdict"] not in fine:
        sys.exit(1)


if __name__ == "__main__":
    main()
