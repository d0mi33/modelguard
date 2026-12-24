import pytest

from api.report import ATLAS, generate_report

NAMES = ("picklescan", "modelscan", "fickling", "modelaudit")


def scan(verdict, findings=()):
    scanners = {n: {"verdict": verdict, "findings": list(findings)} for n in NAMES}
    return {"sha256": "ab" * 32, "verdict": verdict, "scanners": scanners}


def attack(rate):
    r = {"success_rate": rate, "n_targets": 50, "eps": 0.1}
    return {"evasion": r, "blackbox": r}


def verdict(*args):
    return generate_report("a1", "model.pt", *args)[1]


@pytest.mark.parametrize(
    ("file_scan", "expected"),
    [
        (scan("clean"), "PASS"),
        (scan("warning"), "WARN"),
        (scan("malicious"), "FAIL"),
        (scan("incomplete"), "INCOMPLETE"),
        (scan("not scanned"), "INCOMPLETE"),
        ({"error": "job left no result"}, "INCOMPLETE"),
        (None, "INCOMPLETE"),
    ],
)
def test_verdict_follows_the_file_scan(file_scan, expected):
    assert verdict(file_scan) == expected


@pytest.mark.parametrize(("rate", "expected"), [(0.05, "PASS"), (0.3, "WARN"), (0.9, "FAIL")])
def test_verdict_follows_the_attack(rate, expected):
    assert verdict(scan("clean"), attack(rate)) == expected


def test_failed_attack_run_is_not_a_pass():
    assert verdict(scan("clean"), {"error": "wrong architecture"}) == "INCOMPLETE"


def test_summary_names_the_scanners_and_the_call():
    _, _, summary, findings = generate_report("a1", "m.pt", scan("malicious", ["posix.system"]))
    assert summary == "called malicious by picklescan, modelscan, fickling, modelaudit (posix.system)"
    assert findings[0]["atlas_id"] == ATLAS["malicious"][0] == "AML.T0011.000"


def test_payload_text_stays_inside_code_ticks():
    text = generate_report("a1", "m.pt", scan("malicious", ["system('`|![x](http://evil)\n# hi')"]))[0]
    assert "\n# hi" not in text
    assert "`system(''/![x](http://evil) # hi')`" in text


def test_membership_leak():
    leak = {"auc": 0.7, "tpr_at_1pct_fpr": 0.2}
    _, result, _, findings = generate_report("a1", "m.pt", scan("clean"), attack(0.0), leak)
    assert result == "WARN"
    assert findings[0]["atlas_id"] == "AML.T0024.000"
