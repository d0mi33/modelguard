import pytest

from api.report import ATLAS, generate_report

NAMES = ("picklescan", "modelscan", "fickling", "modelaudit")


def scan(verdict, findings=()):
    scanners = {n: {"verdict": verdict, "findings": list(findings)} for n in NAMES}
    return {"sha256": "ab" * 32, "verdict": verdict, "scanners": scanners}


def attack(rate, leak=0.0):
    r = {"success_rate": rate, "n_targets": 50, "eps": 0.1}
    return {"evasion": r, "blackbox": r, "membership": {"auc": 0.7, "tpr_at_1pct_fpr": leak}}


def report(*results, **limits):
    config = {"max_evasion": None, "max_leak": None} | limits
    record = {"scan_id": "a1", "model_name": "model.pt", "sha256": "ab" * 32, "config": config}
    return generate_report(record, *results)


def verdict(*results, **limits):
    return report(*results, **limits)[1]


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


def test_attacks_only_fail_a_model_when_there_is_a_limit():
    assert verdict(scan("clean"), attack(0.9, leak=0.9)) == "PASS"
    assert verdict(scan("clean"), attack(0.3), max_evasion=0.3) == "PASS"
    assert verdict(scan("clean"), attack(0.4), max_evasion=0.3) == "FAIL"
    assert verdict(scan("clean"), attack(0.0), max_evasion=0) == "PASS"
    assert verdict(scan("clean"), attack(0.9, leak=0.2), max_leak=0.1) == "FAIL"


def test_failed_attack_run_is_not_a_pass():
    failed = report(scan("clean"), {"error": "it said `![x](http://evil)`"})
    assert failed[1:3] == ("INCOMPLETE", "the attacks failed, `it said '![x](http://evil)'`")


def test_summary_names_the_scanners_and_the_call():
    _, _, summary, findings = report(scan("malicious", ["posix.system"]))
    assert summary == "called malicious by picklescan, modelscan, fickling, modelaudit (posix.system)"
    assert findings[0]["atlas_id"] == ATLAS["malicious"][0] == "AML.T0011.000"


def test_a_warning_names_what_the_file_calls():
    calls = ["a.b", "c.d", "e.f", "g.h", "some longer sentence"]
    summary = report(scan("warning", calls))[2]
    assert summary.startswith("holds more than plain weights, says picklescan")
    assert summary.endswith("(a.b, c.d, e.f and 1 more)")


def test_why_a_file_was_not_read_is_in_the_summary():
    unread = {"verdict": "incomplete", "scanners": {}, "error": "this is a Git LFS pointer"}
    assert report(unread)[1:3] == ("INCOMPLETE", "the file could not be scanned, `this is a Git LFS pointer`")


def test_report_shows_where_a_scanner_was_overruled():
    file_scan = scan("warning", ["__main__.Net"])
    file_scan["scanners"]["modelaudit"]["said"] = "malicious"
    assert "| modelaudit | warning (it said malicious) | `__main__.Net` " in report(file_scan)[0]


def test_tables_line_up():
    tables = [part for part in report(scan("malicious", ["posix.system"]))[0].split("\n\n") if part[0] == "|"]
    assert len(tables) == 3
    for table in tables:
        assert len({tuple(i for i, c in enumerate(line) if c == "|") for line in table.splitlines()}) == 1


def test_payload_text_stays_inside_code_ticks():
    text = report(scan("malicious", ["system('`|![x](http://evil)\n# hi')"]))[0]
    assert "\n# hi" not in text
    assert "`system(''/![x](http://evil) # hi')`" in text


def test_membership_leak():
    findings = report(scan("clean"), attack(0.0, leak=0.2), max_leak=0.1)[3]
    assert findings[0]["atlas_id"] == "AML.T0024.000"
