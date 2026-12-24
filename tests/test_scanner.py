import json
import pickle
import shutil
import struct
import warnings
import zipfile
from pathlib import Path

import pytest

from scanner import archives, scan, tools

from . import samples

EXAMPLES = Path("examples")


def test_one_bad_answer_is_enough():
    results = {"a": {"verdict": "clean"}, "b": {"verdict": "error"}, "c": {"verdict": "malicious"}}
    assert scan.overall(results) == "malicious"


def test_fickling_alone_is_a_warning():
    results = {"modelaudit": {"verdict": "clean"}, "fickling": {"verdict": "malicious"}}
    assert scan.overall(results) == "warning"
    assert scan.overall(results | {"picklescan": {"verdict": "error"}}) == "incomplete"


def test_unsure_and_not_scanned_do_not_add_up_to_clean():
    assert scan.overall({"a": {"verdict": "unsure"}, "b": {"verdict": "not scanned"}}) == "not scanned"


def answers(verdict):
    return lambda path, tmp: {"verdict": verdict, "findings": []}


def test_a_crashed_scanner_is_never_clean(tmp_path, monkeypatch):
    def crash(path, tmp):
        raise TimeoutError("too slow")

    monkeypatch.setitem(tools.SCANNERS, "picklescan", crash)
    for name in ("modelscan", "fickling", "modelaudit"):
        monkeypatch.setitem(tools.SCANNERS, name, answers("clean"))
    result = scan.scan_file(samples.clean(tmp_path))
    assert result["verdict"] == "incomplete"
    assert result["scanners"]["picklescan"] == {"verdict": "error", "findings": ["too slow"]}


def test_every_archive_inside_needs_its_own_verdict(tmp_path, monkeypatch):
    path = tmp_path / "outer.mar"
    with zipfile.ZipFile(path, "w") as archive:
        archive.write(samples.clean(tmp_path), "model.pt")

    def only_the_outer_one(part, tmp):
        return {"verdict": "clean" if part == path else "not scanned", "findings": []}

    for name in tools.SCANNERS:
        monkeypatch.setitem(tools.SCANNERS, name, only_the_outer_one)
    assert scan.scan_file(path)["verdict"] == "not scanned"


def test_archive_that_unpacks_to_too_much(tmp_path, monkeypatch):
    monkeypatch.setattr(archives, "MAX_ARCHIVES", 1000)
    with zipfile.ZipFile(tmp_path / "inner.zip", "w") as inner:
        inner.writestr("zeros", bytes(100_000))
    path = tmp_path / "bomb.pt"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(tmp_path / "inner.zip", "inner.zip")
    assert path.stat().st_size < 1000
    result = scan.scan_file(path)
    assert result["verdict"] == "incomplete"
    assert "unpacks to more than" in result["error"]


def test_git_lfs_pointer(tmp_path):
    path = tmp_path / "m.pt"
    path.write_text("version https://git-lfs.github.com/spec/v1\noid sha256:4d7a\nsize 117\n")
    result = scan.scan_file(path)
    assert (result["verdict"], result["error"]) == (
        "incomplete",
        "this is a Git LFS pointer, not the model itself",
    )


def modelaudit(*issues, code=1, reasons=(), covered=(), scanner="pickle", errors=False):
    report = {
        "issues": list(issues),
        "scanner_names": [scanner],
        "success": not reasons and code != 2,
        "has_errors": errors,
        "file_metadata": {"m": {"scan_outcome_reasons": list(reasons)} if reasons else {}},
    }
    return tools.parse_modelaudit(report, code, set(covered))


def issue(severity, rule=None, **details):
    return {"severity": severity, "rule_code": rule, "message": "m", "details": details}


TEXT_SEARCH = {"source": "bounded_raw_pickle_window"}


def test_modelaudit_exit_codes():
    assert modelaudit(code=0) == {"verdict": "clean", "findings": []}
    assert modelaudit(code=2)["verdict"] == "error"
    assert modelaudit(code=2, reasons=["something_new"])["verdict"] == "error"
    assert modelaudit(code=0, scanner="pytorch_binary")["verdict"] == "not scanned"


PICKLE, ZIP = "pickle_analysis_incomplete", "zip_analysis_incomplete"


@pytest.mark.parametrize(
    ("reason", "gap"),
    [
        (
            "pytorch_zip_pickle_discovery_incomplete",
            {"zip_entries": ["m/data/3"], "analysis_incomplete": True},
        ),
        (
            "xgboost_routing_incomplete",
            {"zip_entry": "m/data/3", "scan_outcome_reason": "xgboost_routing_incomplete"},
        ),
    ],
)
def test_modelaudit_gives_up_on_a_tensor(reason, gap):
    note, covered = issue("info", **gap), ["m/data/3"]
    assert modelaudit(note, code=2, reasons=[reason, ZIP], covered=covered)["verdict"] == "clean"
    assert modelaudit(note, code=2, reasons=[reason, ZIP], covered=["m/data/4"])["verdict"] == "error"
    assert modelaudit(note, code=2, reasons=[reason, "x"], covered=covered)["verdict"] == "error"
    assert modelaudit(note, code=2, reasons=[reason], covered=covered, errors=True)["verdict"] == "error"
    trap = issue("critical", import_reference="posix.system", opcode="REDUCE")
    assert modelaudit(note, trap, reasons=[reason], covered=covered)["verdict"] == "malicious"


@pytest.mark.parametrize(
    ("rule", "gap", "verdict"),
    [
        ("S902", {"notice_code": "call_graph_source_unavailable"}, "clean"),
        ("S902", {"notice_code": "parse_incomplete"}, "error"),
        ("S902", {"exception": "bad zip"}, "error"),
        (None, {"scan_outcome_reason": "something_new"}, "error"),
        ("S901", {"security_check": "file_type_validation"}, "error"),
    ],
)
def test_a_warning_does_not_hide_what_modelaudit_missed(rule, gap, verdict):
    """Any warning turns its exit code from 2 to 1, and without PyTorch every checkpoint gets one."""
    plain = issue("warning", import_reference="torch._utils._rebuild_tensor_v2")
    for reasons in ([PICKLE], [PICKLE, ZIP]):
        assert modelaudit(plain, issue("info", rule, **gap), reasons=reasons)["verdict"] == verdict
        assert modelaudit(plain, reasons=reasons)["verdict"] == "error"


@pytest.mark.parametrize("key", ["zip_entry", "mar_entry"])
def test_modelaudit_gives_up_inside_an_archive_that_gets_its_own_scan(key):
    gap = {key: "model.pt", "zip_entries": ["m/data/3"], "analysis_incomplete": True}
    assert modelaudit(issue("info", **gap), reasons=[PICKLE], covered=["model.pt"])["verdict"] == "clean"
    assert modelaudit(issue("info", **gap), reasons=[PICKLE], covered=["m/data/3"])["verdict"] == "error"


def test_modelaudit_skips_what_unpacks_to_too_much():
    assert modelaudit(issue("warning", "S410"), reasons=[ZIP])["verdict"] == "error"


@pytest.mark.parametrize(
    ("details", "verdict"),
    [
        ({"import_reference": "__main__.Net", "opcode": "NEWOBJ"}, "warning"),
        ({"import_reference": "__main__.Net", "opcode": "REDUCE"}, "malicious"),
        ({"import_reference": "__main__.os.system", "opcode": "NEWOBJ"}, "malicious"),
        ({"import_reference": "posix.system", "opcode": "NEWOBJ"}, "malicious"),
        ({"rule": "S510", "pickle_filename": "m/code/m.py.debug_pkl"}, "warning"),
        ({"rule": "S510", "pickle_filename": "m/data.pkl"}, "malicious"),
        ({"rule": "S201", "pickle_filename": "m/code/m.py.debug_pkl", **TEXT_SEARCH}, "warning"),
        ({"rule": "S201", "pickle_filename": "m/code/m.py.debug_pkl"}, "malicious"),
        ({"rule": "S201", "pickle_filename": "m/data.pkl", **TEXT_SEARCH}, "malicious"),
        ({"rule": "S213", "nested_status": "inconclusive", "analysis_incomplete": True}, "warning"),
        ({"rule": "S213", "nested_has_execution_opcode": True, "analysis_incomplete": True}, "warning"),
        ({"rule": "S213", "nested_has_execution_opcode": True, "analysis_incomplete": False}, "malicious"),
        ({"rule": "S201", "nested_rule_code": "S201", "import_reference": "posix.system"}, "malicious"),
    ],
)
def test_modelaudit_is_overruled_on_three_things_only(details, verdict):
    answer = modelaudit(issue("critical", **details))
    assert answer["verdict"] == verdict
    assert answer.get("said", answer["verdict"]) == "malicious"


def test_inner_archives(tmp_path):
    inner = samples.clean(tmp_path).read_bytes()
    path = tmp_path / "outer.pt2"
    with zipfile.ZipFile(path, "w") as archive, warnings.catch_warnings(action="ignore"):
        for name, content in (("a", inner), ("b", b"no zip"), ("c", inner), ("c", b"same name, no zip")):
            archive.writestr(name, content)
    assert archives.inner_archives(path) == {"a"}
    assert archives.inner_archives(EXAMPLES / "example_data.npz") == set()


def test_raw_tensors(tmp_path):
    def config(**pickled):
        entries = {k: {"path_name": k, "use_pickle": v} for k, v in pickled.items()}
        return json.dumps({"config": entries})

    path = tmp_path / "m.pt2"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("m/data.pkl", "")
        archive.writestr("m/data/0", "")
        for name in ("weights/weight_0", "weights/weight_1", "constants/tensor_0", "constants/opaque_obj_0"):
            archive.writestr(f"m/data/{name}", "")
        archive.writestr("m/data/weights/model_weights_config.json", config(weight_0=False, weight_1=True))
        archive.writestr("m/data/constants/model_constants_config.json", config(tensor_0=False))
    assert archives.raw_tensors(path) == {"m/data/0", "m/data/weights/weight_0", "m/data/constants/tensor_0"}


@pytest.mark.parametrize(
    "name", ["torch.FloatStorage", "torch.cuda.sparse.HalfTensor", "torch.float8_e4m3fn"]
)
def test_plain_types_are_no_reason_to_warn(name):
    text = f"  * {name} - suspicious\nSCAN SUMMARY"
    assert tools.parse_picklescan(text, 0)["verdict"] == "clean"


@pytest.mark.parametrize("name", ["torch.load", "torch.hub.load", "torch.FloatStorage.x", "builtins.setattr"])
def test_anything_else_is(name):
    text = f"  * {name} - suspicious\nSCAN SUMMARY"
    assert tools.parse_picklescan(text, 0) == {"verdict": "warning", "findings": [name]}


# From here on the real scanners run. tests/corpus.py does the same with many more files.
real = pytest.mark.skipif(
    not shutil.which("picklescan", path=tools.ENV["PATH"]), reason="scanners not installed"
)


@real
def test_trap_is_caught_by_all_four(tmp_path):
    result = scan.scan_file(samples.trap(tmp_path))
    assert result["verdict"] == "malicious"
    assert {r["verdict"] for r in result["scanners"].values()} == {"malicious"}
    assert result["scanners"]["picklescan"]["findings"] == ["posix.system"]


@real
def test_clean_checkpoint(tmp_path):
    assert scan.scan_file(samples.clean(tmp_path))["verdict"] == "clean"


@real
def test_training_settings_in_a_checkpoint_are_a_warning(tmp_path):
    result = scan.scan_file(samples.settings(tmp_path))
    assert result["verdict"] == "warning"
    assert "argparse.Namespace" in result["scanners"]["modelaudit"]["findings"]


@real
@pytest.mark.parametrize("name", ["example_model.pt", "example_model.pt2"])
def test_example_model(name):
    assert scan.scan_file(EXAMPLES / name)["verdict"] == "clean"


@real
def test_safetensors(tmp_path):
    header = json.dumps({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}).encode()
    path = tmp_path / "m.safetensors"
    path.write_bytes(struct.pack("<Q", len(header)) + header + struct.pack("<2f", 0.1, 0.2))
    assert scan.scan_file(path)["verdict"] == "clean"


@real
def test_payload_in_front_of_a_broken_pickle(tmp_path):
    path = tmp_path / "broken.pkl"
    path.write_bytes(pickle.dumps(samples.Trap())[:-1] + b"\xff\xff")
    assert scan.scan_file(path)["verdict"] == "malicious"


@real
@pytest.mark.parametrize("name", ["plain.pkl", "debug.pt"])
def test_overruling_does_not_open_a_door(tmp_path, name):
    """The same call in the two places where a chance match is forgiven, inside bytes and in debug info."""
    trap, path = pickle.dumps(samples.Trap(), protocol=2), tmp_path / name
    if name == "plain.pkl":
        path.write_bytes(pickle.dumps({"weights": bytes(500) + trap[:-1] + bytes(range(256))}))
    else:
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("m/data.pkl", pickle.dumps({}))
            archive.writestr("m/code/__torch__.py.debug_pkl", trap)
    assert scan.scan_file(path)["verdict"] == "malicious"


@real
def test_a_call_no_list_knows_is_a_warning(tmp_path):
    call = b"\x80\x02cmycompany.utils\nrun_command\nX\x04\x00\x00\x00true\x85R."
    result = scan.scan_file(samples.checkpoint(tmp_path / "m.pt", call))
    assert result["verdict"] == "warning"
    assert "mycompany.utils.run_command" in result["scanners"]["picklescan"]["findings"]


@real
@pytest.mark.parametrize("content", [b"", b"not a model", bytes(range(256))])
def test_garbage_does_not_pass(tmp_path, content):
    path = tmp_path / "m.pt"
    path.write_bytes(content)
    assert scan.scan_file(path)["verdict"] in ("incomplete", "not scanned")
