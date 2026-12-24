import json
import pickle
import shutil
import struct

import pytest

from scanner import scan

from . import samples


def test_one_bad_answer_is_enough():
    results = {"a": {"verdict": "clean"}, "b": {"verdict": "error"}, "c": {"verdict": "malicious"}}
    assert scan.overall(results) == "malicious"


def test_a_crashed_scanner_is_never_clean(tmp_path, monkeypatch):
    def crash(path, tmp):
        raise TimeoutError("too slow")

    monkeypatch.setattr(
        scan, "SCANNERS", {"good": lambda *_: {"verdict": "clean", "findings": []}, "bad": crash}
    )
    result = scan.scan_file(samples.clean(tmp_path))
    assert result["verdict"] == "incomplete"
    assert result["scanners"]["bad"] == {"verdict": "error", "findings": ["too slow"]}


def test_unsure_and_not_scanned_do_not_add_up_to_clean():
    assert scan.overall({"a": {"verdict": "unsure"}, "b": {"verdict": "not scanned"}}) == "not scanned"


def test_modelaudit_incomplete_exit_code():
    report = {"issues": [], "scanner_names": ["onnx"]}
    assert scan.parse_modelaudit(report, 2)["verdict"] == "error"
    assert scan.parse_modelaudit(report, 0)["verdict"] == "clean"


# From here on the real scanners run.
real = pytest.mark.skipif(
    not shutil.which("picklescan", path=scan.ENV["PATH"]), reason="scanners not installed"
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
def test_example_model():
    assert scan.scan_file(scan.Path("examples/example_model.pt"))["verdict"] == "clean"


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
@pytest.mark.parametrize("content", [b"", b"not a model", bytes(range(256))])
def test_garbage_does_not_pass(tmp_path, content):
    path = tmp_path / "m.pt"
    path.write_bytes(content)
    assert scan.scan_file(path)["verdict"] in ("incomplete", "not scanned")
