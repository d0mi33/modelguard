import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from api import jobs, main


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "STORAGE_DIR", tmp_path)
    return TestClient(main.app)


@pytest.fixture
def scanner(tmp_path, monkeypatch):
    """Stand in for the jobs. Set .verdict to choose the outcome, or None for a job that dies."""

    class Fake:
        verdict = "clean"
        state = "failed"

        def start(self, kind, scan_id, inputs, *extra):
            assert (tmp_path / scan_id / "input" / inputs["--model"]).exists()
            if self.verdict:
                self.finish(scan_id)

        def finish(self, scan_id):
            folder = tmp_path / scan_id / "scan"
            folder.mkdir(exist_ok=True)
            result = {"verdict": self.verdict, "scanners": {}}
            (folder / "result.json").write_text(json.dumps(result))

    fake = Fake()
    monkeypatch.setattr(jobs, "start", fake.start)
    monkeypatch.setattr(jobs, "state", lambda kind, scan_id: fake.state)
    return fake


def upload(client, name="model.pt", content=b"weights", config=None):
    return client.post("/scan", files={"model": (name, content)}, data={"config": json.dumps(config or {})})


@pytest.mark.parametrize(
    ("result", "verdict", "status"),
    [
        ("clean", "PASS", "passed"),
        ("warning", "WARN", "passed"),
        ("malicious", "FAIL", "failed"),
        ("incomplete", "INCOMPLETE", "error"),
        (None, "INCOMPLETE", "error"),
    ],
)
def test_verdicts(client, scanner, result, verdict, status):
    scanner.verdict = result
    scan_id = upload(client).json()["scan_id"]
    scan = client.get(f"/scan/{scan_id}").json()
    assert (scan["verdict"], scan["status"]) == (verdict, status)
    assert verdict in client.get(f"/scan/{scan_id}/report").text


def test_hash_is_there_before_the_verdict(client, scanner):
    scanner.verdict, scanner.state = None, "running"
    scan_id = upload(client, content=b"hello").json()["scan_id"]
    assert client.get(f"/scan/{scan_id}").json()["sha256"] == hashlib.sha256(b"hello").hexdigest()


def test_pending_until_the_job_is_done(client, scanner):
    scanner.verdict, scanner.state = None, "running"
    scan_id = upload(client).json()["scan_id"]
    assert client.get(f"/scan/{scan_id}").json()["verdict"] is None
    assert client.get(f"/scan/{scan_id}/report").status_code == 409

    scanner.verdict = "clean"
    scanner.finish(scan_id)
    assert client.get(f"/scan/{scan_id}").json()["verdict"] == "PASS"


def test_reading_a_queued_scan_does_not_end_it(client, scanner, monkeypatch, tmp_path):
    def start(kind, scan_id, inputs, *extra):
        assert client.get("/scans").json()[0]["status"] == "queued"
        scanner.start(kind, scan_id, inputs)

    monkeypatch.setattr(jobs, "start", start)
    scan_id = upload(client).json()["scan_id"]
    assert client.get(f"/scan/{scan_id}").json()["verdict"] == "PASS"


def test_job_that_never_started_is_not_a_pass(scanner, monkeypatch, tmp_path):
    monkeypatch.setattr(jobs, "STORAGE_DIR", tmp_path)
    monkeypatch.setattr(jobs, "start", lambda *_: 1 / 0)
    client = TestClient(main.app, raise_server_exceptions=False)
    assert upload(client).status_code == 500
    assert client.get("/scans").json()[0]["verdict"] == "INCOMPLETE"


def test_skipping_the_file_scan_is_not_a_pass(client, scanner):
    scan_id = upload(client, config={"run_file_scan": False}).json()["scan_id"]
    assert client.get(f"/scan/{scan_id}").json()["verdict"] == "INCOMPLETE"


def test_upload_is_deleted_after_the_scan(client, scanner, tmp_path):
    scan_id = upload(client).json()["scan_id"]
    client.get(f"/scan/{scan_id}")
    assert not (tmp_path / scan_id / "input").exists()
    assert client.get("/scans").json()[0]["verdict"] == "PASS"


def test_an_upload_nobody_asked_about_goes_with_the_next_one(client, scanner, tmp_path):
    forgotten = upload(client).json()["scan_id"]
    assert (tmp_path / forgotten / "input").exists()
    upload(client)
    assert not (tmp_path / forgotten / "input").exists()


@pytest.mark.parametrize("name", ["../../etc/passwd", ".hidden", "a b|c.pt", "-rf"])
def test_file_names_are_tamed(client, scanner, name):
    stored = upload(client, name=name).json()["model_name"]
    assert "/" not in stored and stored[0] not in ".-" and " " not in stored and "|" not in stored


def test_data_with_the_same_name_does_not_replace_the_model(client, scanner, tmp_path):
    scanner.verdict = None
    files = {"model": ("same.pt", b"model"), "data": ("same.pt", b"data")}
    scan_id = client.post("/scan", files=files, data={"config": '{"run_adversarial": false}'}).json()[
        "scan_id"
    ]
    assert (tmp_path / scan_id / "input/model/same.pt").read_bytes() == b"model"


def test_bad_requests(client, scanner, monkeypatch):
    assert client.post("/scan").status_code == 422
    assert upload(client, config={"run_file_scann": True}).status_code == 400
    assert client.get("/scan/000000000000").status_code == 404
    assert client.get("/scan/..%2f..%2fetc").status_code == 404
    monkeypatch.setattr(main, "MAX_UPLOAD", 3)
    assert upload(client).status_code == 413


def test_size_is_checked_before_the_body_is_read(client):
    def body():
        yield b"x"
        raise AssertionError("read on after the first chunk")

    assert client.post("/scan", content=body()).status_code == 411
    headers = {"Content-Length": str(3 * main.MAX_UPLOAD)}
    assert client.post("/scan", content=b"x", headers=headers).status_code == 413


def test_health(client):
    assert client.get("/health").json() == {"status": "ok", "version": main.VERSION}


def test_job_manifest_is_locked_down():
    manifest = jobs._manifest("scan", "scan-a1", "a1", ["--model", "/work/input/model/m.pt"])
    pod = manifest["spec"]["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert pod["securityContext"]["runAsNonRoot"] is True
    mounts = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
    assert mounts["/work/input"] == {
        "name": "data",
        "mountPath": "/work/input",
        "subPath": "a1/input",
        "readOnly": True,
    }
    assert all(m.get("subPath", "a1").startswith("a1") for m in mounts.values())
