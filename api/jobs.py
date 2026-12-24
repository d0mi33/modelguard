"""Run the scanner and the tester, as Kubernetes Jobs in a cluster or as subprocesses outside one."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from pathlib import Path

logger = logging.getLogger("modelguard.jobs")

IN_CLUSTER = "KUBERNETES_SERVICE_HOST" in os.environ
NAMESPACE = os.getenv("MODELGUARD_NAMESPACE", "modelguard")
SERVICE_ACCOUNT = os.getenv("MODELGUARD_JOBS_SERVICE_ACCOUNT", "modelguard-jobs")
VOLUME_CLAIM = os.getenv("MODELGUARD_PVC", "modelguard-models")
STORAGE_DIR = Path(os.getenv("MODELGUARD_STORAGE", "/data/models"))
UID = 10001  # same user as the API, they share files

MODULES = {"scan": "scanner.scan", "test": "tester.test_model"}
IMAGES = {
    "scan": os.getenv("MODELGUARD_SCANNER_IMAGE", "modelguard-scanner"),
    "test": os.getenv("MODELGUARD_TESTER_IMAGE", "modelguard-tester"),
}
# Resources, deadlines and scheduling, passed through from the chart values.
OPTIONS = {
    "scan": json.loads(os.getenv("MODELGUARD_SCANNER_JOB", "{}")),
    "test": json.loads(os.getenv("MODELGUARD_TESTER_JOB", "{}")),
}


def start(kind: str, scan_id: str, inputs: dict[str, str], *extra: str) -> None:
    """Start a job. inputs maps a flag to a path inside the scan's input folder."""
    name = f"{kind}-{scan_id}"
    home = STORAGE_DIR / scan_id
    (home / kind).mkdir(parents=True, exist_ok=True)

    root = Path("/work") if IN_CLUSTER else home
    args = [arg for flag, file in inputs.items() for arg in (flag, str(root / "input" / file))]
    args += ["--output", str(root / kind / "result.json"), *extra]

    if IN_CLUSTER:
        _batch().create_namespaced_job(NAMESPACE, _manifest(kind, name, scan_id, args))
    else:
        _run_local(name, [sys.executable, "-m", MODULES[kind], *args])
    logger.info("started %s", name)


def state(kind: str, scan_id: str) -> str:
    """running, done or failed."""
    if not IN_CLUSTER:
        return "failed"  # local runs block, so if there is no result by now there won't be one

    from kubernetes.client import ApiException

    try:
        job = _batch().read_namespaced_job(f"{kind}-{scan_id}", NAMESPACE)
    except ApiException as e:
        if e.status == 404:
            return "failed"
        raise
    # status.failed counts pods, and one failed pod may still be retried. Conditions are final.
    ended = {c.type for c in job.status.conditions or [] if c.status == "True"}
    if "Failed" in ended:
        return "failed"
    return "done" if "Complete" in ended else "running"


def _run_local(name: str, cmd: list[str]) -> None:
    try:
        subprocess.run(cmd, check=True, timeout=1800, capture_output=True, text=True)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        logger.error("%s failed: %s\n%s", name, e, e.stderr)


def _batch():
    from kubernetes import client, config

    config.load_incluster_config()
    return client.BatchV1Api()


def _manifest(kind: str, name: str, scan_id: str, args: list[str]) -> dict:
    options = OPTIONS[kind]
    labels = {
        "app.kubernetes.io/part-of": "modelguard",
        "app.kubernetes.io/component": "jobs",
        "modelguard.io/scan-id": scan_id,
    }
    pod = {
        "restartPolicy": "Never",
        "serviceAccountName": SERVICE_ACCOUNT,
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": UID,
            "runAsGroup": UID,
            "fsGroup": UID,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [
            {
                "name": kind,
                "image": IMAGES[kind],
                "imagePullPolicy": options.get("pullPolicy", "IfNotPresent"),
                "args": args,
                "resources": options.get("resources", {}),
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                },
                # A job sees its own upload and its own result folder, never another scan's.
                "volumeMounts": [
                    {
                        "name": "data",
                        "mountPath": "/work/input",
                        "subPath": f"{scan_id}/input",
                        "readOnly": True,
                    },
                    {"name": "data", "mountPath": f"/work/{kind}", "subPath": f"{scan_id}/{kind}"},
                    {"name": "tmp", "mountPath": "/tmp"},
                ],
            }
        ],
        "volumes": [
            {"name": "data", "persistentVolumeClaim": {"claimName": VOLUME_CLAIM}},
            {"name": "tmp", "emptyDir": {"sizeLimit": "4Gi"}},
        ],
    }
    for key in ("affinity", "nodeSelector", "tolerations", "imagePullSecrets"):
        if options.get(key):
            pod[key] = options[key]
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name, "labels": labels},
        "spec": {
            "ttlSecondsAfterFinished": options.get("ttlSecondsAfterFinished", 3600),
            "backoffLimit": options.get("backoffLimit", 1),
            "activeDeadlineSeconds": options.get("activeDeadlineSeconds", 1800),
            "template": {"metadata": {"labels": labels}, "spec": pod},
        },
    }
