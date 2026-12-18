
from __future__ import annotations

import json
import logging
import os
import subprocess
import tempfile
import uuid
from pathlib import Path

logger = logging.getLogger("modelguard.jobs")

IN_CLUSTER = os.getenv("KUBERNETES_SERVICE_HOST") is not None
NAMESPACE = os.getenv("MODELGUARD_NAMESPACE", "modelguard")
SCANNER_IMAGE = os.getenv("MODELGUARD_SCANNER_IMAGE", "modelguard/scanner:latest")
TESTER_IMAGE = os.getenv("MODELGUARD_TESTER_IMAGE", "modelguard/tester:latest")
STORAGE_DIR = Path(os.getenv("MODELGUARD_STORAGE", "/data/models"))


def _k8s_client():

    from kubernetes import client, config as k8s_config
    try:
        k8s_config.load_incluster_config()
    except k8s_config.ConfigException:
        k8s_config.load_kube_config()
    return client.BatchV1Api(), client.CoreV1Api()


def create_scanner_job(scan_id: str, model_path: str, config: dict) -> str:

    if not IN_CLUSTER:
        return _run_scanner_local(scan_id, model_path, config)

    batch, _ = _k8s_client()
    job_name = f"scan-{scan_id[:8]}"

    from kubernetes import client
    job = client.V1Job(
        api_version="batch/v1",
        kind="Job",
        metadata=client.V1ObjectMeta(
            name=job_name,
            namespace=NAMESPACE,
            labels={"app.kubernetes.io/name": "modelguard", "modelguard.io/scan-id": scan_id, "modelguard.io/component": "scanner"},
        ),
        spec=client.V1JobSpec(
            ttl_seconds_after_finished=3600,
            backoff_limit=1,
            template=client.V1PodTemplateSpec(
                metadata=client.V1ObjectMeta(labels={"modelguard.io/component": "scanner", "modelguard.io/scan-id": scan_id}),
                spec=client.V1PodSpec(
                    restart_policy="Never",
                    service_account_name="modelguard-jobs",
                    security_context=client.V1PodSecurityContext(
                        run_as_non_root=True, run_as_user=1000, fs_group=1000,
                        seccomp_profile=client.V1SeccompProfile(type="RuntimeDefault"),
                    ),
                    containers=[client.V1Container(
                        name="scanner",
                        image=SCANNER_IMAGE,
                        image_pull_policy="IfNotPresent",
                        args=["--model", model_path, "--output", f"/data/results/{scan_id}/scan.json",
                              "--config", json.dumps(config)],
                        volume_mounts=[client.V1VolumeMount(name="data", mount_path="/data")],
                        resources=client.V1ResourceRequirements(
                            requests={"cpu": "500m", "memory": "512Mi"},
                            limits={"cpu": "2", "memory": "2Gi"},
                        ),
                        security_context=client.V1SecurityContext(
                            allow_privilege_escalation=False,
                            capabilities=client.V1Capabilities(drop=["ALL"]),
                            read_only_root_filesystem=False,
                        ),
                    )],
                    volumes=[client.V1Volume(
                        name="data",
                        persistent_volume_claim=client.V1PersistentVolumeClaimVolumeSource(claim_name="modelguard-data"),
                    )],
                ),
            ),
        ),
    )
    batch.create_namespaced_job(namespace=NAMESPACE, body=job)
    logger.info("Created scanner job %s for scan %s", job_name, scan_id)
    return job_name


def create_tester_job(scan_id: str, model_path: str, data_path: str, config: dict) -> str:

    if not IN_CLUSTER:
        return _run_tester_local(scan_id, model_path, data_path, config)

    batch, _ = _k8s_client()
    job_name = f"test-{scan_id[:8]}"

    from kubernetes import client
    job = client.V1Job(
        api_version="batch/v1",
        kind="Job",
        metadata=client.V1ObjectMeta(
            name=job_name,
            namespace=NAMESPACE,
            labels={"app.kubernetes.io/name": "modelguard", "modelguard.io/scan-id": scan_id, "modelguard.io/component": "tester"},
        ),
        spec=client.V1JobSpec(
            ttl_seconds_after_finished=3600,
            backoff_limit=1,
            active_deadline_seconds=1800,
            template=client.V1PodTemplateSpec(
                metadata=client.V1ObjectMeta(labels={"modelguard.io/component": "tester", "modelguard.io/scan-id": scan_id}),
                spec=client.V1PodSpec(
                    restart_policy="Never",
                    service_account_name="modelguard-jobs",
                    security_context=client.V1PodSecurityContext(
                        run_as_non_root=True, run_as_user=1000, fs_group=1000,
                        seccomp_profile=client.V1SeccompProfile(type="RuntimeDefault"),
                    ),
                    containers=[client.V1Container(
                        name="tester",
                        image=TESTER_IMAGE,
                        image_pull_policy="IfNotPresent",
                        args=["--model", model_path, "--data", data_path,
                              "--output", f"/data/results/{scan_id}/test.json",
                              "--config", json.dumps(config)],
                        volume_mounts=[client.V1VolumeMount(name="data", mount_path="/data")],
                        resources=client.V1ResourceRequirements(
                            requests={"cpu": "2", "memory": "2Gi"},
                            limits={"cpu": "4", "memory": "4Gi"},
                        ),
                        security_context=client.V1SecurityContext(
                            allow_privilege_escalation=False,
                            capabilities=client.V1Capabilities(drop=["ALL"]),
                            read_only_root_filesystem=False,
                        ),
                    )],
                    volumes=[client.V1Volume(
                        name="data",
                        persistent_volume_claim=client.V1PersistentVolumeClaimVolumeSource(claim_name="modelguard-data"),
                    )],
                ),
            ),
        ),
    )
    batch.create_namespaced_job(namespace=NAMESPACE, body=job)
    logger.info("Created tester job %s for scan %s", job_name, scan_id)
    return job_name


def get_job_status(job_name: str) -> str:

    if not IN_CLUSTER:
        return "succeeded"  # local mode: jobs run synchronously

    batch, _ = _k8s_client()
    job = batch.read_namespaced_job(name=job_name, namespace=NAMESPACE)
    if job.status.succeeded:
        return "succeeded"
    if job.status.failed:
        return "failed"
    return "running"


def _run_scanner_local(scan_id: str, model_path: str, config: dict) -> str:

    out_dir = STORAGE_DIR / "results" / scan_id
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "scan.json"

    cmd = ["python", "-m", "scanner.scan", "--model", model_path,
           "--output", str(out_path), "--config", json.dumps(config)]
    logger.info("Running scanner locally: %s", " ".join(cmd[:6]))
    try:
        subprocess.run(cmd, check=True, timeout=600, capture_output=True, text=True)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        logger.error("Scanner failed: %s", e)
        out_path.write_text(json.dumps({"error": str(e), "files": {}}))
    return f"local-scan-{scan_id[:8]}"


def _run_tester_local(scan_id: str, model_path: str, data_path: str, config: dict) -> str:

    out_dir = STORAGE_DIR / "results" / scan_id
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "test.json"

    cmd = ["python", "-m", "tester.test_model", "--model", model_path, "--data", data_path,
           "--output", str(out_path), "--config", json.dumps(config)]
    logger.info("Running tester locally: %s", " ".join(cmd[:6]))
    try:
        subprocess.run(cmd, check=True, timeout=1800, capture_output=True, text=True)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        logger.error("Tester failed: %s", e)
        out_path.write_text(json.dumps({"error": str(e)}))
    return f"local-test-{scan_id[:8]}"
