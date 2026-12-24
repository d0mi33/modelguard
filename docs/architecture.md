# architecture

```
upload ──> API ──> scanner Job ──> result.json ──┐
            │ └──> tester Job ───> result.json ──┤
            │                                    v
            └── record.json (verdict, report) <──┘
                     ^
pod create ──> webhook asks for the verdict ──> allow / deny
```

## parts

**API** (`api/`), FastAPI. Stores the upload on a volume, starts the Jobs, reads what they leave behind and writes one record per scan. The record is a JSON file next to the results, so a restart doesn't lose verdicts. The uploaded model is deleted once the verdict is in.

**Scanner** (`scanner/`), a Job. Runs picklescan, ModelScan, Fickling and ModelAudit and boils their answers down to one word. A scanner that crashes, times out or can't read the file to the end is never counted as clean.

**Tester** (`tester/`), a Job, only when the upload comes with test data. Tries to nudge detected samples past the model with PGD and with a random search that only sees scores, and checks if training records stand out. Every feature may move 0.1 standard deviations by default.

**Webhook** (`webhook/`), Go, no dependencies. Kubernetes calls it for pods that carry `modelguard.io/scan-id`, and only for those.

**Report** (`api/report.py`). Findings, what ran, what could not be checked, and the MITRE ATLAS ids.

## what the jobs can touch

The upload is the one thing nobody trusts, so whatever opens it is boxed in:

- no network, apart from the node it runs on, which Kubernetes always lets a pod reach
- no Kubernetes token
- not root, read-only root filesystem, all capabilities dropped, default seccomp profile
- its own upload (read-only) and its own result folder, not other scans and not the verdicts

Only the API has a Kubernetes token. It can create and read Jobs in its own namespace, nothing else.

## without a cluster

`docker compose` builds one image with everything, and the API runs the scanner and the tester as subprocesses. Handy for trying it out, but there is no sandbox around them then.
