# architecture

## components

**API** (`api/`) — FastAPI. Handles file uploads, creates K8s Jobs for scanning and testing, polls for results, generates the report. Stores scans in memory (swap for Redis/Postgres in production).

**Scanner** (`scanner/`) — Runs as a K8s Job. Calls picklescan, ModelScan, Fickling, and ModelAudit on the uploaded model file. Writes results to a shared PVC as `scan.json`.

**Tester** (`tester/`) — Runs as a K8s Job. Loads the model and test data, runs PGD evasion, black-box attacks, and membership inference. Writes `test.json`.

**Webhook** (`webhook/`) — Go binary. ValidatingAdmissionWebhook that intercepts pod CREATE requests, checks for `modelguard.io/scan-id` annotation, queries the API, and blocks the pod if the scan failed. Fail-open if the API is unreachable.

**Report generator** (`api/report.py`) — Builds a markdown report from scan + test results. Maps findings to MITRE ATLAS technique IDs (AML.T0011, AML.T0015, AML.T0040, AML.T0137, etc).

## data flow

1. User POSTs model file to `/scan`
2. API saves it to the PVC, creates scanner and tester Jobs
3. Jobs read model from PVC, write results back
4. API polls job status, reads result files, generates report
5. Later: user deploys a pod with `modelguard.io/scan-id=<id>` annotation
6. Webhook intercepts, calls `GET /scan/<id>`, allows or denies

## security boundaries

The uploaded model is untrusted. Scanner and tester pods are sandboxed:
- NetworkPolicy: no egress except DNS and the API service
- PodSecurity: non-root, seccomp RuntimeDefault, drop ALL capabilities
- RBAC: separate service accounts — API can create Jobs, scanner/tester get minimal read-only

The webhook validates scan IDs as hex before using them in API calls to prevent path injection.

## deployment options

- **Local**: docker-compose runs the API; scanner/tester fall back to subprocess mode
- **Kubernetes**: Helm chart sets up the full pipeline with RBAC, NetworkPolicy, PVC, webhook
- **AWS**: Terraform creates VPC, EKS cluster, ECR repos, S3 bucket, IAM/IRSA roles
