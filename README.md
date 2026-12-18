# modelguard

Scan ML models for supply-chain backdoors and adversarial weaknesses before deploying them to Kubernetes.

Pickle files can run arbitrary code on load. Models from public hubs can be backdoored. Once a model is in production, adversarial inputs can flip its decisions. This tool catches those problems in a CI-like gate.

## How it works

Upload a model file to the API. It kicks off two K8s Jobs in parallel:

1. **File scan** — runs picklescan, ModelScan, Fickling, and ModelAudit to check for hidden code execution in pickle/safetensors/ONNX files
2. **Adversarial test** — PGD evasion, black-box query attacks, and membership inference against the model

Results are collected into a report that maps each finding to a [MITRE ATLAS](https://atlas.mitre.org/) technique ID, and the model gets a PASS or FAIL verdict.

A Go-based `ValidatingAdmissionWebhook` can then block pod deployments that reference a failed or unscanned model (opt-in via annotation).

```
model upload ──> API ──> scanner job ──> report (PASS/FAIL)
                  |          |                    |
                  └──> tester job ──┘              |
                                                   v
pod create ──> admission webhook ──> allow / deny
```

## Quickstart

```bash
make build && make up

# generate an example model (needs torch)
python examples/create_example_model.py

# scan it
curl -X POST http://localhost:8000/scan \
  -F "model=@examples/example_model.pt" \
  -F 'config={"run_file_scan": true, "run_adversarial": true}'
```

Or just `make demo` to do all of the above in one shot.

### On Kubernetes

```bash
helm install modelguard helm/modelguard -n modelguard --create-namespace
```

The webhook watches for pods with `modelguard.io/scan-id` annotations and checks the scan verdict before allowing them.

### Infrastructure

Terraform configs for a full EKS setup are in `terraform/` — VPC, cluster, ECR repos, S3 model storage, and IRSA roles. Copy `terraform.tfvars.example` and fill in your values.

## Project layout

```
api/           FastAPI service — upload, orchestrate, report
scanner/       file scanner (picklescan, ModelScan, Fickling, ModelAudit)
tester/        adversarial testing (PGD, black-box, membership inference)
webhook/       Go admission webhook
helm/          Helm chart
terraform/     AWS EKS infra
.github/       CI/CD workflows
tests/         pytest suite
```

## Security notes

- Scanner and tester jobs run in isolated pods with no egress, non-root, seccomp, dropped capabilities
- The webhook is fail-open (if the API is unreachable, pods are allowed with a warning)
- Scan IDs are validated as hex before being used in API calls (prevents SSRF via annotation injection)
- Uploaded filenames are sanitized to prevent path traversal
- RBAC is scoped per component — the API can create Jobs, scanner pods get read-only access

## Running tests

```bash
make test      # pytest + go test
make lint      # ruff + go vet
```

## License

MIT
