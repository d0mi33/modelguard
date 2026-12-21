# modelguard

Kubernetes-native security pipeline for ML models. Scans for supply-chain backdoors and adversarial vulnerabilities before anything gets deployed.

![demo](docs/demo.gif)

## Why

Pickle files execute arbitrary code on load. Models from public hubs can ship with backdoors baked in. And once a model is live, adversarial inputs can flip its predictions. Nobody's scanning for this stuff the way we scan code in CI. This does that.

## How it works

You upload a model to the API. It spins up two K8s Jobs:

1. **File scan** - runs picklescan, ModelScan, Fickling, and ModelAudit looking for hidden code exec in pickle/safetensors/ONNX files
2. **Adversarial test** - PGD evasion, black-box query attacks, membership inference

Everything gets rolled into a report with [MITRE ATLAS](https://atlas.mitre.org/) technique IDs. Model gets a PASS or FAIL.

There's also a Go admission webhook that blocks pod deployments referencing a failed or unscanned model (opt-in via annotation).

```
model upload --> API --> scanner job --> report (PASS/FAIL)
                 |          |
                 +--> tester job --+
                                   v
pod create --> admission webhook --> allow / deny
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

Or just `make demo`.

### On Kubernetes

```bash
helm install modelguard helm/modelguard -n modelguard --create-namespace
```

Webhook watches for pods with `modelguard.io/scan-id` annotations and checks the verdict before letting them through.

### Infrastructure

Terraform for a full EKS setup is in `terraform/`. VPC, cluster, ECR repos, S3 model storage, IRSA roles. Copy `terraform.tfvars.example` and fill in your values.

## Layout

```
api/           FastAPI service (upload, orchestrate, report)
scanner/       file scanner (picklescan, ModelScan, Fickling, ModelAudit)
tester/        adversarial testing (PGD, black-box, membership inference)
webhook/       Go admission webhook
helm/          Helm chart
terraform/     AWS EKS infra
.github/       CI/CD workflows
tests/         pytest suite
```

## Security

- Scanner and tester pods are isolated: no egress, non-root, seccomp, all caps dropped
- Webhook is fail-open. If the API is down, pods go through with a warning
- Scan IDs validated as hex before hitting the API (prevents SSRF through annotation injection)
- Uploaded filenames sanitized against path traversal
- RBAC scoped per component. API can create Jobs, scanner pods get read-only

## Tests

```bash
make test      # pytest + go test
make lint      # ruff + go vet
```

## License

MIT
