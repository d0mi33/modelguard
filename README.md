# modelguard

Scans ML model files and keeps the bad ones out of a Kubernetes cluster.

![demo](docs/demo.gif)

## Why

A pickle file is a small program. Open one with `pickle.load`, `joblib.load` or `torch.load(..., weights_only=False)` and whatever is inside runs with your permissions. PyTorch made the safe mode the default in 2.6, which helps until someone turns it off to get an old checkpoint to load.

There are good open source scanners for this, but no single one is enough. A [paper from November 2026](https://arxiv.org/abs/2611.08745) tried four of them on 41 malicious models from Hugging Face, and they caught 29%, 56%, 80% and 93%.

The step I was missing comes after the scan: something that stops the pod when the answer is no. ModelGuard runs the same four on every upload, and a small admission webhook refuses pods that point at a model that didn't pass.

## How it works

1. Upload a model to the API.
2. A Job runs [picklescan](https://github.com/mmaitre314/picklescan), [ModelScan](https://github.com/protectai/modelscan), [Fickling](https://github.com/trailofbits/fickling) and [ModelAudit](https://github.com/promptfoo/promptfoo) on it, with no network and no Kubernetes token.
3. If you send test data along, a second Job attacks the model: PGD, black-box queries, membership inference.
4. You get a report with a verdict and [MITRE ATLAS](https://atlas.mitre.org/) ids.
5. Put the scan id on your pod. Before the pod may start, the webhook asks the API how that scan went.

| Verdict | What happened | Pod |
|---|---|---|
| `PASS` | the file was read to the end and nothing came up | starts |
| `WARN` | the file holds more than plain weights, or small nudges fool the model | starts, `kubectl` shows the warning |
| `FAIL` | a scanner found a dangerous call, or the model is very easy to fool | refused |
| `INCOMPLETE` | a check crashed, or no scanner could read the file | refused |

A scan that is still running, or never existed, is refused too.

## Try it

Needs Docker and Python 3:

```bash
make demo
```

That starts the API on localhost and scans two files, a clean one and one with a harmless trap inside. For your own model:

```bash
./scripts/scan.sh model.pt              # file scan
./scripts/scan.sh model.pt data.npz     # plus the attacks
```

Only the scanner, no Docker:

```bash
pip install -r scanner/requirements.txt
python -m scanner.scan --model model.pt --exit-code
```

In GitHub Actions:

```yaml
jobs:
  model:
    uses: d0mi33/modelguard/.github/workflows/scan.yaml@main
    with:
      model: models/classifier.pt
```

### On Kubernetes

Build the images, push them somewhere your cluster can pull from, and install the chart:

```bash
make images
helm install modelguard helm/modelguard -n modelguard --create-namespace \
  --set global.imageRegistry=registry.example.com
```

Then name the scan on the pod. In a Deployment this goes under `spec.template.metadata`, because the pod is what gets checked.

```yaml
metadata:
  annotations:
    modelguard.io/scan-id: 51c0a7c5a5de
```

`make e2e` runs the whole thing on a throwaway [kind](https://kind.sigs.k8s.io/) cluster, and so does CI on every push.

### On AWS

`terraform/` has a VPC, an EKS cluster, ECR repositories, an S3 bucket and the IAM roles. Copy `terraform.tfvars.example` and fill in your values. On EKS, install the chart with `--set storage.storageClass=gp2`.

## What it doesn't do

- Pods without the annotation are not checked. If it has to be there, enforce it with a policy.
- The webhook sees the scan id, not the file the pod ends up loading. The report has the SHA-256 of what was scanned, so you can compare.
- Scanners look for known bad calls, and people keep finding ways around them. `PASS` means four scanners found nothing, not that the model is safe. Use safetensors where you can.
- It looks for code in the model file. It can't see a backdoor trained into the weights, and it doesn't read the Python files that come with a model.
- The attacks only know one small network for tabular data, `build_model` in `tester/test_model.py`.
- Joblib dumps with arrays inside usually get refused, the scanners can't read them to the end.
- Files up to 500 MB. The API has no login, keep it inside the cluster.

More in [docs/threat-model.md](docs/threat-model.md) and [docs/architecture.md](docs/architecture.md).

## Layout

```
api/         takes uploads, starts jobs, writes reports
scanner/     the four file scanners
tester/      the attacks
webhook/     admission webhook, in Go
helm/        chart
terraform/   EKS setup
tests/       unit tests and the kind run
```

```bash
make test lint
```

## License

MIT
