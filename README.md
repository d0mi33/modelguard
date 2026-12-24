# modelguard

Scans ML model files and keeps the bad ones out of a Kubernetes cluster.

![demo](docs/demo.gif)

## Why

A pickle file is a small program. Open one with `pickle.load`, `joblib.load` or `torch.load(..., weights_only=False)` and whatever is inside runs with your permissions. The model still works, so nobody notices. `python examples/hidden_command.py` hides a command in a small model and loads it:

```
loading /tmp/tmp3p4a4g9r/model.pt
>>> this ran while the model was loading
1000 of 1000 predictions are identical
```

PyTorch made the safe mode the default in 2.6, which helps until someone turns it off to get an old checkpoint to load.

Pickles are everywhere. 248 of the 1,000 most downloaded models on Hugging Face still shipped one on 24 December 2026, and `python3 scripts/count_pickles.py` counts again in a few seconds.

There are good open source scanners for this. On their own, some miss traps and the sharpest one turns away good files. And whatever they say, somebody has to act on it.

ModelGuard asks four of them, weighs up the answers, and makes the cluster act on the result. A pod that names a scan only starts if the scan went well and the file it is about to load is the one that was scanned.

## Does it work?

There are 40 trapped files and 40 ordinary ones to find out. The traps sit in 20 different places a loader would run them from, and call 20 other functions besides `os.system`. The ordinary files come out of PyTorch, scikit-learn, Keras, ONNX, NumPy and joblib.

| | Traps caught | False alarms | Warnings |
|---|---|---|---|
| picklescan 1.0.5 | 32 of 40 | 4 of 40 | 8 |
| ModelScan 0.8.8 | 24 of 40 | 5 of 40 | 0 |
| Fickling 0.1.13 | 32 of 40 | 6 of 40 | 0 |
| ModelAudit 0.3.2 | 39 of 40 | 6 of 40 | 9 |
| **ModelGuard** | **40 of 40** | **1 of 40** | 14 |

A false alarm is an ordinary file that gets called malicious or makes the scanner give up. The one left is gradient boosting saved with joblib, which puts a second pickle in the middle of the first. None of the four can follow that, so ModelGuard says so instead of guessing.

The rules were written with these files at hand, so read the table as a regression test, not as a benchmark. For numbers on real malware, a [paper from November 2026](https://arxiv.org/abs/2611.08745) ran the same four on 41 malicious models from Hugging Face. ModelScan caught 29%, picklescan 56%, Fickling 80% and ModelAudit 93%.

CI runs this on every push, in the image the cluster uses. To do it yourself, with Python 3.12 and Docker:

```bash
pip install -r scanner/requirements.txt -r tester/requirements.txt -r tests/requirements.txt
docker build -t modelguard-scanner -f scanner/Dockerfile .
python -m tests.corpus --image modelguard-scanner
```

## How it works

1. Upload a model to the API.
2. A Job runs [picklescan](https://github.com/mmaitre314/picklescan), [ModelScan](https://github.com/protectai/modelscan), [Fickling](https://github.com/trailofbits/fickling) and [ModelAudit](https://github.com/promptfoo/modelaudit) on it, with no network and no Kubernetes token.
3. If you send test data along, a second Job attacks the model: PGD, black-box queries, membership inference.
4. You get a report with a verdict and [MITRE ATLAS](https://atlas.mitre.org/) ids.
5. Put the scan id and the path of the model on your pod. The webhook asks the API how that scan went, and puts a check in front of your app that hashes the file right where the app will open it. Volume or image, a different file means the app never starts.

| Verdict | What happened | Pod |
|---|---|---|
| `PASS` | the file was read to the end and nothing came up | starts, if it has the file that was scanned |
| `WARN` | the file holds more than plain weights, like Python objects or TorchScript code | refused, unless the pod says `modelguard.io/allow-warnings: "true"` |
| `FAIL` | a scanner found a dangerous call, or an attack went over a limit you set | refused |
| `INCOMPLETE` | a check crashed, or no scanner could read the file to the end | refused |

A scan that is still running, or never existed, is refused too.

Now and then a scanner cries wolf over something every training script produces. ModelGuard overrules it in those cases, and the report says so and shows what the scanner said. The list is in [docs/architecture.md](docs/architecture.md#when-a-scanner-is-overruled).

## Try it

Needs Docker and Python 3:

```bash
make demo
```

That starts the API on localhost and scans two files, a clean one and one with a harmless trap inside. For your own model:

```bash
./scripts/scan.sh model.pt              # file scan
./scripts/scan.sh model.pt2 data.npz    # plus the attacks
```

The attacks work on classifiers that were saved with `torch.export.save` and take one float tensor, like images or table rows. The data file holds `X_train`, `y_train`, `X_test` and `y_test`. They only report what they find, until you set a limit with `max_evasion` or `max_leak`.

Only the scanner, no Docker, but it has to be Python 3.12:

```bash
pip install -r scanner/requirements.txt
python -m scanner.scan --model model.pt --exit-code
```

In GitHub Actions:

```yaml
jobs:
  model:
    uses: d0mi33/modelguard/.github/workflows/scan.yaml@v0.3.0
    with:
      model: models/classifier.pt
```

### On Kubernetes

Needs 1.30 or newer, and a network plugin that enforces network policies. Without one the scan jobs do have a network. Build the images, push them somewhere your cluster can pull from, and install the chart:

```bash
make images
helm install modelguard helm/modelguard -n modelguard --create-namespace \
  --set global.imageRegistry=registry.example.com
```

Then name the scan and the file on the pod. In a Deployment this goes under `spec.template.metadata`, because the pod is what gets checked.

```yaml
metadata:
  annotations:
    modelguard.io/scan-id: 51c0a7c5a5de
    modelguard.io/model-path: /models/classifier.pt  # where the app opens it
```

Pods without these are left alone. In namespaces that serve models you can make them mandatory:

```bash
kubectl label namespace serving modelguard.io/guard=true
```

`make e2e` runs the whole thing on a throwaway [kind](https://kind.sigs.k8s.io/) cluster, and so does CI on every push.

### On AWS

`terraform/` has a VPC, an EKS cluster with network policies switched on, ECR repositories and the IAM roles. Copy `terraform.tfvars.example` and fill in your values. On EKS, install the chart with `--set storage.storageClass=gp2`.

## What it doesn't do

- Scanners look for known bad calls, and people keep finding ways around them. `PASS` means nothing was found, not that the model is safe. Use safetensors where you can.
- Four scanners don't mean four opinions on every format. ONNX, safetensors and compressed joblib files are only read by ModelAudit.
- It looks for code in the model file. It can't see a backdoor trained into the weights, and it doesn't read the Python files that come with a model.
- The file is checked once, right before the app starts. An app that downloads its own model has to do that in an init container, or there is nothing to check yet.
- One file per scan, up to 500 MB. The API has no login, keep it inside the cluster.

More in [docs/threat-model.md](docs/threat-model.md) and [docs/architecture.md](docs/architecture.md).

## Other tools

[Sigstore's model validation operator](https://github.com/sigstore/model-validation-operator) checks who signed a model, not what is in it. The two go well together. [Purser](https://github.com/purser-io/purser) also turns scan results into admission decisions. It compares the hashes a pod declares with a list, ModelGuard hashes the file in the pod.

## Layout

```
api/         takes uploads, starts jobs, writes reports
scanner/     runs the four scanners and weighs up their answers
tester/      the attacks
webhook/     admission webhook and file check, in Go
helm/        chart
terraform/   EKS setup
tests/       unit tests, the 40 + 40 files and the kind run
```

```bash
make test lint
```

## License

MIT
