# architecture

```
upload ──> API ──> scanner Job ──> result.json ──┐
            │ └──> tester Job ───> result.json ──┤
            │                                    v
            └── record.json (hash, verdict, report)
                     ^
pod create ──> webhook asks for hash and verdict ──> refuse, or add the file check
                                                               │
pod start  ──> modelguard-verify hashes the real file ──> same hash ──> app
```

## parts

**API** (`api/`), FastAPI. Hashes the upload, stores it on a volume, starts the Jobs, reads what they leave behind and writes one record per scan. The record is a JSON file next to the results, so a restart doesn't lose verdicts. The uploaded model is deleted once the verdict is in.

**Scanner** (`scanner/`), a Job. `tools.py` runs picklescan, ModelScan, Fickling and ModelAudit and translates their answers, `archives.py` opens zip files without trusting them, `scan.py` boils it all down to one word. Archives inside the file get a scan of their own. A scanner that crashes, times out or can't read the file to the end is never counted as clean.

**Tester** (`tester/`), a Job, only when the upload comes with test data. Loads what `torch.export.save` wrote, tries to nudge samples the model gets right past it, with PGD and with a random search that only sees scores, and checks if training records stand out. Every feature may move 0.1 standard deviations by default.

**Webhook** (`webhook/`), Go, no dependencies. Kubernetes calls it for pods that carry a `modelguard.io/` annotation, and only for those. It is called twice. First to refuse the pod or add the file check, and once more at the very end, to see that no other webhook dropped the check again.

**File check.** Two init containers behind all others. The first copies a small static binary into a shared folder, the second runs it in the app's own image, with the app's user and mounts. So it sees the same file at the same path as the app, on a volume or in the image, and it works in images without a shell.

**Report** (`api/report.py`). Findings, what ran, what could not be checked, and the MITRE ATLAS ids.

## when a scanner is overruled

These are all cases that ordinary files run into. The report shows the scanner's own answer next to the one that counts.

| Scanner | What it says | What counts |
|---|---|---|
| Fickling | malicious, and nobody else agrees | a warning. It distrusts whole modules, `argparse` for one |
| Fickling | "likely unsafe" | nothing. Every PyTorch checkpoint gets that |
| ModelAudit | critical, the file names a class from `__main__` | a warning. `torch.save(model)` does that, and the file can't bring code for the class |
| ModelAudit | critical, a word like `input` or `runpy` in TorchScript debug info | a warning. That is source code and call stack kept as text. A call in the same place still counts |
| ModelAudit | critical, bytes in an array might be another pickle | a warning, if it can't name a call in there. Something else would have to load those bytes, and that is a finding too |
| ModelAudit | gave up on raw tensor data that starts like some other format | nothing. PyTorch only ever reads that data as numbers |
| ModelAudit | gave up looking for the source code of a function | nothing. That is about PyTorch, which isn't installed next to the scanners, not about the file |
| ModelAudit | gave up inside an archive in the file | whatever the scan of that archive says |
| picklescan, ModelScan | error on a joblib file | not scanned. They trip over the raw arrays, ModelAudit steps over them |

It also goes the other way. As soon as ModelAudit has a finding, its exit code no longer tells that it couldn't read everything. ModelGuard goes through its notes, and any gap that isn't in this table makes the scan `INCOMPLETE`.

## what the jobs can touch

The upload is the one thing nobody trusts, so whatever opens it is boxed in:

- no network, apart from the node it runs on, which Kubernetes always lets a pod reach. This is a NetworkPolicy, so it needs a network plugin that enforces those
- no Kubernetes token
- not root, read-only root filesystem, all capabilities dropped, default seccomp profile
- its own upload (read-only) and its own result folder, not other scans and not the verdicts

Only the API has a Kubernetes token. It can create and read Jobs in its own namespace, nothing else.

## things to know when you run it

- The app's namespace has to be able to pull the webhook image, because the file check comes from there. Nodes of another CPU type need an image built for them.
- Helm makes a certificate for the webhook on the first install and keeps it on upgrades. Tools that only render the chart, like Argo CD, can't look up the old one and make a new one every time.
- With the API or the webhook down, pods that name a scan have to wait. `webhook.failurePolicy: Ignore` turns that around.

## without a cluster

`docker compose` builds one image with everything, and the API runs the scanner and the tester as subprocesses. Handy for trying it out, but there is no sandbox around them then.
