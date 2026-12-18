# threat model

## what we're protecting

- Model integrity — deployed models haven't been tampered with
- Training data privacy — model doesn't leak membership information
- Robustness — model isn't trivially evadable
- Deployment pipeline — untested models can't reach production

## attack surfaces

**Model file supply chain** (ATLAS AML.T0010) — Attacker publishes a poisoned model on HuggingFace or compromises an internal registry. The pickle format allows arbitrary code execution on load. We catch this with four independent file scanners running in isolated pods with no network.

**Adversarial evasion** (ATLAS AML.T0015) — Attacker crafts inputs that flip the model's decision. We measure worst-case with PGD (white-box) and random search (black-box, query-limited).

**Membership inference** (ATLAS AML.T0137) — Attacker determines whether specific records were in the training set. We run loss-based inference and report AUC + TPR at 1% FPR.

**Deployment bypass** (ATLAS AML.T0011) — Someone deploys a model that was never scanned. The admission webhook blocks pods that reference a failed or missing scan.

## trust boundaries

Everything inside the cluster is trusted infrastructure. The uploaded model file is the only untrusted input. Scanner and tester pods are sandboxed: no egress, non-root, seccomp, dropped caps. The API sanitizes filenames and enforces upload size limits. The webhook validates scan IDs as hex before using them in URLs.

The webhook is fail-open — if the API is down, pods are allowed with a warning. This is deliberate: blocking the entire cluster because the scan API is flaky would be worse than the risk it's supposed to prevent.
