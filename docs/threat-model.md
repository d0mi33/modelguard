# threat model

## what it is for

**A model file that runs code when it is loaded** (ATLAS AML.T0010.003, AML.T0011.000). Pickle can carry any Python call, and PyTorch checkpoints, joblib dumps and plain `.pkl` files are all pickle inside. Four scanners read the file in a pod with no network. If one of them finds a dangerous call, pods that name the scan don't start.

**A model that is easy to fool** (AML.T0015, AML.T0040). Small nudges to an input flip the answer. Measured with and without access to the weights.

**A model that gives away its training data** (AML.T0024.000). Loss based membership inference, reported as AUC and TPR at 1% FPR.

**Skipping the check** (AML.T0011). A scan id that failed, never finished or never existed is refused. So is every scan id while the API or the webhook is down, because the default is to fail closed. That can't take the cluster down with it: pods without the annotation never go through the webhook.

## what gets past it

- **Pods without the annotation.** Nothing makes people add it. Use a policy (Kyverno, Gatekeeper, ValidatingAdmissionPolicy) if it has to be there.
- **A good scan id on a pod that loads something else.** The webhook sees the id, not the file. The report has the SHA-256 of what was scanned, compare it where the model is loaded.
- **New tricks.** The scanners mostly look for calls known to be dangerous, and ways around them get published regularly. PASS means four scanners found nothing. It does not mean safe.
- **Behaviour trained into the weights.** A model can be clean as a file and still answer wrong on a secret trigger. Nothing here looks for that.
- **Code next to the model.** Custom Python files, configs and templates that ship in the same repository are not scanned.
- **Anyone who can reach the API.** It has no login. The chart keeps it inside the cluster, and only the webhook and pods labelled `modelguard.io/client: "true"` can talk to it.
