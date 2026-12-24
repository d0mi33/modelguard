# threat model

## what it is for

**A model file that runs code when it is loaded** (ATLAS AML.T0010.003, AML.T0011.000). Pickle can carry any Python call, and PyTorch checkpoints, joblib dumps and plain `.pkl` files are all pickle inside. Four scanners read the file in a pod with no network. If one of them finds a dangerous call, pods that name the scan don't start.

**A good scan on a bad file.** The scan belongs to a hash. Right before the app starts, the file it is about to open gets hashed in its own image, with its own mounts. If that isn't the file that was scanned, the app doesn't start.

**Skipping the check** (AML.T0011). A scan id that failed, never finished or never existed is refused. So is a pod with a typo in the annotation, a pod that doesn't say where its model is, and every scan id while the API or the webhook is down. That can't take the cluster down with it, because pods without an annotation never go through the webhook. In namespaces labelled `modelguard.io/guard: "true"` the annotation can't be left out either.

**A model that is easy to fool** (AML.T0015, AML.T0040). Small nudges to an input flip the answer. Measured with and without access to the weights.

**A model that gives away its training data** (AML.T0024.000). Loss based membership inference, reported as AUC and TPR at 1% FPR.

## what gets past it

- **New tricks.** The scanners mostly look for calls known to be dangerous, and ways around them get published regularly. A call nobody knows is a warning, not a failure. PASS means nothing was found. It does not mean safe.
- **Namespaces without the label.** There, a pod that names no scan is not checked.
- **A file that changes after the start.** It is hashed once, before the app comes up, and not again when only the app's container restarts. Mount models read-only.
- **An app that downloads its own model.** The check runs before the app, so do the download in an init container.
- **People who may edit running pods or namespaces.** They can change the image of a pod or take the label off. That is what RBAC is for.
- **A scanner that gets taken over.** The file could exploit a bug in one of the parsers and write itself a clean result. It would only get its own verdict that way, not others, and it has no network and no token.
- **Behaviour trained into the weights.** A model can be clean as a file and still answer wrong on a secret trigger. Nothing here looks for that.
- **Code next to the model.** Custom Python files, configs and templates that ship in the same repository are not scanned.
- **Anyone who can reach the API.** It has no login. The chart keeps it inside the cluster, and only the webhook and pods labelled `modelguard.io/client: "true"` can talk to it.
