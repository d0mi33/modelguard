# linkedin draft

Been thinking about this for a while - we scan our code for vulnerabilities in CI, but nobody scans their ML models before deploying them. Pickle files can literally execute arbitrary code on load. A model pulled from a public hub could have a backdoor baked in.

So I built modelguard. It's a Kubernetes-native pipeline that sits in the deployment path and scans models before they go live:

- 4 file scanners check for hidden code execution (picklescan, ModelScan, Fickling, ModelAudit)
- PGD + black-box attacks test adversarial robustness
- Membership inference checks whether the model leaks training data
- Everything maps to MITRE ATLAS technique IDs
- A K8s admission webhook blocks deployment if the scan fails

The whole thing runs as K8s Jobs - scanner and tester pods are sandboxed (no network, non-root, seccomp). Built the API in Python/FastAPI, the webhook in Go (stdlib only), plus Helm chart, Terraform for EKS, and GH Actions CI/CD.

If you're shipping models to production, your pipeline should probably be checking them too.

Repo: [link]

#MLSecurity #Kubernetes #DevSecOps #MLOps

---

## shorter version

We scan our code in CI but not our ML models? Pickle files run arbitrary code on load.

Built modelguard - K8s-native pipeline that scans models for backdoors and adversarial vulnerabilities before deployment. 4 file scanners, adversarial robustness testing, MITRE ATLAS mapping, admission webhook that blocks bad models.

Python + Go + Helm + Terraform.

[link]

#MLSecurity #Kubernetes #DevSecOps
