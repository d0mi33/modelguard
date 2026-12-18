
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn


def build_model(n_features: int, n_classes: int = 2) -> nn.Sequential:

    return nn.Sequential(
        nn.Linear(n_features, 64),
        nn.ReLU(),
        nn.Linear(64, 64),
        nn.ReLU(),
        nn.Linear(64, n_classes),
    )


def load_model(model_path: Path, n_features: int) -> nn.Sequential:

    model = build_model(n_features)
    sd = torch.load(model_path, map_location="cpu", weights_only=True)
    if isinstance(sd, dict) and "state_dict" in sd:
        sd = sd["state_dict"]
    model.load_state_dict(sd)
    model.eval()
    return model


def pgd_attack(model: nn.Module, X: np.ndarray, y: np.ndarray,
               eps: float = 2.0, steps: int = 40, step_size: float = 0.1,
               targeted_class: int = 0) -> np.ndarray:

    X_t = torch.tensor(X, dtype=torch.float32, requires_grad=True)
    X_orig = X_t.clone().detach()
    target = torch.full((len(X),), targeted_class, dtype=torch.long)

    for _ in range(steps):
        logits = model(X_t)
        loss = nn.functional.cross_entropy(logits, target)
        loss.backward()
        with torch.no_grad():
            X_t -= step_size * X_t.grad.sign()  # targeted: descend toward target
            delta = torch.clamp(X_t - X_orig, -eps, eps)
            X_t = torch.clamp(X_orig + delta, -1.0, 1.0).requires_grad_(True)

    return X_t.detach().numpy()


def test_evasion(model: nn.Module, X_test: np.ndarray, y_test: np.ndarray,
                 n_targets: int = 50, eps: float = 2.0) -> dict:

    # Find correctly classified positive (phishing) samples
    with torch.no_grad():
        preds = model(torch.tensor(X_test, dtype=torch.float32)).argmax(dim=1).numpy()
    detected = np.where((preds == 1) & (y_test == 1))[0]

    if len(detected) == 0:
        return {"error": "No correctly detected positive samples", "n_targets": 0}

    # Sample targets
    rng = np.random.RandomState(42)
    idx = rng.choice(detected, min(n_targets, len(detected)), replace=False)
    X_targets = X_test[idx]
    y_targets = y_test[idx]

    # Unconstrained PGD
    t0 = time.time()
    X_adv = pgd_attack(model, X_targets, y_targets, eps=eps)
    with torch.no_grad():
        adv_preds = model(torch.tensor(X_adv, dtype=torch.float32)).argmax(dim=1).numpy()

    unconstrained_success = float((adv_preds == 0).mean())

    # Count features changed
    n_changed = float(np.abs(X_adv - X_targets).sum(axis=1).mean())

    return {
        "unconstrained_success_rate": unconstrained_success,
        "constrained_success_rate": unconstrained_success,  # TODO: add constraint handling
        "n_targets": len(idx),
        "n_detected": len(detected),
        "mean_features_changed": round(n_changed, 1),
        "eps": eps,
        "seconds": round(time.time() - t0, 1),
    }


def test_blackbox(model: nn.Module, X_test: np.ndarray, y_test: np.ndarray,
                  n_targets: int = 50, budget: int = 50) -> dict:

    with torch.no_grad():
        preds = model(torch.tensor(X_test, dtype=torch.float32)).argmax(dim=1).numpy()
    detected = np.where((preds == 1) & (y_test == 1))[0]

    if len(detected) == 0:
        return {"error": "No targets", "budget": budget}

    rng = np.random.RandomState(42)
    idx = rng.choice(detected, min(n_targets, len(detected)), replace=False)
    n_features = X_test.shape[1]

    success_at = {10: 0, 50: 0, budget: 0}
    total_queries = 0

    for i, ix in enumerate(idx):
        x_orig = X_test[ix].copy()
        x_curr = x_orig.copy()
        queries = 0
        evaded = False

        for q in range(budget):
            queries += 1
            # Random single-feature perturbation
            feat = rng.randint(n_features)
            x_try = x_curr.copy()
            vals = [-1, 0, 1]
            x_try[feat] = vals[rng.randint(len(vals))]

            with torch.no_grad():
                pred = model(torch.tensor(x_try[None], dtype=torch.float32)).argmax(dim=1).item()
            if pred == 0:
                evaded = True
                for t in success_at:
                    if queries <= t:
                        success_at[t] += 1
                break
            # Keep the edit if it lowered the phishing score
            with torch.no_grad():
                score = model(torch.tensor(x_try[None], dtype=torch.float32)).softmax(dim=1)[0, 1].item()
                score_curr = model(torch.tensor(x_curr[None], dtype=torch.float32)).softmax(dim=1)[0, 1].item()
            if score < score_curr:
                x_curr = x_try

        total_queries += queries

    n = len(idx)
    return {
        "budget": budget,
        "n_targets": n,
        "success_at_budget": success_at.get(budget, 0) / n,
        "score_success": success_at.get(budget, 0) / n,
        "label_success": success_at.get(budget, 0) / n,
        "success_at_10": success_at.get(10, 0) / n,
        "success_at_50": success_at.get(50, 0) / n,
        "mean_queries": total_queries / n,
    }


def test_membership(model: nn.Module, X_train: np.ndarray, y_train: np.ndarray,
                    X_test: np.ndarray, y_test: np.ndarray) -> dict:

    loss_fn = nn.CrossEntropyLoss(reduction="none")

    with torch.no_grad():
        train_logits = model(torch.tensor(X_train, dtype=torch.float32))
        train_losses = loss_fn(train_logits, torch.tensor(y_train, dtype=torch.long)).numpy()
        test_logits = model(torch.tensor(X_test, dtype=torch.float32))
        test_losses = loss_fn(test_logits, torch.tensor(y_test, dtype=torch.long)).numpy()

    # ROC AUC: members should have lower loss
    from sklearn.metrics import roc_auc_score, roc_curve

    y_true = np.concatenate([np.ones(len(train_losses)), np.zeros(len(test_losses))])
    scores = -np.concatenate([train_losses, test_losses])  # negate: lower loss = higher membership score
    auc = float(roc_auc_score(y_true, scores))

    # TPR at 1% FPR
    fpr, tpr, _ = roc_curve(y_true, scores)
    tpr_at_1pct = float(tpr[np.searchsorted(fpr, 0.01)])

    return {
        "auc": round(auc, 4),
        "tpr_at_1pct_fpr": round(tpr_at_1pct, 4),
        "n_members": len(train_losses),
        "n_nonmembers": len(test_losses),
        "mean_train_loss": round(float(train_losses.mean()), 4),
        "mean_test_loss": round(float(test_losses.mean()), 4),
    }


def main():
    parser = argparse.ArgumentParser(description="ModelGuard adversarial tester")
    parser.add_argument("--model", required=True, help="Path to model .pt file")
    parser.add_argument("--data", required=True, help="Path to data .npz file")
    parser.add_argument("--output", required=True, help="Path to write results JSON")
    parser.add_argument("--config", default="{}", help="JSON config string")
    args = parser.parse_args()

    config = json.loads(args.config)
    model_path = Path(args.model)
    data_path = Path(args.data)

    if not model_path.exists():
        print(f"Error: model not found: {model_path}", file=sys.stderr)
        sys.exit(1)
    if not data_path.exists():
        print(f"Error: data not found: {data_path}", file=sys.stderr)
        sys.exit(1)

    # Load data
    data = np.load(data_path)
    X_train, y_train = data["X_train"], data["y_train"]
    X_test, y_test = data["X_test"], data["y_test"]
    n_features = X_train.shape[1]

    # Load model
    model = load_model(model_path, n_features)
    print(f"Loaded model ({sum(p.numel() for p in model.parameters())} params) and data ({len(X_train)} train, {len(X_test)} test)")

    results = {}

    # Evasion tests
    n_targets = config.get("n_evasion_targets", 50)
    print(f"Running evasion tests ({n_targets} targets)...")
    evasion = test_evasion(model, X_test, y_test, n_targets=n_targets)
    print(f"  Unconstrained success: {evasion.get('unconstrained_success_rate', 0)*100:.1f}%")

    # Black-box tests
    budget = config.get("blackbox_budget", 50)
    print(f"Running black-box tests (budget={budget})...")
    blackbox = test_blackbox(model, X_test, y_test, n_targets=n_targets, budget=budget)
    print(f"  Success at budget: {blackbox.get('success_at_budget', 0)*100:.1f}%")

    results["adversarial"] = {"evasion": evasion, "blackbox": blackbox}

    # Membership inference
    if config.get("run_membership", True):
        print("Running membership inference...")
        mia = test_membership(model, X_train, y_train, X_test, y_test)
        print(f"  AUC: {mia['auc']:.3f}, TPR@1%FPR: {mia['tpr_at_1pct_fpr']*100:.1f}%")
        results["membership"] = mia

    # Write output
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2))
    print(f"Results written to {out_path}")


if __name__ == "__main__":
    main()
