"""Attack a small tabular classifier: can inputs be nudged past it, and does it leak its training data?"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import roc_auc_score, roc_curve


def build_model(n_features: int, n_classes: int = 2) -> nn.Sequential:
    """The one architecture the tester knows. Change this to test your own."""
    return nn.Sequential(
        nn.Linear(n_features, 64),
        nn.ReLU(),
        nn.Linear(64, 64),
        nn.ReLU(),
        nn.Linear(64, n_classes),
    )


def load_model(path: Path, n_features: int) -> nn.Sequential:
    model = build_model(n_features)
    weights = torch.load(path, map_location="cpu", weights_only=True)
    model.load_state_dict(weights.get("state_dict", weights))
    return model.eval()


def positive_score(model: nn.Module, X: np.ndarray) -> np.ndarray:
    with torch.no_grad():
        return model(torch.tensor(X, dtype=torch.float32)).softmax(dim=1)[:, 1].numpy()


def pick_targets(model: nn.Module, X: np.ndarray, y: np.ndarray, n: int) -> np.ndarray:
    """Positives the model gets right. There is nothing to evade on the ones it already misses."""
    detected = np.where((positive_score(model, X) > 0.5) & (y == 1))[0]
    if len(detected) == 0:
        raise SystemExit("the model detects no positive sample, nothing to attack")
    return X[np.random.RandomState(42).choice(detected, min(n, len(detected)), replace=False)]


def bounds(X: np.ndarray, X_train: np.ndarray, eps: float) -> tuple[np.ndarray, np.ndarray]:
    """Each feature may move eps standard deviations, and not past what training data looks like."""
    reach = eps * X_train.std(axis=0)
    low = np.maximum(X - reach, np.minimum(X, X_train.min(axis=0)))
    high = np.minimum(X + reach, np.maximum(X, X_train.max(axis=0)))
    return low.astype(np.float32), high.astype(np.float32)


def white_box(model: nn.Module, X: np.ndarray, low: np.ndarray, high: np.ndarray, steps: int = 40) -> float:
    """PGD towards the negative class. Returns the share of samples that flip."""
    lo, hi = torch.tensor(low), torch.tensor(high)
    x = torch.tensor(X, dtype=torch.float32)
    target = torch.zeros(len(X), dtype=torch.long)
    for _ in range(steps):
        x.requires_grad_(True)
        (grad,) = torch.autograd.grad(nn.functional.cross_entropy(model(x), target), x)
        x = torch.clamp(x.detach() - (hi - lo) / 10 * grad.sign(), lo, hi)
    return float((positive_score(model, x.numpy()) <= 0.5).mean())


def black_box(
    model: nn.Module, X: np.ndarray, low: np.ndarray, high: np.ndarray, budget: int
) -> tuple[float, float]:
    """Random search that only sees the score. Returns the share that flip and the mean queries used."""
    rng = np.random.RandomState(42)
    flipped, queries = 0, 0
    for x, lo, hi in zip(X, low, high, strict=True):
        best = positive_score(model, x[None])[0]
        for _ in range(budget):
            i = rng.randint(len(x))
            trial = x.copy()
            trial[i] = lo[i] if rng.rand() < 0.5 else hi[i]
            score = positive_score(model, trial[None])[0]
            queries += 1
            if score < best:
                x, best = trial, score
            if best <= 0.5:
                flipped += 1
                break
    return flipped / len(X), queries / len(X)


def membership(model: nn.Module, members: tuple, others: tuple) -> dict:
    """Loss based membership inference: models tend to be surer about records they were trained on."""

    def loss(X, y):
        with torch.no_grad():
            logits = model(torch.tensor(X, dtype=torch.float32))
            return nn.functional.cross_entropy(
                logits, torch.tensor(y, dtype=torch.long), reduction="none"
            ).numpy()

    seen, unseen = loss(*members), loss(*others)
    truth = np.r_[np.ones(len(seen)), np.zeros(len(unseen))]
    guess = -np.r_[seen, unseen]
    fpr, tpr, _ = roc_curve(truth, guess)
    return {
        "auc": round(float(roc_auc_score(truth, guess)), 4),
        "tpr_at_1pct_fpr": round(float(tpr[fpr <= 0.01].max()), 4),
        "n_members": len(seen),
        "n_nonmembers": len(unseen),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--data", required=True, type=Path, help="NPZ with X_train, y_train, X_test, y_test")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--config", default="{}", type=json.loads)
    args = parser.parse_args()

    eps = args.config.get("eps", 0.1)
    budget = args.config.get("blackbox_budget", 50)
    data = np.load(args.data)
    model = load_model(args.model, data["X_train"].shape[1])

    X = pick_targets(model, data["X_test"], data["y_test"], args.config.get("n_evasion_targets", 50))
    low, high = bounds(X, data["X_train"], eps)
    white = white_box(model, X, low, high)
    black, queries = black_box(model, X, low, high, budget)
    common = {"n_targets": len(X), "eps": eps}
    results = {
        "adversarial": {
            "evasion": {"success_rate": round(white, 4), **common},
            "blackbox": {
                "success_rate": round(black, 4),
                "budget": budget,
                "mean_queries": round(queries, 1),
                **common,
            },
        }
    }
    if args.config.get("run_membership", True):
        results["membership"] = membership(
            model, (data["X_train"], data["y_train"]), (data["X_test"], data["y_test"])
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    partial = args.output.with_suffix(".tmp")
    partial.write_text(json.dumps(results, indent=2))
    partial.replace(args.output)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
