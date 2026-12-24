"""Attack an exported PyTorch classifier: how easily is it fooled, and does it leak its training data?"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

os.environ["TORCH_FORCE_WEIGHTS_ONLY_LOAD"] = "1"  # torch.export.load turns the safe mode off

import numpy as np
import torch
from sklearn.metrics import roc_auc_score, roc_curve
from torch.export.pt2_archive import _package
from torch.nn.functional import cross_entropy

_package.pickle = None  # it also unpickles custom objects, and that has no safe mode

STEPS = 40
BATCH = 16  # small enough for images in 2 GB
MAX_RECORDS = 2000  # per side, plenty to tell members from the rest


def load_model(path: Path):
    """Return a function from a batch of inputs to one score per class.

    Bare weights don't say what the network looks like, so this takes what torch.export.save writes.
    """
    try:
        program = torch.export.load(path)
    except Exception as e:
        raise ValueError(f"can't load it as a torch.export model, {reason(e)}") from e
    model, size = program.module(), fixed_batch_size(program)

    def scores(x: torch.Tensor) -> torch.Tensor:
        if size:  # cut the batch up, and repeat the last row until every piece is full
            rows = torch.arange(-(-len(x) // size) * size).clamp(max=len(x) - 1)
            out = torch.cat([model(x[part]) for part in rows.split(size)])[: len(x)]
        else:
            out = model(x)
        # A lone score means yes or no. The no gets a zero, which is the same thing to a softmax.
        return torch.cat([torch.zeros_like(out), out], dim=1) if out.shape[1] == 1 else out

    return scores


def fixed_batch_size(program) -> int | None:
    """torch.export only takes batches of the size it was shown, unless it is told otherwise."""
    name = program.graph_signature.user_inputs[0]
    size = next(node for node in program.graph.nodes if node.name == name).meta["val"].shape[0]
    return size if isinstance(size, int) else None


def reason(e: Exception) -> str:
    """The first line says it, PyTorch likes to add a stack trace."""
    return next(iter(str(e).strip().splitlines()), type(e).__name__)[:200]


def run(model, X: np.ndarray) -> torch.Tensor:
    with torch.no_grad():
        return torch.cat([model(part) for part in torch.tensor(X).split(BATCH)])


def probabilities(model, X: np.ndarray) -> np.ndarray:
    return run(model, X).softmax(dim=1).numpy()


def pick_targets(model, X: np.ndarray, y: np.ndarray, n: int) -> tuple[np.ndarray, np.ndarray]:
    """Samples the model gets right. There is nothing to break on the others."""
    right = np.where(probabilities(model, X).argmax(axis=1) == y)[0]
    if len(right) == 0:
        raise ValueError("the model gets no test sample right, so there is nothing to attack")
    chosen = np.random.RandomState(42).choice(right, min(n, len(right)), replace=False)
    return X[chosen], y[chosen]


def bounds(X: np.ndarray, X_train: np.ndarray, eps: float) -> tuple[np.ndarray, np.ndarray]:
    """Each feature may move eps standard deviations, and not past what training data looks like."""
    reach = eps * X_train.std(axis=0)
    low = np.maximum(X - reach, np.minimum(X, X_train.min(axis=0)))
    high = np.minimum(X + reach, np.maximum(X, X_train.max(axis=0)))
    return low.astype(np.float32), high.astype(np.float32)


def white_box(model, X: np.ndarray, y: np.ndarray, low: np.ndarray, high: np.ndarray) -> float:
    """PGD away from the right answer. Returns the share of samples that end up wrong."""
    wrong = 0
    for i in range(0, len(X), BATCH):
        x, label, lo, hi = (torch.tensor(a[i : i + BATCH]) for a in (X, y, low, high))
        for _ in range(STEPS):
            x.requires_grad_(True)
            (grad,) = torch.autograd.grad(cross_entropy(model(x), label), x)
            x = torch.clamp(x.detach() + (hi - lo) / 10 * grad.sign(), lo, hi)
        wrong += int((run(model, x.numpy()).argmax(dim=1) != label).sum())
    return wrong / len(X)


def black_box(
    model, X: np.ndarray, y: np.ndarray, low: np.ndarray, high: np.ndarray, budget: int
) -> tuple[float, float]:
    """Random search that only sees the scores. Returns the share that flips and the mean queries used."""
    rng = np.random.RandomState(42)
    flipped, queries = 0, 0
    for x, label, lo, hi in zip(X, y, low, high, strict=True):
        best = probabilities(model, x[None])[0, label]
        for _ in range(budget):
            # push one feature in ten to its limit, up or down
            move = rng.permutation(x.size).reshape(x.shape) < max(1, x.size // 10)
            trial = np.where(move, np.where(rng.rand(*x.shape) < 0.5, lo, hi), x)
            answer = probabilities(model, trial[None])[0]
            queries += 1
            if answer.argmax() != label:
                flipped += 1
                break
            if answer[label] < best:
                x, best = trial, answer[label]
    return flipped / len(X), queries / len(X)


def membership(model, members: tuple, others: tuple) -> dict:
    """Loss based membership inference: models tend to be surer about records they were trained on."""

    def loss(X, y):
        some = np.random.RandomState(42).permutation(len(X))[:MAX_RECORDS]
        return cross_entropy(run(model, X[some]), torch.tensor(y[some]), reduction="none").numpy()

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


def attack(model_file: Path, data_file: Path, config: dict) -> dict:
    eps = config.get("eps", 0.1)
    budget = config.get("blackbox_budget", 50)
    data = np.load(data_file)
    train, test = (
        (data[f"X_{part}"].astype(np.float32), data[f"y_{part}"].astype(np.int64))
        for part in ("train", "test")
    )
    model = load_model(model_file)

    X, y = pick_targets(model, *test, config.get("n_evasion_targets", 50))
    low, high = bounds(X, train[0], eps)
    flipped, queries = black_box(model, X, y, low, high, budget)
    common = {"n_targets": len(X), "eps": eps}
    results = {
        "evasion": {"success_rate": round(white_box(model, X, y, low, high), 4), **common},
        "blackbox": {
            "success_rate": round(flipped, 4),
            "budget": budget,
            "mean_queries": round(queries, 1),
            **common,
        },
    }
    if config.get("run_membership", True):
        results["membership"] = membership(model, train, test)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--data", required=True, type=Path, help="NPZ with X_train, y_train, X_test, y_test")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--config", default="{}", type=json.loads)
    args = parser.parse_args()

    try:
        results = attack(args.model, args.data, args.config)
    except Exception as e:  # models fail in many ways, and the report should say how
        results = {"error": reason(e)}

    args.output.parent.mkdir(parents=True, exist_ok=True)
    partial = args.output.with_suffix(".tmp")
    partial.write_text(json.dumps(results, indent=2))
    partial.replace(args.output)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
