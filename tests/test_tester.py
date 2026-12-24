import json
import os
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

pytest.importorskip("torch")

from tester import test_model as tester  # noqa: E402

from . import samples  # noqa: E402

EXAMPLE = Path("examples/example_model.pt2")
DATA = np.load("examples/example_data.npz")
TRAIN, TEST = ((DATA[f"X_{part}"], DATA[f"y_{part}"]) for part in ("train", "test"))
MODEL = tester.load_model(EXAMPLE)


@pytest.fixture(scope="module")
def targets():
    return tester.pick_targets(MODEL, *TEST, 50)


def test_no_room_to_move_means_no_evasion(targets):
    room = tester.bounds(targets[0], TRAIN[0], 1e-6)
    assert tester.white_box(MODEL, *targets, *room) == 0
    assert tester.black_box(MODEL, *targets, *room, 10)[0] == 0


def test_more_room_makes_it_easier(targets):
    rates = [tester.white_box(MODEL, *targets, *tester.bounds(targets[0], TRAIN[0], e)) for e in (0.1, 0.5)]
    assert 0 < rates[0] < rates[1]


def test_attack_stays_inside_the_bounds(targets):
    low, high = tester.bounds(targets[0], TRAIN[0], 0.1)
    assert (low <= targets[0]).all() and (targets[0] <= high).all()
    assert (high - low <= 0.2 * TRAIN[0].std(axis=0) + 1e-6).all()


def test_membership_on_a_model_that_did_not_overfit():
    assert 0.4 < tester.membership(MODEL, TRAIN, TEST)["auc"] < 0.6


def test_membership_on_a_model_that_knows_its_records_by_heart():
    def model(x):  # sure about everything above zero
        return 10 * x

    X = np.eye(2, dtype=np.float32)[np.zeros(50, int)]
    result = tester.membership(model, (X, np.zeros(50, int)), (-X, np.zeros(50, int)))
    assert result["auc"] == result["tpr_at_1pct_fpr"] == 1


def test_one_score_per_sample_is_a_yes_or_no(tmp_path):
    import torch

    class Yes(torch.nn.Module):
        def forward(self, x):
            return x.sum(dim=1, keepdim=True)

    path = tmp_path / "yes.pt2"
    torch.export.save(torch.export.export(Yes(), (torch.ones(1, 3),)), path)
    scores = tester.load_model(path)(torch.ones(1, 3))
    assert scores.tolist() == [[0, 3]]


@pytest.mark.parametrize("size", [1, 2])
def test_a_fixed_batch_size_is_no_problem(tmp_path, size):
    import torch

    net = torch.nn.Linear(3, 2)
    path = tmp_path / "fixed.pt2"
    torch.export.save(torch.export.export(net, (torch.ones(size, 3),)), path)
    x = torch.rand(5, 3, requires_grad=True)
    scores = tester.load_model(path)(x)
    assert torch.allclose(scores, net(x))
    grads = [torch.autograd.grad(out.square().sum(), x)[0] for out in (scores, net(x))]
    assert torch.allclose(*grads)


def test_the_result_says_why_the_attacks_failed(tmp_path, monkeypatch):
    output = tmp_path / "result.json"
    args = ["--model", "examples/example_model.pt", "--data", "examples/example_data.npz", "--output", output]
    monkeypatch.setattr(sys, "argv", ["test_model", *map(str, args)])
    tester.main()
    assert json.loads(output.read_text())["error"].startswith("can't load it as a torch.export model")


@pytest.mark.parametrize("where", ["data/sample_inputs/model.pt", "data/constants/opaque_obj_0"])
def test_a_trap_in_an_export_never_runs(tmp_path, where):
    ran = tmp_path / "ran"
    path = samples.trapped_export(EXAMPLE, tmp_path, where, f"touch {ran}")

    env = {k: v for k, v in os.environ.items() if k != "TORCH_FORCE_WEIGHTS_ONLY_LOAD"}
    plain = [sys.executable, "-c", f"import torch; torch.export.load({str(path)!r})"]
    subprocess.run(plain, env=env, capture_output=True, timeout=60)
    assert ran.exists(), "this trap doesn't even work on plain PyTorch"

    ran.unlink()
    with pytest.raises(ValueError):
        tester.load_model(path)
    assert not ran.exists()
