from pathlib import Path

import numpy as np
import pytest

pytest.importorskip("torch")

from tester import test_model as tester  # noqa: E402

DATA = np.load("examples/example_data.npz")
MODEL = tester.load_model(Path("examples/example_model.pt"), DATA["X_train"].shape[1])


@pytest.fixture(scope="module")
def targets():
    return tester.pick_targets(MODEL, DATA["X_test"], DATA["y_test"], 50)


def test_no_room_to_move_means_no_evasion(targets):
    low, high = tester.bounds(targets, DATA["X_train"], 1e-6)
    assert tester.white_box(MODEL, targets, low, high) == 0
    assert tester.black_box(MODEL, targets, low, high, 10)[0] == 0


def test_more_room_makes_it_easier(targets):
    rates = [
        tester.white_box(MODEL, targets, *tester.bounds(targets, DATA["X_train"], eps)) for eps in (0.1, 0.5)
    ]
    assert 0 < rates[0] < rates[1]


def test_attack_stays_inside_the_bounds(targets):
    low, high = tester.bounds(targets, DATA["X_train"], 0.1)
    assert (low <= targets).all() and (targets <= high).all()
    assert (high - low <= 0.2 * DATA["X_train"].std(axis=0) + 1e-6).all()


def test_membership_on_a_model_that_did_not_overfit():
    result = tester.membership(MODEL, (DATA["X_train"], DATA["y_train"]), (DATA["X_test"], DATA["y_test"]))
    assert 0.4 < result["auc"] < 0.6
