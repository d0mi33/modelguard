"""Does it work? Scans 40 trapped files and 40 ordinary ones and counts, for each scanner on its own and
for ModelGuard. Fails if ModelGuard misses a trap or calls an ordinary file malicious.

    python -m tests.corpus
    python -m tests.corpus --image modelguard-scanner:0.3.0

The second one scans in the image the cluster uses. ModelAudit answers differently there, because it finds
no PyTorch to look functions up in.

The ordinary files come out of the real libraries. The traps only ever get read, never loaded, and the
command in them is `true`.
"""

import argparse
import functools
import gzip
import json
import os
import pickle
import pkgutil
import subprocess
import sys
import tempfile
import warnings
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

os.environ["KERAS_BACKEND"] = "torch"
warnings.filterwarnings("ignore")

import joblib  # noqa: E402
import keras  # noqa: E402
import numpy as np  # noqa: E402
import onnx  # noqa: E402
import safetensors.torch  # noqa: E402
import torch  # noqa: E402
from sklearn import ensemble, linear_model, pipeline, preprocessing, svm  # noqa: E402
from torch import nn  # noqa: E402

from scanner import scan  # noqa: E402

from . import samples  # noqa: E402

# One trap each. All of them are on somebody's list of dangerous functions already.
CALLS = """
    subprocess.Popen os.popen os.execv builtins.exec builtins.eval builtins.getattr runpy.run_path
    importlib.import_module pty.spawn code.interact timeit.timeit cProfile.run pydoc.pipepager
    ctypes.CDLL shutil.rmtree socket.create_connection urllib.request.urlopen webbrowser.open
    torch.hub.load numpy.load
""".split()


class Block(nn.Module):
    def __init__(self, width):
        super().__init__()
        layers = [nn.Conv2d(width, width, 3, padding=1), nn.BatchNorm2d(width), nn.ReLU()]
        self.layers = nn.Sequential(*layers, *(nn.Conv2d(width, width, 3, padding=1), nn.BatchNorm2d(width)))

    def forward(self, x):
        return torch.relu(x + self.layers(x))


def mlp():
    return nn.Sequential(nn.Linear(10, 64), nn.BatchNorm1d(64), nn.ReLU(), nn.Linear(64, 2)).eval()


def resnet(depth=16, width=32):
    blocks = [Block(width) for _ in range(depth)]
    head = [nn.AdaptiveAvgPool2d(1), nn.Flatten(), nn.Linear(width, 10)]
    return nn.Sequential(nn.Conv2d(3, width, 3), *blocks, *head).eval()


def transformer(layers=12, width=64):
    layer = nn.TransformerEncoderLayer(width, 4, 4 * width, batch_first=True)
    return nn.Sequential(
        nn.Embedding(1000, width), nn.TransformerEncoder(layer, layers, enable_nested_tensor=False)
    )


def training_run():
    model = mlp()
    optimizer = torch.optim.Adam(model.parameters())
    model(torch.randn(8, 10)).sum().backward()
    optimizer.step()
    return {"model": model.state_dict(), "optimizer": optimizer.state_dict(), "epoch": 3}


def keras_model(*extra):
    layers = [keras.layers.Dense(16, activation="relu"), keras.layers.BatchNormalization(), *extra]
    return keras.Sequential([keras.Input((8,)), *layers, keras.layers.Dense(3)])


def keras_cnn():
    layers = [keras.layers.Conv2D(8, 3), keras.layers.Flatten(), keras.layers.Dense(3)]
    return keras.Sequential([keras.Input((16, 16, 3)), *layers])


def onnx_model():
    weights = onnx.numpy_helper.from_array(np.random.randn(8, 3).astype(np.float32), "w")
    x, y = (onnx.helper.make_tensor_value_info(n, 1, [None, s]) for n, s in (("x", 8), ("y", 3)))
    node = onnx.helper.make_node("MatMul", ["x", "w"], ["y"])
    return onnx.helper.make_model(onnx.helper.make_graph([node], "g", [x], [y], [weights]))


def export(model, x, path):
    torch.export.save(torch.export.export(model, (x,)), path)


def torchserve(path: Path, checkpoint: Path) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.write(checkpoint, "model.pt")
        archive.writestr("handler.py", "from ts.torch_handler.image_classifier import ImageClassifier\n")
        about = {"modelName": "m", "serializedFile": "model.pt", "handler": "handler.py"}
        archive.writestr("MAR-INF/MANIFEST.json", json.dumps({"runtime": "python", "model": about}))


def ordinary(folder: Path) -> None:
    """What people save after training. The first 25 are weights and nothing else."""
    torch.manual_seed(0)
    np.random.seed(0)
    X, y = np.random.randn(200, 8), np.random.randint(0, 2, 200)
    image = torch.randn(2, 3, 16, 16)

    torch.save(mlp().state_dict(), folder / "mlp.pt")
    torch.save(resnet(2).state_dict(), folder / "cnn.pth")
    for i in range(2):
        torch.save(resnet().state_dict(), folder / f"resnet_{i}.pt")
    torch.save(transformer().state_dict(), folder / "transformer.pt")
    torch.save(transformer(24, 32).state_dict(), folder / "pytorch_model.bin")
    torch.save(nn.LSTM(16, 32, 2).state_dict(), folder / "lstm.pt")
    torch.save(resnet().half().state_dict(), folder / "float16.pt")
    torch.save(transformer().bfloat16().state_dict(), folder / "bfloat16.pt")
    small = {k: (v * 127).clamp(-128, 127).to(torch.int8) for k, v in resnet(4).state_dict().items()}
    torch.save(small, folder / "int8.pt")
    old = {"_use_new_zipfile_serialization": False}
    torch.save(resnet(4).state_dict(), folder / "before_1.6.pt", **old)
    torch.save(transformer(2).state_dict(), folder / "before_1.6.bin", **old)
    torch.save(training_run(), folder / "training.ckpt")
    torch.save(training_run() | {"rng": torch.get_rng_state()}, folder / "training_rng.ckpt")
    export(mlp(), torch.randn(2, 10), folder / "mlp.pt2")
    export(resnet(8), image, folder / "resnet.pt2")
    safetensors.torch.save_file(mlp().state_dict(), folder / "model.safetensors")
    np.save(folder / "array.npy", X)
    np.savez(folder / "arrays.npz", X=X, y=y)
    np.savez_compressed(folder / "arrays_compressed.npz", X=X, y=y)
    onnx.save(onnx_model(), folder / "model.onnx")
    keras_model().save(folder / "keras.keras")
    keras_model().save(folder / "keras.h5")
    keras_model().save_weights(folder / "keras.weights.h5")
    keras_cnn().save(folder / "keras_cnn.keras")

    settings = argparse.Namespace(lr=0.1, layers=[64, 64])
    torch.save(training_run() | {"args": settings}, folder / "with_settings.pt")
    torch.save(training_run() | {"mean": X.mean(0), "best": np.float64(0.9)}, folder / "with_numpy.pt")
    torch.save(resnet(2), folder / "whole_model.pt")
    torchserve(folder / "resnet.mar", folder / "resnet_0.pt")
    torch.jit.script(mlp()).save(folder / "torchscript.pt")
    torch.jit.trace(resnet(2), image).save(folder / "torchscript_traced.pt")
    keras_model(keras.layers.Lambda(lambda x: x * 2)).save(folder / "keras_lambda.keras")
    forest = ensemble.RandomForestClassifier(10).fit(X, y)
    scaled = pipeline.make_pipeline(preprocessing.StandardScaler(), svm.SVC()).fit(X, y)
    boosted = ensemble.GradientBoostingClassifier(n_estimators=10).fit(X, y)
    (folder / "logreg.pkl").write_bytes(pickle.dumps(linear_model.LogisticRegression().fit(X, y)))
    (folder / "forest.pkl").write_bytes(pickle.dumps(forest))
    (folder / "pipeline.pkl").write_bytes(pickle.dumps(scaled))
    joblib.dump(forest, folder / "forest.joblib")
    joblib.dump(scaled, folder / "pipeline.joblib")
    joblib.dump(boosted, folder / "boosted_compressed.joblib", compress=3)
    joblib.dump({"X": X, "y": y}, folder / "arrays.joblib")
    joblib.dump(linear_model.Ridge().fit(X, y), folder / "ridge.joblib")


def call(name: str) -> bytes:
    """A pickle that calls one function. Written by hand, because pickle.dumps would need the real thing."""
    pkgutil.resolve_name(name)  # but it has to exist
    module, _, function = name.rpartition(".")
    return b"\x80\x02c" + f"{module}\n{function}\n".encode() + b"X\x04\x00\x00\x00true\x85R."


def traps(folder: Path) -> None:
    """The same trick in 20 places, then 20 other functions in the usual place."""
    bait = pickle.dumps({"layer.weight": [0.1, 0.2]}, protocol=2)
    trap = pickle.dumps(samples.Trap(), protocol=2)

    def write(name, content):
        (folder / name).write_bytes(content)

    write("plain.pkl", trap)
    write("as_text.pkl", pickle.dumps(samples.Trap(), protocol=0))
    write("old_opcode.pkl", b"(S'true'\nios\nsystem\n.")
    write("name_from_memo.pkl", b"\x80\x04\x8c\x02os\x94\x8c\x06system\x940h\x00h\x01\x93\x8c\x04true\x85R.")
    write("second_in_file.pkl", bait + trap)
    write("broken_end.pkl", trap[:-1] + b"\xff\xff")
    write("gzipped.pkl.gz", gzip.compress(trap))
    joblib.dump(samples.Trap(), folder / "plain.joblib")
    joblib.dump(samples.Trap(), folder / "zlib.joblib", compress=3)
    joblib.dump(samples.Trap(), folder / "lzma.joblib", compress=("lzma", 3))
    objects = np.array([samples.Trap()], dtype=object)
    np.save(folder / "objects.npy", objects, allow_pickle=True)
    np.savez(folder / "objects.npz", objects=objects)
    checkpoint = samples.trap(folder)
    torch.save({"a": samples.Trap()}, folder / "before_1.6.bin", _use_new_zipfile_serialization=False)
    write("renamed.safetensors", checkpoint.read_bytes())
    write("no_extension", checkpoint.read_bytes())
    torchserve(folder / "torchserve.mar", checkpoint)
    example = Path("examples/example_model.pt2")
    for name, where in (
        ("sample_input", "data/sample_inputs/model.pt"),
        ("constant", "data/constants/opaque_obj_0"),
    ):
        samples.trapped_export(example, folder, where, "true").rename(folder / f"{name}.pt2")
    (folder / "inputs.pt").unlink()
    keras_model(keras.layers.Lambda(lambda x: __import__("os").system("true") or x)).save(
        folder / "lambda.keras"
    )

    for name in CALLS:
        samples.checkpoint(folder / f"{name}.pt", call(name))


def scan_in(image: str, path: Path) -> dict:
    path.chmod(0o644)  # the image has a user of its own
    with tempfile.TemporaryDirectory() as out:
        os.chmod(out, 0o777)
        mounts = "-v", f"{path}:/in/{path.name}:ro", "-v", f"{out}:/out"
        command = "--model", f"/in/{path.name}", "--output", "/out/result.json"
        subprocess.run(
            ["docker", "run", "--rm", "--network=none", *mounts, image, *command],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        return json.loads((Path(out) / "result.json").read_text())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--details", action="store_true", help="print the answer for every file")
    parser.add_argument("--image", help="scan in this image instead of right here")
    args = parser.parse_args()
    scan_file = functools.partial(scan_in, args.image) if args.image else scan.scan_file

    with tempfile.TemporaryDirectory() as tmp:
        files = {}
        for make in (traps, ordinary):
            folder = Path(tmp) / make.__name__
            folder.mkdir()
            make(folder)
            files[make.__name__] = sorted(folder.iterdir())
        with ThreadPoolExecutor(os.cpu_count()) as pool:
            results = {kind: list(pool.map(scan_file, paths)) for kind, paths in files.items()}

    def said(scans, name):  # what a scanner says on its own, before ModelGuard overrules it
        answers = [r["scanners"][name] for r in scans]
        return [a.get("said", a["verdict"]) for a in answers]

    table = {name: [said(scans, name) for scans in results.values()] for name in scan.SCANNERS}
    table["ModelGuard"] = [[r["verdict"] for r in scans] for scans in results.values()]

    if args.details:
        for i, (kind, scans) in enumerate(results.items()):
            for r, *row in zip(scans, *(column[i] for column in table.values())):
                print(f"{kind:<9}{r['model']:<30}", *(f"{verdict:<12}" for verdict in row))
        print()

    print(f"{'':<12}{'traps caught':>14}{'false alarms':>14}{'warnings':>10}")
    for name, (trapped, fine) in table.items():
        caught = trapped.count("malicious")
        alarms = sum(verdict in ("malicious", "error", "incomplete") for verdict in fine)
        row = f"{caught} of {len(trapped)}", f"{alarms} of {len(fine)}", fine.count("warning")
        print(f"{name:<12}{row[0]:>14}{row[1]:>14}{row[2]:>10}")

    missed = [r["model"] for r in results["traps"] if r["verdict"] != "malicious"]
    accused = [r["model"] for r in results["ordinary"] if r["verdict"] == "malicious"]
    if missed or accused:
        print(f"\nmissed: {missed}\nwrongly accused: {accused}")
    return bool(missed or accused)


if __name__ == "__main__":
    sys.exit(main())
