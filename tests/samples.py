"""Stand-ins for real checkpoints. The trap would only run `true`, and nothing here ever loads it."""

import argparse
import json
import os
import pickle
import sys
import zipfile
from pathlib import Path


class Trap:
    def __init__(self, command: str = "true"):
        self.command = command

    def __reduce__(self):
        return os.system, (self.command,)


def checkpoint(path: Path, content: bytes) -> Path:
    """Same layout as torch.save, a zip with the pickle inside."""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("model/data.pkl", content)
        archive.writestr("model/version", "3\n")
    return path


def clean(folder: Path) -> Path:
    return checkpoint(folder / "clean.pt", pickle.dumps({"layer.weight": [0.1, 0.2]}, protocol=2))


def trap(folder: Path) -> Path:
    content = {"layer.weight": [0.1, 0.2], "extra": Trap()}
    return checkpoint(folder / "trap.pt", pickle.dumps(content, protocol=2))


def settings(folder: Path) -> Path:
    """Harmless, but it brings an object along that isn't weights. That is worth a warning."""
    content = {"layer.weight": [0.1, 0.2], "args": argparse.Namespace(lr=0.1)}
    return checkpoint(folder / "settings.pt", pickle.dumps(content, protocol=2))


def trapped_export(source: Path, folder: Path, where: str, command: str) -> Path:
    """An export from torch.export.save with a pickle in one of the two places that take any object."""
    payload = pickle.dumps(Trap(command), protocol=2)
    if where.endswith(".pt"):
        payload = checkpoint(folder / "inputs.pt", payload).read_bytes()
    constant = {"path_name": Path(where).name, "is_param": False, "use_pickle": True, "tensor_meta": None}
    path = folder / "trap.pt2"
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(path, "w") as trapped:
        top = original.namelist()[0].split("/")[0]
        members = {name: original.read(name) for name in original.namelist()}
        members[f"{top}/{where}"] = payload
        if "constants" in where:
            config = f"{top}/data/constants/model_constants_config.json"
            members[config] = json.dumps({"config": {"c": constant}}).encode()
        for name, content in members.items():
            trapped.writestr(name, content)
    return path


if __name__ == "__main__":
    for make in (clean, settings, trap):
        print(make(Path(sys.argv[1])))
