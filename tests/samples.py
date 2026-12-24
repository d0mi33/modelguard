"""Stand-ins for real checkpoints. The trap would only run `true`, and nothing here ever loads it."""

import os
import pickle
import sys
import zipfile
from pathlib import Path


class Trap:
    def __reduce__(self):
        return os.system, ("true",)


def checkpoint(path: Path, content: dict) -> Path:
    """Same layout as torch.save, a zip with the pickle inside."""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("model/data.pkl", pickle.dumps(content, protocol=2))
        archive.writestr("model/version", "3\n")
    return path


def clean(folder: Path) -> Path:
    return checkpoint(folder / "clean.pt", {"layer.weight": [0.1, 0.2]})


def trap(folder: Path) -> Path:
    return checkpoint(folder / "trap.pt", {"layer.weight": [0.1, 0.2], "extra": Trap()})


if __name__ == "__main__":
    print(clean(Path(sys.argv[1])), trap(Path(sys.argv[1])))
