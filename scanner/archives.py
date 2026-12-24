"""PyTorch checkpoints are zip files. This opens them without trusting what they say about themselves."""

from __future__ import annotations

import json
import re
import shutil
import uuid
import zipfile
from pathlib import Path

ZIP = b"PK\x03\x04"  # torch.load looks at the same four bytes
MAX_MEMBERS = 50
MAX_ARCHIVES = 512 * 1024 * 1024  # all archives inside the file together
MAX_PICKLES = 64 * 1024 * 1024  # all pickles in one archive together, a big checkpoint has 1 or 2 MB
MAX_CONFIG = 16 * 1024 * 1024


def is_zip(path: Path) -> bool:
    with path.open("rb") as f:
        return f.read(4) == ZIP


def unpack(archive: zipfile.ZipFile, members: list[zipfile.ZipInfo], folder: Path, limit: int) -> list[Path]:
    if len(members) > MAX_MEMBERS or sum(m.file_size for m in members) > limit:
        raise ValueError(f"the file unpacks to more than {MAX_MEMBERS} parts or {limit >> 20} MB")
    paths = []
    for member in members:
        path = folder / f"{uuid.uuid4().hex}{Path(member.filename).suffix}"
        with archive.open(member) as source, path.open("wb") as target:
            shutil.copyfileobj(source, target)
        paths.append(path)
    return paths


def pickles(path: Path, folder: Path) -> list[Path]:
    if not is_zip(path):
        return [path]
    with zipfile.ZipFile(path) as archive:
        inside = [m for m in archive.infolist() if m.filename.endswith(".pkl")]
        return unpack(archive, inside, folder, MAX_PICKLES)


def with_inner_archives(path: Path, folder: Path) -> list[Path]:
    """The file and every archive packed inside it, all the way down."""
    found = [path]
    for part in found:  # grows while it runs
        if is_zip(part):
            with zipfile.ZipFile(part) as archive:
                inside = [m for m in archive.infolist() if _starts_like_zip(archive, m)]
                found += unpack(archive, inside, folder, MAX_ARCHIVES)
        if len(found) > MAX_MEMBERS or sum(p.stat().st_size for p in found[1:]) > MAX_ARCHIVES:
            raise ValueError("too many archives inside the file")
    return found


def inner_archives(path: Path) -> set[str]:
    """What with_inner_archives finds in the file itself, by name. Those get a scan of their own."""
    if not is_zip(path):
        return set()
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        others = {m.filename for m in members if not _starts_like_zip(archive, m)}
    return {m.filename for m in members} - others


def _starts_like_zip(archive: zipfile.ZipFile, member: zipfile.ZipInfo) -> bool:
    with archive.open(member) as f:
        return f.read(4) == ZIP


def raw_tensors(path: Path) -> set[str]:
    """Members PyTorch only ever reads as numbers, whatever their bytes look like."""
    if not is_zip(path):
        return set()
    with zipfile.ZipFile(path) as archive:
        members = {m.filename: m for m in archive.infolist()}
        raw = {
            n for n in members if re.fullmatch(r"[^/]+/data/(\d+|weights/weight_\d+|constants/tensor_\d+)", n)
        }
        # torch.export.save may pickle single weights and lists those here.
        for name, member in members.items():
            if re.fullmatch(r"[^/]+/data/(weights|constants)/.+\.json", name):
                if member.file_size > MAX_CONFIG:
                    raise ValueError(f"{name} is too big")
                entries = json.loads(archive.read(member))["config"].values()
                folder = name.rpartition("/")[0]
                raw -= {f"{folder}/{e['path_name']}" for e in entries if e["use_pickle"]}
    return raw
