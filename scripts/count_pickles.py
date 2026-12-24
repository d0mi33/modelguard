"""How many popular models still ship a pickle?

Takes the 1,000 most downloaded models on Hugging Face and reads the first bytes of their weight files.
Needs nothing but Python and downloads no model.
"""

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HUB = "https://huggingface.co"
TOP = f"{HUB}/api/models?sort=downloads&direction=-1&limit=1000&expand[]=siblings&expand[]=downloads"
MAYBE = re.compile(
    r"(.*/)?((diffusion_)?pytorch_model[^/]*\.bin|(adapter_model|open_clip_pytorch_model)\.bin"
    r"|[^/]*\.(pt|pth|ckpt|pkl|pickle|joblib))",
    re.I,
)


def get(url: str, size: int = -1) -> bytes:
    headers = {"User-Agent": "python"} | ({"Range": f"bytes=0-{size - 1}"} if size > 0 else {})
    for wait in (2, 5, 10, 0):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
                return r.read(size)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 404):  # gated or gone
                return b""
        except OSError:
            pass
        time.sleep(wait)
    raise SystemExit(f"no answer from {url}")


def is_pickle(start: bytes) -> bool:
    if start.startswith(b"PK\x03\x04"):  # what torch.save writes, a zip with a pickle in front
        return b"data.pkl" in start
    return start[:1] == b"\x80" and start[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05")


def ships_pickle(model: dict) -> bool:
    names = [s["rfilename"] for s in model["siblings"] if MAYBE.fullmatch(s["rfilename"])]
    urls = [f"{HUB}/{model['id']}/resolve/main/{urllib.parse.quote(name)}" for name in names[:6]]
    return any(is_pickle(get(url, 128)) for url in urls)


models = json.loads(get(TOP))
with ThreadPoolExecutor(12) as pool:
    found = [m for m, yes in zip(models, pool.map(ships_pickle, models)) if yes]
print(f"{len(found)} of {len(models)} ship a pickle")
print(f"{sum(m['downloads'] for m in found):,} downloads of those in the last 30 days")
for m in found[:5]:
    print(f"  {m['downloads']:>13,}  {m['id']}")
