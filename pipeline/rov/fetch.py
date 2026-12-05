"""Download the inputs of a run into one directory.

  python -m pipeline.rov.fetch --inputs inputs [--caida-cache caida]

Everything comes from public URLs: ris-routing-data's and rpki-aspa-data's "latest" releases (checked against their
manifest's SHA-256), CAIDA's monthly AS relationships (newest month that exists, kept in --caida-cache so each month
is downloaded once) and the NRO combined delegation stats.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import time
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

RIS = "https://github.com/aspa-monitor/ris-routing-data/releases/download/latest"
RPKI = "https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest"
CAIDA = "https://publicdata.caida.org/datasets/as-relationships/serial-2"
NRO = "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats"
USER_AGENT = "aspa-monitor rov-validation (+https://github.com/aspa-monitor/rov-validation)"


def get(url: str, dest: Path, optional: bool = False, attempts: int = 3) -> bool:
    """Download url to dest. A 404 on an optional file returns False; network errors are retried."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(req, timeout=300) as r, open(dest, "wb") as f:
                shutil.copyfileobj(r, f, 1 << 20)
            return True
        except urllib.error.HTTPError as e:
            dest.unlink(missing_ok=True)
            if optional and e.code == 404:
                return False
            if e.code < 500 or attempt == attempts:
                raise
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            dest.unlink(missing_ok=True)
            if attempt == attempts:
                raise
        time.sleep(10 * attempt)
    return False


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def checked(base: str, meta: dict, dest_dir: Path, name: str | None = None) -> None:
    dest = dest_dir / (name or meta["asset"])
    get(f"{base}/{meta['asset']}", dest)
    if sha256(dest) != meta["sha256"]:  # "latest" can be mid-upload: a mismatch means try again later
        sys.exit(f"{meta['asset']}: SHA-256 differs from its manifest.json")


def months_back(today: date, n: int) -> list[str]:
    y, m, out = today.year, today.month, []
    for _ in range(n):
        out.append(f"{y:04d}{m:02d}01")
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    return out


def fetch_caida(inputs: Path, cache: Path, today: date) -> str:
    cache.mkdir(parents=True, exist_ok=True)
    for stamp in months_back(today, 4):  # CAIDA publishes each month some days or weeks later
        name = f"{stamp}.as-rel2.txt.bz2"
        if (cache / name).exists() or get(f"{CAIDA}/{name}", cache / name, optional=True):
            shutil.copyfile(cache / name, inputs / name)
            for old in cache.glob("*.as-rel2.txt.bz2"):  # keep only the newest month
                if old.name != name:
                    old.unlink()
            return name
    sys.exit("no CAIDA as-rel2 file found for the last 4 months")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inputs", type=Path, default=Path("inputs"))
    ap.add_argument("--caida-cache", type=Path, default=Path("caida"))
    args = ap.parse_args()
    i = args.inputs
    i.mkdir(parents=True, exist_ok=True)

    get(f"{RIS}/manifest.json", i / "ris-manifest.json")
    ris = json.loads((i / "ris-manifest.json").read_text())
    for s in ris["sources"]:
        for kind in ("paths", "routes"):
            checked(RIS, s["files"][kind], i)
    get(f"{RPKI}/manifest.json", i / "rpki-manifest.json")
    rpki = json.loads((i / "rpki-manifest.json").read_text())
    for kind, name in (("vrps", "vrps.tsv.gz"), ("aspas", "aspas.json")):
        checked(RPKI, rpki["files"][kind], i, name)
    get(f"{RPKI}/meta.json", i / "rpki-meta.json")
    get(NRO, i / "nro-delegated-stats")
    caida = fetch_caida(i, args.caida_cache, date.today())
    print(f"ris as_of {ris['as_of']}, {len(ris['sources'])} feeds; rpki as_of {rpki['as_of']}; CAIDA {caida}")


if __name__ == "__main__":
    main()
