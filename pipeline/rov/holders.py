"""Resource holders from the NRO combined delegation stats: is a prefix held by the same organisation as an AS?

Each allocated / assigned record in the stats carries an opaque holder ID that is the same for every IPv4, IPv6 and
ASN record of one registry account. Comparing those IDs tells whether the origin of a route and the holder of its
prefix are one organisation, without names.

Holder IDs are kept as "<registry>:<ID>" (e.g. "apnic:A91A7381"), as each registry makes its own IDs.

Limits:
  - Only registries in REGISTRIES are compared; anything else is "unknown" (None).
  - IDs of two different registries are never compared (None, not "different"): one organisation holding an AS from
    one registry and a prefix from another has two unrelated IDs.
  - The ID is the registry's account holder (usually an LIR): an ISP's customer using part of the ISP's block shows
    up as a different holder from the block's owner.
  - Some IDs are a national registry's pool, not one organisation: every AS (and older block) of many unrelated NIR
    members sits under it. Those are listed in POOL_IDS and treated as unknown. Found 2026-12-05 by sampling ASNs of
    the IDs with the most ASNs through APNIC RDAP (each sample named a different organisation under the NIR's IRT),
    and the IDs with the most IPv4 space through APNIC REx (JPNIC's own account holds 133.0.0.0/8 for many users).
    The same check of ARIN, RIPE NCC, LACNIC and AFRINIC (IDs with the most ASNs, sampled through their RDAP) found
    no pools: ARIN's and RIPE's largest are single organisations, and LACNIC's NIR members (NIC.br, NIC Mexico) each
    have their own ID.

APNIC REx (rex.apnic.net) knows the real holder of most NIR members' ASNs from APNIC's own NIR data: rex_resolve()
looks up the pool ASNs that matter this run (those of Invalid routes and their ROAs) and keeps the answers in a cache
(holders_rex.json, carried from run to run). IDNIC's ASNs stay pooled in REx too.
"""
from __future__ import annotations

import bisect
import json
import time
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

from pipeline.rov.prefixes import parse, end

REGISTRIES = {"afrinic", "apnic", "arin", "lacnic", "ripencc"}
POOL_IDS = {   # APNIC IDs (without the "apnic:" tag)
    "A91A7381": "JPNIC",
    "A92E7281": "JPNIC (own account: 133.0.0.0/8 and other blocks used by many Japanese organisations)",
    "A9149F3E": "KRNIC",
    "A91BDB29": "TWNIC",
    "A9162E3D": "CNNIC",
    "A9186214": "IDNIC",
    "A91A560A": "VNNIC",
    "A918EDB2": "IRINN",
}


def tag(registry: str, hid: str) -> str:
    return f"{registry}:{hid}"


class Holders:
    def __init__(self) -> None:
        self.asn: dict[int, str] = {}
        self._ranges: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        self._starts: dict[int, list[int]] = {4: [], 6: []}
        self.pool_ids = {tag("apnic", k): v for k, v in POOL_IDS.items()}
        self.asn_override: dict[int, str] = {}   # pool ASNs whose real holder REx gave (tagged ID)

    @classmethod
    def read(cls, path: Path, registries: set[str] = REGISTRIES) -> "Holders":
        h = cls()
        with open(path) as f:
            for line in f:
                p = line.rstrip("\n").split("|")
                if len(p) < 8 or p[0] not in registries or p[6] not in ("allocated", "assigned") or not p[7]:
                    continue
                kind, start, value, hid = p[2], p[3], int(p[4]), tag(p[0], p[7])
                if kind == "asn":
                    for a in range(int(start), int(start) + value):
                        h.asn[a] = hid
                elif kind == "ipv4":
                    _, net, _ = parse(f"{start}/32")
                    h._ranges[4].append((net, net + value, hid))
                elif kind == "ipv6":
                    afi, net, plen = parse(f"{start}/{value}")
                    h._ranges[6].append((net, end(afi, net, plen), hid))
        for afi in (4, 6):
            h._ranges[afi].sort()
            h._starts[afi] = [r[0] for r in h._ranges[afi]]
        return h

    def _usable(self, hid: str | None) -> str | None:
        return None if hid is None or hid in self.pool_ids else hid

    def of_asn(self, asn: int) -> str | None:
        """Holder ID of an AS, None when unknown (other registry, not delegated, NIR pool)."""
        return self._usable(self.asn_override.get(asn) or self.asn.get(asn))

    def of_prefix(self, prefix: str) -> str | None:
        """Holder ID of the delegation(s) covering the prefix. A prefix spanning several delegations has a holder
        only when they all have the same one and leave no gap."""
        afi, net, plen = parse(prefix)
        stop = end(afi, net, plen)
        ranges, starts = self._ranges[afi], self._starts[afi]
        i = bisect.bisect_right(starts, net) - 1
        if i < 0:
            return None
        hid, at = None, net
        while i < len(ranges) and at < stop:
            s, e, h = ranges[i]
            if s > at or e <= at:
                return None  # gap
            if hid is not None and h != hid:
                return None
            hid, at, i = h, e, i + 1
        return self._usable(hid) if at >= stop else None

    def same(self, a: str | None, b: str | None) -> bool | None:
        """True / False for two IDs of one registry; None if either is unknown or they are of different registries."""
        if a is None or b is None or a.partition(":")[0] != b.partition(":")[0]:
            return None
        return a == b

    def same_asns(self, a: int, b: int) -> bool | None:
        return self.same(self.of_asn(a), self.of_asn(b))


def classify(holders: Holders, prefix: str, origin: int, reason: str, vrp_asns: list[int]) -> dict:
    """Holder labels for a ROV Invalid route.

    same_holder   the prefix's holder is the origin's holder (True / False / None = unknown)
    roa_holder    for reason "asn": the origin has the same holder as an AS named in a covering VRP (AS0 excluded);
                  True / False / None. Not set for reason "length" (the VRP already names the origin).
    holder_check  one word for the alert text:
                    length            the ROA names this AS but not this prefix length
                    sibling_as        the ROA names another AS of the same holder: announced from the wrong AS
                    same_holder       the holder announces its own space against an outdated or wrong ROA
                    different_holder  someone other than the holder announces the space: check it
                    unknown           not decidable (prefix and AS of different registries, NIR pool, not delegated)
    """
    same = holders.same(holders.of_prefix(prefix), holders.of_asn(origin))
    out: dict = {"same_holder": same}
    if reason == "length":
        out["holder_check"] = "length"
        return out
    others = [a for a in vrp_asns if a and a != origin]
    roa = None
    if others:
        vals = [holders.same_asns(origin, a) for a in others]
        roa = True if True in vals else (False if vals and all(v is False for v in vals) else None)
    out["roa_holder"] = roa
    if roa:
        out["holder_check"] = "sibling_as"
    elif same is True:
        out["holder_check"] = "same_holder"
    elif same is False:
        out["holder_check"] = "different_holder"
    else:
        out["holder_check"] = "unknown"
    return out


# --------------------------------------------------------------------------------------------------------- APNIC REx
REX_URL = "https://api.rex.apnic.net/v1/holder?resource={asn}"
REX_USER_AGENT = "aspa-monitor rov-validation (+https://github.com/aspa-monitor/rov-validation)"
REX_MAX_AGE = timedelta(hours=24)     # look an ASN up again after this
REX_KEEP = timedelta(days=7)          # forget ASNs not needed for this long
REX_MAX_LOOKUPS = 200                 # per run; the rest wait for the next run
REX_PAUSE = 0.3                       # seconds between lookups
REX_MAX_ERRORS = 3                    # stop looking up for this run after this many failures


def rex_get(asn: int) -> dict:
    req = urllib.request.Request(REX_URL.format(asn=asn), headers={"User-Agent": REX_USER_AGENT})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def read_rex_cache(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text())
        return doc if doc.get("schema_version") == 1 and isinstance(doc.get("asns"), dict) else {}
    except (OSError, ValueError):
        return {}


def _asn_in(asn: int, ranges: list[str]) -> bool:
    for r in ranges:
        a, _, b = r.removeprefix("AS").partition("-AS")
        if int(a) <= asn <= int(b or a):
            return True
    return False


def rex_resolve(holders: Holders, asns, cache: dict, now: str, get=rex_get, pause: float = REX_PAUSE) -> tuple[dict, dict]:
    """Give the pool ASNs among `asns` their real holder from REx (cached). Sets holders.asn_override and returns
    (the new cache document, stats). A failed lookup keeps the cached answer, if any; nothing here fails the run."""
    t = datetime.fromisoformat(now)
    entries: dict[str, dict] = dict(cache.get("asns", {}))
    wanted = sorted({a for a in asns if holders.asn.get(a) in holders.pool_ids})
    stats = {"wanted": len(wanted), "looked_up": 0, "errors": 0, "resolved": 0, "still_pooled": 0, "waiting": 0}
    for a in wanted:
        e = entries.get(str(a))
        fresh = e is not None and t - datetime.fromisoformat(e["checked"]) < REX_MAX_AGE
        if not fresh and get is not None:
            if stats["looked_up"] >= REX_MAX_LOOKUPS or stats["errors"] >= REX_MAX_ERRORS:
                stats["waiting"] += 1
            else:
                if stats["looked_up"] and pause:
                    time.sleep(pause)
                stats["looked_up"] += 1
                try:
                    d = get(a)
                    hid = d.get("opaqueId")
                    if d.get("registry") != "apnic" or not hid or not _asn_in(a, d.get("asns") or []):
                        raise ValueError(f"unexpected REx answer for AS{a}")
                    e = {"id": hid, "nir": d.get("nir"), "name": d.get("holderName"), "checked": now}
                except Exception as exc:   # network, HTTP, JSON or shape: keep what we had
                    stats["errors"] += 1
                    print(f"REx AS{a}: {exc}")
        if e is None:
            continue
        e = {**e, "used": now}
        entries[str(a)] = e
        hid = tag("apnic", e["id"])
        if hid in holders.pool_ids:
            stats["still_pooled"] += 1
        else:
            holders.asn_override[a] = hid
            stats["resolved"] += 1
    keep = {k: v for k, v in entries.items() if t - datetime.fromisoformat(v.get("used", v["checked"])) < REX_KEEP}
    doc = {"schema_version": 1, "generated_at": now, "source": "https://rex.apnic.net (api.rex.apnic.net/v1/holder)",
           "asns": dict(sorted(keep.items(), key=lambda kv: int(kv[0])))}
    return doc, stats
