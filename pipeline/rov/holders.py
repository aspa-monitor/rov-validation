"""Resource holders from the NRO combined delegation stats: is a prefix held by the same organisation as an AS?

Each allocated / assigned record in the stats carries an opaque holder ID that is the same for every IPv4, IPv6 and
ASN record of one registry account. Comparing those IDs tells whether the origin of a route and the holder of its
prefix are one organisation, without names.

Limits:
  - Only registries in REGISTRIES are compared (APNIC for now); anything else is "unknown" (None).
  - The ID is the registry's account holder (usually an LIR): an ISP's customer using part of the ISP's block shows
    up as a different holder from the block's owner.
  - Some IDs are a national registry's pool, not one organisation: every AS (and older block) of many unrelated NIR
    members sits under it. Those are listed in POOL_IDS and treated as unknown. Found 2026-12-05 by sampling ASNs of
    the IDs with the most ASNs through APNIC RDAP (each sample named a different organisation under the NIR's IRT),
    and the IDs with the most IPv4 space through APNIC REx (JPNIC's own account holds 133.0.0.0/8 for many users).
"""
from __future__ import annotations

import bisect
from pathlib import Path

from pipeline.rov.prefixes import parse, end

REGISTRIES = {"apnic"}
POOL_IDS = {
    "A91A7381": "JPNIC",
    "A92E7281": "JPNIC (own account: 133.0.0.0/8 and other blocks used by many Japanese organisations)",
    "A9149F3E": "KRNIC",
    "A91BDB29": "TWNIC",
    "A9162E3D": "CNNIC",
    "A9186214": "IDNIC",
    "A91A560A": "VNNIC",
    "A918EDB2": "IRINN",
}


class Holders:
    def __init__(self) -> None:
        self.asn: dict[int, str] = {}
        self._ranges: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        self._starts: dict[int, list[int]] = {4: [], 6: []}
        self.pool_ids = dict(POOL_IDS)

    @classmethod
    def read(cls, path: Path, registries: set[str] = REGISTRIES) -> "Holders":
        h = cls()
        with open(path) as f:
            for line in f:
                p = line.rstrip("\n").split("|")
                if len(p) < 8 or p[0] not in registries or p[6] not in ("allocated", "assigned") or not p[7]:
                    continue
                kind, start, value, hid = p[2], p[3], int(p[4]), p[7]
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
        return self._usable(self.asn.get(asn))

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
        return None if a is None or b is None else a == b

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
                    unknown           not decidable (registry not covered, NIR pool, prefix not delegated)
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
