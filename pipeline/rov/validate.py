"""Route Origin Validation (RFC 6811) of every route in our feeds against rpki-aspa-data's VRPs.

A VRP (ASN, prefix, maxLength) covers a route when the route's prefix is inside the VRP prefix. The route is
  - valid     if a covering VRP has the route's origin ASN (not AS0) and maxLength >= the route's length,
  - invalid   if VRPs cover it but none matches; reason "length" when a covering VRP has the route's origin but a
              shorter maxLength (the route is too specific), otherwise "asn" (no covering VRP names the origin),
  - notfound  if no VRP covers it.
A valid route is "valid_by_max_length" when every matching VRP has a shorter prefix than the route: only the
maxLength allows it. That is the shape a forged-origin more-specific takes under a loose ROA.
"""
from __future__ import annotations

import gzip
from collections import Counter, defaultdict
from pathlib import Path

from pipeline.rov.prefixes import BITS, parse

TA_TO_REGISTRY = {"afrinic": "afrinic", "apnic": "apnic", "arin": "arin", "lacnic": "lacnic", "ripe": "ripencc"}


class Vrp(tuple):
    """(asn, afi, net, plen, max_length, prefix, tas) — tas: registries the same VRP came from."""
    __slots__ = ()

    asn = property(lambda s: s[0])
    afi = property(lambda s: s[1])
    net = property(lambda s: s[2])
    plen = property(lambda s: s[3])
    max_length = property(lambda s: s[4])
    prefix = property(lambda s: s[5])
    tas = property(lambda s: s[6])

    def brief(self) -> list:
        return [self.asn, self.prefix, self.max_length]


class VrpIndex:
    def __init__(self, vrps: list[Vrp]):
        self.vrps = vrps
        self.by_len: dict[int, dict[int, dict[int, list[Vrp]]]] = {4: defaultdict(dict), 6: defaultdict(dict)}
        for v in vrps:
            bucket = self.by_len[v.afi][v.plen]
            bucket.setdefault(v.net >> (BITS[v.afi] - v.plen), []).append(v)
        self.lens = {afi: sorted(d) for afi, d in self.by_len.items()}

    @classmethod
    def read(cls, path: Path) -> "VrpIndex":
        """vrps.tsv.gz (asn, prefix, max_length, ta, expires). One VRP published under two TAs becomes one entry."""
        merged: dict[tuple, list[str]] = {}
        with gzip.open(path, "rt") as f:
            header = f.readline().rstrip("\n").split("\t")
            col = {name: i for i, name in enumerate(header)}
            ia, ip, im, it = col["asn"], col["prefix"], col["max_length"], col["ta"]
            for line in f:
                p = line.rstrip("\n").split("\t")
                key = (int(p[ia].removeprefix("AS")), p[ip], int(p[im]))
                tas = merged.setdefault(key, [])
                reg = TA_TO_REGISTRY.get(p[it], p[it])
                if reg not in tas:
                    tas.append(reg)
        out = []
        for (asn, prefix, ml), tas in merged.items():
            afi, net, plen = parse(prefix)
            out.append(Vrp((asn, afi, net, plen, ml, prefix, tuple(sorted(tas)))))
        return cls(out)

    def counts_by_ta(self) -> dict[str, int]:
        c = Counter(t for v in self.vrps for t in v.tas)
        return dict(sorted(c.items()))

    def covering(self, afi: int, net: int, plen: int) -> list[Vrp]:
        bits, out = BITS[afi], []
        table = self.by_len[afi]
        for l in self.lens[afi]:
            if l > plen:
                break
            hit = table[l].get(net >> (bits - l))
            if hit:
                out.extend(hit)
        return out


def state(covering: list[Vrp], origin: int, plen: int) -> tuple[str, str | None]:
    """-> (state, detail). detail: "asn" / "length" for invalid, "max_length" for valid_by_max_length."""
    if not covering:
        return "notfound", None
    matching = [v for v in covering if v.asn == origin and v.asn != 0 and plen <= v.max_length]
    if matching:
        return "valid", (None if any(v.plen == plen for v in matching) else "max_length")
    if origin and any(v.asn == origin for v in covering):
        return "invalid", "length"
    return "invalid", "asn"


class Routes:
    """Every (prefix, origin) seen in the feeds, with the feeds that carry it.

    mask[(prefix, origin)]  bit i set = feed i has the route
    ups[(prefix, origin)]   ASes that received the route directly from the origin, for the routes `classify`
                            marks (1 or 2) on first sight
    origin_ups[origin]      every AS seen receiving a route directly from that origin, over the origin's routes
                            that `classify` did not mark 2 (so a burst of suspicious routes cannot make its own
                            upstream look familiar)
    """

    def __init__(self):
        self.mask: dict[tuple[str, int], int] = {}
        self.ups: dict[tuple[str, int], set[int]] = {}
        self.marked: set[tuple[str, int]] = set()   # classify() == 2
        self.origin_ups: dict[int, set[int]] = defaultdict(set)
        self.feed_entries = 0
        self.no_origin = 0

    def add_feed(self, fi: int, paths_file: Path, routes_file: Path, classify) -> None:
        upstream: dict[str, int] = {}
        with gzip.open(paths_file, "rt") as f:
            header = f.readline().rstrip("\n").split("\t")
            col = {name: i for i, name in enumerate(header)}
            iid, ip = col["path_id"], col["path"]
            for line in f:
                p = line.rstrip("\n").split("\t")
                hops = p[ip].split()
                if len(hops) >= 2 and hops[-1].isdigit() and hops[-2].isdigit():
                    upstream[p[iid]] = int(hops[-2])
        bit = 1 << fi
        mask, ups, origin_ups, marked = self.mask, self.ups, self.origin_ups, self.marked
        with gzip.open(routes_file, "rt") as f:
            header = f.readline().rstrip("\n").split("\t")
            col = {name: i for i, name in enumerate(header)}
            ipx, iid, ior = col["prefix"], col["path_id"], col["origin_asn"]
            for line in f:
                p = line.rstrip("\n").split("\t")
                o = p[ior]
                if not o.isdigit():
                    self.no_origin += 1   # path ends in an AS_SET: no origin to validate
                    continue
                key = (p[ipx], int(o))
                self.feed_entries += 1
                old = mask.get(key)
                if old is None:
                    mask[key] = bit
                    c = classify(key)
                    if c:
                        ups[key] = set()
                        if c == 2:
                            marked.add(key)
                else:
                    mask[key] = old | bit
                u = upstream.get(p[iid])
                if u is not None and u != key[1]:
                    if key not in marked:
                        origin_ups[key[1]].add(u)
                    s = ups.get(key)
                    if s is not None:
                        s.add(u)
