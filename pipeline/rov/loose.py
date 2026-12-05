"""Loose ROAs: VRPs whose maxLength allows more-specifics that the AS does not announce.

With a VRP (AS X, P, maxLength M) and M longer than P, ROV accepts any prefix inside P of length up to M with origin
X. An attacker who announces such a more-specific with a forged path ending in X (".. attacker X") gets ROV Valid,
and the more-specific wins wherever it is accepted (RFC 9319, "The Use of maxLength in the RPKI").

For each VRP with M > len(P) (AS0 excluded) we take X's routes that ROV accepts (valid) and that are at least M long
inside P. Addresses of P covered by them cannot be taken by a more specific Valid route; the rest is **exposed**:
  exposed_share   exposed addresses / addresses of P
  exposed_blocks  exposed space counted in /M blocks (the attacker's best prefix size)
  exposed         the exposed space as the fewest prefixes (first EXAMPLES of them)
Status: "exposed" (X announces something in or over P, some space exposed), "unannounced" (X announces nothing in or
over P in our feeds, so all of P is exposed) or "tight" (nothing exposed: every address is under an announced /M).
VRPs with M == len(P) are only counted ("exact"); unannounced exact VRPs can still be claimed with a forged origin,
but only at the same length, where the real and the forged route compete.

"Announced" means seen in at least one of our feeds. A route kept regional or at an IXP may be missed, so a prefix
listed as exposed may in fact be announced somewhere we cannot see.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict

from pipeline.rov.prefixes import BITS, cidrs, end, parse, size
from pipeline.rov.validate import Vrp

EXAMPLES = 8


class OriginRoutes:
    """One origin's routes in one address family: sorted [(net, plen, valid)] and a lookup of (plen, net)."""

    def __init__(self, items: list[tuple[int, int, bool]]):
        self.list = sorted(items)
        self.keys = {(plen, net) for net, plen, _ in items}
        self.lens = sorted({plen for _, plen, _ in items})


EMPTY = OriginRoutes([])


def origin_routes(states: dict[tuple[str, int], tuple[str, str | None]], wanted: set[int]):
    """{(origin, afi): OriginRoutes} for origins in `wanted`."""
    out: dict[tuple[int, int], list] = defaultdict(list)
    for (prefix, origin), (st, _) in states.items():
        if origin in wanted:
            afi, net, plen = parse(prefix)
            out[(origin, afi)].append((net, plen, st == "valid"))
    return {k: OriginRoutes(v) for k, v in out.items()}


def _covered(o: OriginRoutes, afi: int, start: int, stop: int, min_len: int, vrp_len: int) -> tuple[int, bool]:
    """-> (addresses of [start, stop) under valid routes at least min_len long, anything announced in or over)."""
    bits = BITS[afi]
    announced = any((l, start & ~((1 << (bits - l)) - 1)) in o.keys for l in o.lens if l <= vrp_len)
    routes = o.list
    covered, reach = 0, start
    j = bisect_left(routes, (start,))
    while j < len(routes) and routes[j][0] < stop:
        net, plen, valid = routes[j]
        j += 1
        announced = True
        if valid and plen >= min_len:
            e = min(end(afi, net, plen), stop)
            s = max(net, reach)
            if e > s:
                covered += e - s
                reach = e
    return covered, announced


def analyse(vrps: list[Vrp], routes: dict, aspa_holders: set[int], delegations: dict[int, tuple[str, str]]):
    """-> (entries for loose VRPs, counts)."""
    entries, status_count = [], Counter()
    by_ta, by_cc = Counter(), Counter()
    exact_unannounced = 0
    for v in vrps:
        if v.asn == 0:
            continue
        rs = routes.get((v.asn, v.afi), EMPTY)
        start, stop = v.net, end(v.afi, v.net, v.plen)
        if v.max_length == v.plen:
            status_count["exact"] += 1
            _, ann = _covered(rs, v.afi, start, stop, v.max_length, v.plen)
            if not ann:
                exact_unannounced += 1
            continue
        covered, ann = _covered(rs, v.afi, start, stop, v.max_length, v.plen)
        total = stop - start
        exposed = total - covered
        status = "tight" if exposed == 0 else ("exposed" if ann else "unannounced")
        status_count[status] += 1
        if status == "tight":
            continue
        cc = delegations.get(v.asn, ("unknown", "ZZ"))[1]
        by_ta[v.tas[0]] += 1
        by_cc[cc] += 1
        entries.append({
            "asn": v.asn, "prefix": v.prefix, "max_length": v.max_length, "tas": list(v.tas), "cc": cc,
            "status": status, "exposed_share": round(exposed / total, 4),
            "exposed_blocks": exposed // size(v.afi, v.max_length),
            "exposed": _exposed_examples(rs, v, start, stop),
            "aspa": v.asn in aspa_holders,
        })
    entries.sort(key=lambda e: (e["asn"], parse(e["prefix"]), e["max_length"]))
    counts = {"vrps_by_status": dict(sorted(status_count.items())), "exact_unannounced": exact_unannounced,
              "loose": len(entries), "loose_asns": len({e["asn"] for e in entries}),
              "loose_with_aspa": sum(1 for e in entries if e["aspa"]),
              "loose_by_ta": dict(sorted(by_ta.items())), "loose_by_cc": dict(sorted(by_cc.items()))}
    return entries, counts


def _exposed_examples(o: OriginRoutes, v: Vrp, start: int, stop: int) -> list[str]:
    """The exposed space of the VRP as prefixes, first EXAMPLES only."""
    routes = o.list
    out, reach = [], start
    j = bisect_left(routes, (start,))
    while j < len(routes) and routes[j][0] < stop and len(out) < EXAMPLES:
        net, plen, valid = routes[j]
        j += 1
        if not valid or plen < v.max_length:
            continue
        if net > reach:
            out.extend(cidrs(v.afi, reach, net, EXAMPLES - len(out)))
        reach = max(reach, end(v.afi, net, plen))
    if reach < stop and len(out) < EXAMPLES:
        out.extend(cidrs(v.afi, reach, stop, EXAMPLES - len(out)))
    return out
