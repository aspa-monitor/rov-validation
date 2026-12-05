"""One run: ROV of every route in our feeds, loose ROAs, and the alerts state.

  python -m pipeline.rov.run --inputs inputs --previous prev --out dist --latest latest

--previous holds the previous run's rov_routes.tsv.gz, rov_alerts.json, holders_rex.json and holder_names.json (any
may be missing).
--no-rex skips the APNIC REx lookups, --no-names the RDAP name lookups (their caches are still carried over).
"""
from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import json
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from pipeline.rov import alerts, holders as holders_mod, loose, names as names_mod
from pipeline.rov.prefixes import parse
from pipeline.rov.timefmt import now_ist
from pipeline.rov.validate import Routes, VrpIndex, state

SCHEMA_VERSION = 1
UNKNOWN = ("unknown", "ZZ")
CAIDA_CITATION = "The CAIDA AS Relationships Dataset, {date}, https://www.caida.org/catalog/datasets/as-relationships/"
TRACK_NONE, TRACK_BASE, TRACK_MAXLEN = 0, 1, 2


def read_delegations(path: Path) -> dict[int, tuple[str, str]]:
    """NRO combined stats -> {asn: (registry, cc)} for allocated/assigned ASNs."""
    out = {}
    with open(path) as f:
        for line in f:
            p = line.rstrip("\n").split("|")
            if len(p) >= 7 and p[2] == "asn" and p[6] in ("allocated", "assigned"):
                for a in range(int(p[3]), int(p[3]) + int(p[4])):
                    out[a] = (p[0], p[1])
    return out


def read_caida_neighbours(path: Path) -> dict[int, set[int]]:
    """CAIDA serial-2 as-rel2 -> {asn: every AS it has any relationship with}."""
    out: dict[int, set[int]] = defaultdict(set)
    with bz2.open(path, "rt") as f:
        for line in f:
            if line.startswith("#"):
                continue
            a, b = line.split("|", 2)[:2]
            a, b = int(a), int(b)
            out[a].add(b)
            out[b].add(a)
    return out


def read_prev_routes(path: Path) -> dict[tuple[str, int], str] | None:
    if not path.exists():
        return None
    out = {}
    with gzip.open(path, "rt") as f:
        header = f.readline().rstrip("\n").split("\t")
        col = {name: i for i, name in enumerate(header)}
        ip, io, ist = col["prefix"], col["origin_asn"], col["state"]
        for line in f:
            p = line.rstrip("\n").split("\t")
            out[(p[ip], int(p[io]))] = p[ist]
    return out


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_gz(doc: dict, path: Path) -> None:
    with gzip.open(path, "wt", compresslevel=9) as f:
        f.write(json.dumps(doc, separators=(",", ":")) + "\n")


NOTIFY_EVENT_DAYS = 3
NOTIFY_ITEMS = 3


def notify_doc(doc: dict) -> dict:
    """A small copy of rov_alerts.json for the alerts Worker (whose free plan allows little CPU per run): the events
    of the last NOTIFY_EVENT_DAYS days, and per AS the open findings that concern it (counts by kind, first few)."""
    cutoff = datetime.fromisoformat(doc["generated_at"]) - timedelta(days=NOTIFY_EVENT_DAYS)
    by_asn: dict[int, dict] = {}
    for r in doc["open"]:   # already in alerts order: forged, invalid, lost; most feeds first
        for a in r["asns"]:
            e = by_asn.setdefault(a, {"counts": {}, "items": []})
            e["counts"][r["kind"]] = e["counts"].get(r["kind"], 0) + 1
            if len(e["items"]) < NOTIFY_ITEMS:
                e["items"].append({k: r[k] for k in ("kind", "prefix", "origin", "reason", "holder_check", "feeds",
                                                         "since")
                                   if k in r} | ({"vrps": r["vrps"][:2]} if r.get("vrps") else {}))
    return {"schema_version": doc["schema_version"], "generated_at": doc["generated_at"], "as_of": doc["as_of"],
            "run_key": doc["run_key"], "feeds_total": doc["feeds_total"], "seeded_at": doc.get("seeded_at"),
            "events": [e for e in doc["events"] if datetime.fromisoformat(e["at"]) >= cutoff],
            "open_by_asn": {str(a): by_asn[a] for a in sorted(by_asn)}}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inputs", type=Path, default=Path("inputs"))
    ap.add_argument("--previous", type=Path, default=Path("prev"))
    ap.add_argument("--out", type=Path, default=Path("dist"))
    ap.add_argument("--latest", type=Path, default=Path("latest"))
    ap.add_argument("--no-rex", action="store_true", help="no APNIC REx lookups")
    ap.add_argument("--no-names", action="store_true", help="no RDAP holder name lookups")
    args = ap.parse_args()
    i = args.inputs
    t0 = time.monotonic()
    timing = {}

    ris = json.loads((i / "ris-manifest.json").read_text())
    if ris.get("schema_version") != 1:
        sys.exit(f"ris-routing-data schema_version {ris.get('schema_version')} not supported")
    rpki = json.loads((i / "rpki-manifest.json").read_text())
    if rpki.get("schema_version") != 1:
        sys.exit(f"rpki-aspa-data schema_version {rpki.get('schema_version')} not supported")
    rpki_meta = json.loads((i / "rpki-meta.json").read_text()) if (i / "rpki-meta.json").exists() else {}
    feeds = [s["name"] for s in ris["sources"]]
    aspas_doc = json.loads((i / "aspas.json").read_text())
    aspa_providers = {int(a["customer_asn"]): set(a["providers"]) for a in aspas_doc["aspas"]}
    caida = sorted(i.glob("*.as-rel2.txt.bz2"))[-1]
    caida_date = caida.name.split(".")[0]
    nro = i / "nro-delegated-stats"
    delegations = read_delegations(nro)
    holders = holders_mod.Holders.read(nro)
    neighbours = read_caida_neighbours(caida)
    vrps = VrpIndex.read(i / "vrps.tsv.gz")
    vrps_by_ta = vrps.counts_by_ta()
    timing["read_inputs"] = round(time.monotonic() - t0, 1)
    inputs = {
        "ris_as_of": ris["as_of"], "rpki_as_of": rpki["as_of"], "feeds": feeds,
        "caida_file": f"{caida_date}.as-rel2",
        "caida_citation": CAIDA_CITATION.format(date=f"{caida_date[:4]}-{caida_date[4:6]}"),
        "nro_stats_line": nro.open().readline().strip(),
        "holder_registries": sorted(holders_mod.REGISTRIES),
    }

    # --- ROV of every (prefix, origin) in every feed
    states: dict[tuple[str, int], tuple[str, str | None]] = {}

    def track(key):
        afi, net, plen = parse(key[0])
        st = state(vrps.covering(afi, net, plen), key[1], plen)
        states[key] = st
        if st[0] == "invalid":
            return TRACK_BASE
        if st[1] == "max_length":
            return TRACK_MAXLEN
        return TRACK_NONE

    routes = Routes()
    for fi, s in enumerate(ris["sources"]):
        routes.add_feed(fi, i / s["files"]["paths"]["asset"], i / s["files"]["routes"]["asset"], track)
    timing["validate"] = round(time.monotonic() - t0 - sum(timing.values()), 1)
    now = now_ist()

    def feed_count(key):
        return routes.mask[key].bit_count()

    def info(asn):
        rir, cc = delegations.get(asn, UNKNOWN)
        return {"rir": rir, "cc": cc}

    # --- per-route table
    by_state, entries_by_state, invalid_by_reason = Counter(), Counter(), Counter()
    invalid_by_feed = Counter()
    rows = []
    for key, (st, detail) in states.items():
        by_state[st if detail != "max_length" else "valid_by_max_length"] += 1
        m = routes.mask[key]
        entries_by_state[st] += m.bit_count()
        if st == "invalid":
            invalid_by_reason[detail] += 1
            for fi in range(len(feeds)):
                if m >> fi & 1:
                    invalid_by_feed[feeds[fi]] += 1
        rows.append((parse(key[0]), key[1], key[0], st, detail or "", m.bit_count()))
    rows.sort()

    # --- real holders of NIR-pool ASNs (APNIC REx) for the Invalid routes and their ROAs
    rex_asns = set()
    for (prefix, origin), (st, _) in states.items():
        if st == "invalid":
            afi, net, plen = parse(prefix)
            rex_asns |= {origin} | {v.asn for v in vrps.covering(afi, net, plen) if v.asn}
    rex_cache = holders_mod.read_rex_cache(args.previous / "holders_rex.json")
    rex_doc, rex_stats = holders_mod.rex_resolve(holders, rex_asns, rex_cache, now,
                                                 get=None if args.no_rex else holders_mod.rex_get)
    timing["rex"] = round(time.monotonic() - t0 - sum(timing.values()), 1)

    # --- invalid routes in detail
    invalids = []
    by_holder_check = Counter()
    for (prefix, origin), (st, detail) in states.items():
        if st != "invalid":
            continue
        afi, net, plen = parse(prefix)
        cov = vrps.covering(afi, net, plen)
        m = routes.mask[(prefix, origin)]
        labels = holders_mod.classify(holders, prefix, origin, detail, sorted({v.asn for v in cov}))
        by_holder_check[labels["holder_check"]] += 1
        invalids.append({
            "prefix": prefix, "origin": origin, "reason": detail, **info(origin), **labels,
            "vrps": sorted({tuple(v.brief()) for v in cov}),
            "feeds": [feeds[fi] for fi in range(len(feeds)) if m >> fi & 1],
            "upstreams": sorted(routes.ups.get((prefix, origin), ())),
            "aspa": origin in aspa_providers,
        })
    invalids.sort(key=lambda r: (-len(r["feeds"]), parse(r["prefix"]), r["origin"]))
    for r in invalids:
        r["vrps"] = [list(v) for v in r["vrps"]]

    # --- alert candidates
    prev_routes = read_prev_routes(args.previous / "rov_routes.tsv.gz")
    prev_a_path = args.previous / "rov_alerts.json"
    prev_a = json.loads(prev_a_path.read_text()) if prev_a_path.exists() else None
    tracked = set()
    if prev_a:
        tracked = {alerts.key(r["kind"], r["prefix"], r["origin"]) for r in prev_a.get("open", [])}
        tracked |= set(prev_a.get("pending", {}))

    candidates: dict[str, dict] = {}
    for r in invalids:
        k = alerts.key("invalid", r["prefix"], r["origin"])
        asns = sorted({r["origin"]} | {v[0] for v in r["vrps"] if v[0] != 0})
        candidates[k] = {"kind": "invalid", "prefix": r["prefix"], "origin": r["origin"], "asns": asns,
                         "reason": r["reason"], "vrps": r["vrps"], "as0": any(v[0] == 0 for v in r["vrps"]),
                         "feeds": len(r["feeds"]), "feed_names": r["feeds"], "upstreams": r["upstreams"],
                         "rir": r["rir"], "cc": r["cc"],
                         **{x: r[x] for x in ("same_holder", "roa_holder", "holder_check") if x in r}}
    if prev_routes is not None:
        for key, (st, detail) in states.items():
            prefix, origin = key
            if st == "notfound":
                k = alerts.key("lost", prefix, origin)
                if prev_routes.get(key) == "valid" or k in tracked:
                    candidates[k] = {"kind": "lost", "prefix": prefix, "origin": origin, "asns": [origin],
                                     "feeds": feed_count(key), **info(origin)}
            elif detail == "max_length":
                k = alerts.key("forged", prefix, origin)
                if key in prev_routes and k not in tracked:
                    continue  # only routes that are new (or already being followed)
                ups = routes.ups.get(key, set())
                known = neighbours.get(origin, set()) | aspa_providers.get(origin, set()) | \
                    routes.origin_ups.get(origin, set())
                # an upstream with the same registry holder as the origin is its own other AS, not a stranger
                unknown = sorted(u for u in ups if u not in known and not holders.same_asns(u, origin))
                if unknown:
                    afi, net, plen = parse(prefix)
                    match = [v.brief() for v in vrps.covering(afi, net, plen)
                             if v.asn == origin and plen <= v.max_length]
                    m = routes.mask[key]
                    candidates[k] = {"kind": "forged", "prefix": prefix, "origin": origin, "asns": [origin],
                                     "vrps": sorted(match), "upstreams": sorted(ups), "unknown_upstreams": unknown,
                                     "feeds": m.bit_count(),
                                     "feed_names": [feeds[fi] for fi in range(len(feeds)) if m >> fi & 1],
                                     "aspa": origin in aspa_providers, **info(origin)}

    def check(k: str) -> str | None:
        kind, prefix, origin = k.split("|")
        st = states.get((prefix, int(origin)))
        if st is None:
            return "withdrawn"
        if kind == "invalid":
            return {"valid": "now_valid", "notfound": "now_notfound"}.get(st[0])
        if kind == "lost":
            return {"valid": "valid_again", "invalid": "now_invalid"}.get(st[0])
        if st[1] != "max_length":
            return "not_max_length"
        return None if k in candidates else "upstream_known"

    snap = {"now": now, "as_of": ris["as_of"], "run_key": f"{ris['as_of']}|{rpki['as_of']}", "feeds": feeds,
            "vrps_by_ta": vrps_by_ta, "failed_repositories": len(rpki_meta.get("failed_repositories") or [])}
    alerts_doc = alerts.build(snap, prev_a, candidates, check)
    timing["alerts"] = round(time.monotonic() - t0 - sum(timing.values()), 1)

    # --- holder names of the open findings' ASes and prefixes (RDAP, cached)
    names_cache = names_mod.read_cache(args.previous / "holder_names.json")
    names_doc, names_stats = names_mod.resolve(holders, alerts_doc["open"], names_cache, now, rex_doc=rex_doc,
                                               get=None if args.no_names else names_mod.rdap_get)
    timing["names"] = round(time.monotonic() - t0 - sum(timing.values()), 1)

    # --- loose ROAs
    wanted = {v.asn for v in vrps.vrps if v.asn}
    by_origin = loose.origin_routes(states, wanted)
    loose_entries, loose_counts = loose.analyse(vrps.vrps, by_origin, set(aspa_providers), delegations)
    timing["loose"] = round(time.monotonic() - t0 - sum(timing.values()), 1)

    # --- write
    args.out.mkdir(parents=True, exist_ok=True)
    files = {}
    with gzip.open(args.out / "rov_routes.tsv.gz", "wt", compresslevel=9) as f:
        f.write("prefix\torigin_asn\tstate\tdetail\tfeeds\n")
        for _, origin, prefix, st, detail, n in rows:
            f.write(f"{prefix}\t{origin}\t{st}\t{detail}\t{n}\n")
    head = {"schema_version": SCHEMA_VERSION, "generated_at": now, "as_of": ris["as_of"], "inputs": inputs,
            "feeds_total": len(feeds)}
    _write_gz({**head, "count": len(invalids), "invalid_routes": invalids}, args.out / "rov_invalids.json.gz")
    _write_gz({**head, "examples_per_vrp": loose.EXAMPLES, "counts": loose_counts, "loose_roas": loose_entries},
              args.out / "loose_roas.json.gz")
    (args.out / "rov_alerts.json").write_text(json.dumps(alerts_doc, separators=(",", ":")) + "\n")
    (args.out / "rov_notify.json").write_text(json.dumps(notify_doc(alerts_doc), separators=(",", ":")) + "\n")
    (args.out / "holders_rex.json").write_text(json.dumps(rex_doc, separators=(",", ":"), ensure_ascii=False) + "\n")
    (args.out / "holder_names.json").write_text(json.dumps(names_doc, separators=(",", ":"), ensure_ascii=False) + "\n")
    for k, name in (("rov_routes", "rov_routes.tsv.gz"), ("rov_invalids", "rov_invalids.json.gz"),
                    ("loose_roas", "loose_roas.json.gz"), ("rov_alerts", "rov_alerts.json"),
                    ("rov_notify", "rov_notify.json"), ("holders_rex", "holders_rex.json"),
                    ("holder_names", "holder_names.json")):
        files[k] = {"asset": name, "bytes": (args.out / name).stat().st_size, "sha256": _sha256(args.out / name)}
    timing["write"] = round(time.monotonic() - t0 - sum(timing.values()), 1)

    counts = {
        "routes": len(states), "routes_by_state": dict(sorted(by_state.items())),
        "feed_entries_by_state": dict(sorted(entries_by_state.items())),
        "invalid_by_reason": dict(sorted(invalid_by_reason.items())),
        "invalid_by_holder_check": dict(sorted(by_holder_check.items())), "rex": rex_stats,
        "names": names_stats,
        "invalid_by_feed": dict(sorted(invalid_by_feed.items())),
        "no_origin_entries": routes.no_origin, "vrps": len(vrps.vrps), "vrps_by_ta": vrps_by_ta,
        "loose": loose_counts,
        "alerts": {**alerts_doc["counts"], **{k: alerts_doc["run"][k] for k in
                                              ("waiting", "feeds_changed", "rpki_unstable", "unusual")}},
    }
    manifest = {**head, "counts": counts, "timing_seconds": timing, "files": files}
    for d in (args.out, args.latest):
        d.mkdir(parents=True, exist_ok=True)
        (d / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({k: v for k, v in counts.items() if k != "loose"}, indent=1))
    print("loose:", json.dumps({k: v for k, v in loose_counts.items() if k != "loose_by_cc"}))
    print("timing:", timing)
    print("alerts this run:", [(e["type"], e["kind"], e["prefix"], e["origin"], e.get("reason"))
                               for e in alerts_doc["events"] if e["at"] == alerts_doc["generated_at"]][:12])


if __name__ == "__main__":
    main()
