"""ROV alerts: open / clear findings across hourly runs (rov_alerts.json).

Kinds of finding, each keyed by "<kind>|<prefix>|<origin>":
  invalid  the route is ROV Invalid (reason "asn" or "length"). Audience: the origin AS and the AS of every covering
           VRP (not AS0): the origin's route is being dropped, or someone else is announcing the VRP holder's space.
  lost     the route was Valid and is now NotFound (its ROA disappeared or expired). Audience: the origin AS.
  forged   a NEW route that is Valid only because of a VRP's maxLength (a more-specific of the VRP prefix), received
           from the origin by an AS not known as its neighbour: no CAIDA relationship, not in the origin's ASPA, not
           seen next to the origin on any of its other routes. The shape of a forged-origin sub-prefix hijack under a
           loose ROA. Audience: the origin AS (whose ROA it is).

Rules (same shape as aspa-validation's alerts.json):
  - A finding OPENS after it qualifies in OPEN_RUNS runs in a row; it CLEARS after a clear reason holds CLEAR_RUNS
    runs in a row. One event when it opens, one when it clears.
  - "lost" and "forged" start from a change seen against the previous run (Valid -> NotFound; a route not seen
    before). While a finding is pending or open it keeps qualifying as long as the state holds.
  - Feed list changed: nothing opens (routes appear because a feed was added), counters are held, only clears
    caused by RPKI changes happen.
  - RPKI unstable (a trust anchor lost more than RPKI_DROP of its VRPs since the previous run, e.g. a repository
    could not be fetched): no invalid / lost opens and no RPKI-caused clears; routing-caused ones go on.
  - At most MAX_EVENTS opens and MAX_EVENTS clears per run (the rest wait, run.unusual = true). A rerun on the same
    routing and RPKI data changes nothing. The first run loads the findings of that hour as open, without events.
"""
from __future__ import annotations

from datetime import datetime, timedelta

SCHEMA_VERSION = 1
OPEN_RUNS = 2
CLEAR_RUNS = 2
MAX_EVENTS = 100
KEEP_DAYS = 14
RPKI_DROP = 0.01
KIND_ORDER = {"forged": 0, "invalid": 1, "lost": 2}
RPKI_CLEARS = {"now_valid", "now_notfound", "valid_again", "now_invalid", "not_max_length"}
ROUTING_CLEARS = {"withdrawn", "upstream_known"}
RPKI_KINDS = {"invalid", "lost"}


def key(kind: str, prefix: str, origin: int) -> str:
    return f"{kind}|{prefix}|{origin}"


def rpki_unstable(prev_counts: dict | None, counts: dict) -> list[str]:
    """Trust anchors that lost more than RPKI_DROP of their VRPs since the previous run."""
    if not prev_counts:
        return []
    return sorted(ta for ta, n in prev_counts.items() if n and counts.get(ta, 0) < n * (1 - RPKI_DROP))


def _event(kind_type: str, f: dict, now: str, as_of: str, feeds_total: int, **extra) -> dict:
    stamp = datetime.fromisoformat(as_of).strftime("%Y%m%d%H%M")
    ev = {"id": f"{f['kind']}|{f['prefix']}|{f['origin']}|{kind_type}|{stamp}", "type": kind_type, "at": now,
          "as_of": as_of, **{k: v for k, v in f.items() if k not in ("since", "seeded")}, "feeds_total": feeds_total}
    ev.update(extra)
    return ev


def build(snap: dict, previous: dict | None, candidates: dict[str, dict], check) -> dict:
    """snap: now, as_of, run_key, feeds, vrps_by_ta, failed_repositories.
    candidates: {key: details} qualifying this run (details have kind, prefix, origin, asns, ...).
    check(key) -> clear reason or None for a finding that is open (None: it still holds)."""
    now, as_of, feeds = snap["now"], snap["as_of"], snap["feeds"]
    total = len(feeds)
    if previous and previous.get("schema_version") == SCHEMA_VERSION and previous.get("run_key") == snap["run_key"]:
        return previous

    doc = {"schema_version": SCHEMA_VERSION, "generated_at": now, "as_of": as_of, "run_key": snap["run_key"],
           "feeds": feeds, "feeds_total": total, "vrps_by_ta": snap["vrps_by_ta"],
           "rules": {"open_runs": OPEN_RUNS, "clear_runs": CLEAR_RUNS, "max_events_per_run": MAX_EVENTS,
                     "keep_days": KEEP_DAYS, "rpki_drop": RPKI_DROP}}

    if not previous or previous.get("schema_version") != SCHEMA_VERSION:
        doc["seeded_at"] = now
        doc["open"] = sorted(({**f, "since": now, "seeded": True} for f in candidates.values()), key=_order)
        doc["pending"], doc["events"] = {}, []
        doc["run"] = {"opened": 0, "cleared": 0, "waiting": 0, "feeds_changed": False, "rpki_unstable": [],
                      "failed_repositories": snap.get("failed_repositories", 0), "unusual": False}
        doc["counts"] = _counts(doc)
        return doc

    doc["seeded_at"] = previous.get("seeded_at")
    feeds_changed = bool(previous.get("feeds")) and previous["feeds"] != feeds
    unstable = rpki_unstable(previous.get("vrps_by_ta"), snap["vrps_by_ta"])
    prev_open = {key(r["kind"], r["prefix"], r["origin"]): r for r in previous.get("open", [])}
    prev_pending = previous.get("pending", {})
    pending: dict[str, int] = {}
    still_open, to_open, to_clear = {}, [], []

    def held(reason: str) -> bool:
        return (feeds_changed and reason not in RPKI_CLEARS) or (bool(unstable) and reason not in ROUTING_CLEARS)

    for k, r in prev_open.items():
        reason = check(k)
        if reason is None:
            f = candidates.get(k)
            still_open[k] = {**(f or {x: y for x, y in r.items() if x not in ("since", "seeded")}),
                             "since": r["since"], **({"seeded": True} if r.get("seeded") else {})}
            continue
        still_open[k] = r
        if held(reason):
            if k in prev_pending:
                pending[k] = prev_pending[k]
            continue
        n = prev_pending.get(k, 0) + 1
        pending[k] = n
        if n >= CLEAR_RUNS:
            to_clear.append((k, reason))

    for k, f in candidates.items():
        if k in prev_open:
            continue
        if feeds_changed or (unstable and f["kind"] in RPKI_KINDS):
            if k in prev_pending:
                pending[k] = prev_pending[k]
            continue
        n = prev_pending.get(k, 0) + 1
        pending[k] = n
        if n >= OPEN_RUNS:
            to_open.append(k)

    unusual = len(to_open) > MAX_EVENTS or len(to_clear) > MAX_EVENTS
    to_open = sorted(to_open, key=lambda k: _order(candidates[k]))[:MAX_EVENTS]
    to_clear = sorted(to_clear)[:MAX_EVENTS]
    events = []
    for k in to_open:
        f = candidates[k]
        still_open[k] = {**f, "since": now}
        pending.pop(k)
        events.append(_event("opened", f, now, as_of, total))
    for k, reason in to_clear:
        r = still_open.pop(k)
        pending.pop(k)
        events.append(_event("cleared", r, now, as_of, total, reason=reason, since=r["since"]))

    cutoff = datetime.fromisoformat(now) - timedelta(days=KEEP_DAYS)
    old = [e for e in previous.get("events", []) if datetime.fromisoformat(e["at"]) >= cutoff]
    doc["open"] = sorted(still_open.values(), key=_order)
    doc["pending"] = dict(sorted(pending.items()))
    doc["events"] = events + old
    waiting = sum(1 for k, n in pending.items() if k not in still_open and n >= OPEN_RUNS) + \
        sum(1 for k, n in pending.items() if k in still_open and n >= CLEAR_RUNS)
    doc["run"] = {"opened": len(to_open), "cleared": len(to_clear), "waiting": waiting,
                  "feeds_changed": feeds_changed, "rpki_unstable": unstable,
                  "failed_repositories": snap.get("failed_repositories", 0), "unusual": unusual}
    doc["counts"] = _counts(doc)
    return doc


def _order(f: dict):
    return (KIND_ORDER.get(f["kind"], 9), -f.get("feeds", 0), f["origin"], f["prefix"])


def _counts(doc: dict) -> dict:
    by_kind: dict[str, int] = {}
    for r in doc["open"]:
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
    return {"open": len(doc["open"]), "open_by_kind": dict(sorted(by_kind.items())),
            "open_asns": len({a for r in doc["open"] for a in r["asns"]}), "events": len(doc["events"]),
            "opened": doc["run"]["opened"], "cleared": doc["run"]["cleared"]}
