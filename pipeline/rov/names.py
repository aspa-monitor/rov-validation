"""Holder names for the ASes and prefixes of open ROV findings, from the five RIRs' RDAP (cached in holder_names.json).

For the portal (the signed-in /account/ page first): "announced by AS64511, held by Example Telecom", "the prefix's
holder is Example Ltd". Only the registrant organisation's name is kept: an RDAP entity with role "registrant" and
vCard kind "org" (src "rdap"); without one, the first line of the object's description when it looks like a name
(src "rdap_descr": APNIC objects without an organisation carry the holder's name there). Registries hold private
persons as "organisations" too, so a name that may be a person's (looks_like_person) is dropped: null. Contacts
(people, roles, e-mail, phone, address) are never read into the cache.

  - ASes: every AS of an open finding (origin, `asns`, VRP ASes, upstreams), looked up as RDAP autnum at the RIR that
    delegated it (NRO stats). An APNIC NIR-pool AS takes REx's holder name when REx has one.
  - Prefixes: the delegation (NRO stats) containing each finding's prefix, looked up as RDAP ip of the delegation's
    first CIDR, so the name is the delegation's holder (the same holder the labels compare), not a customer's
    assignment inside it. NIR-pool delegations (APNIC POOL_IDS) are skipped: their RDAP holder is the NIR.

A name is looked up again after NAMES_MAX_AGE and forgotten when no open finding has needed it for NAMES_KEEP. Each
registry is asked in its own thread, one request at a time, within a per-run budget; the rest wait for the next run.
The step never takes longer than the budget plus NAMES_GRACE: a registry whose server stalls is left behind and its
late answers are dropped. A failed lookup keeps the cached answer. Nothing here fails the run.
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import re
import threading
import time
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

from pipeline.rov.holders import Holders, REX_USER_AGENT
from pipeline.rov.prefixes import parse

RDAP = {"afrinic": "https://rdap.afrinic.net/rdap", "apnic": "https://rdap.apnic.net",
        "arin": "https://rdap.arin.net/registry", "lacnic": "https://rdap.lacnic.net/rdap",
        "ripencc": "https://rdap.db.ripe.net"}
NAMES_MAX_AGE = timedelta(days=7)
NAMES_MAX_AGE_NONE = timedelta(days=1)   # an answer without a name is asked again sooner
NAMES_KEEP = timedelta(days=7)
NAMES_MAX_LOOKUPS = 300        # per registry per run
NAMES_BUDGET = 75.0            # seconds per registry per run (registries run in parallel)
NAMES_PAUSE = 0.2
NAMES_MAX_ERRORS = 3           # per registry: stop asking it for this run
NAMES_GRACE = 25.0             # after the budget, wait at most this long for requests still running
NAMES_MAX_LEN = 120


def rdap_get(registry: str, kind: str, query: str) -> dict:
    req = urllib.request.Request(f"{RDAP[registry]}/{kind}/{query}",
                                 headers={"User-Agent": REX_USER_AGENT, "Accept": "application/rdap+json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


# A name of two or more words is kept only with one of these (legal forms and words organisations use): RIPE NCC,
# LACNIC and APNIC hold private persons as "organisations" (RIPE org-type OTHER), which RDAP gives as vCard kind org.
# Some organisations without such a word lose their name too; that is the price of never showing a person's name.
ORG_WORDS = frozenset("""
ltd ltda limited llc llp lp inc incorporated corp corporation co company cie gmbh mbh ug haftungsbeschrankt ag kg se
sa sl sas sarl srl srls spa sp scs oy oyj ab as asa aps bv nv plc ooo oao zao pao odo too tov jsc pjsc ojsc cjsc pty
pvt kft zrt tarsasag doo sro ehf hf eood ood ead ad tbk pt cv sdn bhd kk jv ou uab mb eireli me epp fzco fze fz llc-fz
fz-llc sociedad limitada anonim sirketi vereniging stichting verein ev
network networks net telecom telekom telecomunicacoes telecomunicaciones telekomunikasyon telecommunication
telecommunications telecoms communications communication comunicacao comunicacoes comunicaciones comms internet
hosting host hosted cloud data datacenter technology technologies tecnologica tech systems system solutions solution
services service servicos servicios informatica university universiti univeristy universitat universite universidad
universidade universitaria academia academy college school instituto institute institut bank banks group holding
holdings foundation fundacion fundación association society government ministry municipality county council city state
national nacional authority autoridad board agency office department federal isp it ti digital media broadband
bandwidth backbone online web wireless fiber fibre fibra cable cables cablenet mobile radio television televisión
electric electronics energy hydro trading enterprise enterprises consulting consultant engineering development
international global labs lab center centre centro red exchange ix ixp research club church hospital healthcare
partners project business manufacturing express ventures assets brokers link banda larga division sucursal ptc pcs
grid future telesoft infotech registration addresses block customer dinas kabupaten pte saic sau ca pqsc qsc wll spc
com asociacion asociación multimidia multimídia
""".split())
ORG_STEMS = ("telecom", "telekom", "comunica", "communica", "network", "technolog", "informat", "univers", "multimed")
PERSON_MARKERS = frozenset({"ip", "pe", "fop", "individual", "entrepreneur", "privatunternehmer"})   # sole proprietors


def looks_like_person(name: str) -> bool:
    """True for a name that may be a private person's: two or more words with no organisation word, or a sole
    proprietor's business marker (IP, PE, FOP) with no organisation word."""
    words = [w.lower() for w in re.split(r"[\s,()]+", name) if w.strip(".")]
    tokens = [w.replace(".", "") for w in words]
    parts = {x for w in words for x in [w.replace(".", "")] + w.split(".") if x}   # "PTE.LTD." -> pteltd, pte, ltd
    if any(x in ORG_WORDS or x.startswith(ORG_STEMS) for x in parts):
        return False
    if any(t in PERSON_MARKERS for t in tokens):
        return True
    return len(tokens) >= 2 and all(re.fullmatch(r"[^\W\d_]+(?:['-][^\W\d_]+)*", t) for t in tokens)


def registrant_org(doc: dict) -> str | None:
    """fn of the first registrant entity whose vCard kind is "org" (never a person)."""
    for e in doc.get("entities") or []:
        if "registrant" not in (e.get("roles") or []):
            continue
        props = {}
        for p in (e.get("vcardArray") or [None, []])[1]:
            if isinstance(p, list) and len(p) >= 4 and p[0] in ("fn", "kind"):
                props.setdefault(p[0], p[3])
        fn = props.get("fn")
        if props.get("kind") == "org" and isinstance(fn, str) and fn.strip():
            return " ".join(fn.split())[:NAMES_MAX_LEN]
    return None


def description_name(doc: dict) -> str | None:
    """First line of the object's description (whois descr), when it looks like a name: no digits (street numbers,
    postcodes, phone numbers), no e-mail or web address. APNIC objects without an organisation carry the holder's
    name there."""
    for r in doc.get("remarks") or []:
        if (r.get("title") or "").lower() != "description":
            continue
        lines = [x for x in (r.get("description") or []) if isinstance(x, str) and x.strip()]
        if not lines:
            return None
        line = " ".join(lines[0].split())
        if any(c.isdigit() for c in line) or "@" in line or "http" in line.lower() or len(line) < 3:
            return None
        return line[:NAMES_MAX_LEN]
    return None


def name_of(doc: dict) -> tuple[str | None, str]:
    """(name, src): the registrant organisation, else the description's first line; None if it may be a person."""
    name = registrant_org(doc)
    if name:
        return (None if looks_like_person(name) else name), "rdap"
    name = description_name(doc)
    return (name, "rdap_descr") if name and not looks_like_person(name) else (None, "rdap")


def read_cache(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text())
        ok = doc.get("schema_version") == 1 and isinstance(doc.get("asns"), dict) and isinstance(doc.get("blocks"), dict)
        return doc if ok else {}
    except (OSError, ValueError):
        return {}


def block_of(holders: Holders, prefix: str) -> tuple[str, str] | None:
    """(registry, first CIDR of the delegation containing the prefix's first address), or None (not delegated, pool)."""
    afi, net, _ = parse(prefix)
    ranges = holders._ranges[afi]
    i = bisect.bisect_right(holders._starts[afi], net) - 1
    if i < 0 or ranges[i][1] <= net or ranges[i][2] in holders.pool_ids:
        return None
    s, e, hid = ranges[i]
    cls = ipaddress.IPv4Address if afi == 4 else ipaddress.IPv6Address
    first = next(ipaddress.summarize_address_range(cls(s), cls(e - 1)))
    return hid.partition(":")[0], str(first)


def finding_resources(open_findings: list[dict]) -> tuple[set[int], set[str]]:
    asns, prefixes = set(), set()
    for f in open_findings:
        prefixes.add(f["prefix"])
        asns.add(f["origin"])
        asns.update(f.get("asns") or [])
        asns.update(f.get("upstreams") or [])
        asns.update(v[0] for v in f.get("vrps") or [])
    asns.discard(0)
    return asns, prefixes


def resolve(holders: Holders, open_findings: list[dict], cache: dict, now: str, rex_doc: dict | None = None,
            get=rdap_get, pause: float = NAMES_PAUSE, budget: float = NAMES_BUDGET) -> tuple[dict, dict]:
    """Names for the open findings' ASes and prefixes. Returns (holder_names document, stats); get=None: no lookups."""
    t = datetime.fromisoformat(now)
    asns, prefixes = finding_resources(open_findings)
    rex = {int(k): v for k, v in ((rex_doc or {}).get("asns") or {}).items()}
    entries = {"asns": dict(cache.get("asns", {})), "blocks": dict(cache.get("blocks", {}))}

    # what each registry has to answer: (section, key, rdap kind, rdap query)
    jobs: dict[str, list[tuple[str, str, str, str]]] = {r: [] for r in RDAP}
    prefix_block: dict[str, str] = {}
    for a in sorted(asns):
        hid = holders.asn.get(a)
        if hid is None:
            continue
        reg = hid.partition(":")[0]
        if hid in holders.pool_ids and rex.get(a, {}).get("name"):
            name = rex[a]["name"]
            entries["asns"][str(a)] = {"name": None if looks_like_person(name) else name, "rir": reg, "src": "rex",
                                       "checked": rex[a]["checked"]}
            continue
        jobs[reg].append(("asns", str(a), "autnum", str(a)))
    blocks, block_jobs = set(), {r: [] for r in RDAP}
    for p in sorted(prefixes):
        b = block_of(holders, p)
        if b is None:
            continue
        prefix_block[p] = b[1]
        if b[1] not in blocks:
            blocks.add(b[1])
            block_jobs[b[0]].append(("blocks", b[1], "ip", b[1]))
    for r in RDAP:   # ASes and prefixes take turns, so both get names from the first run on
        a, b = jobs[r], block_jobs[r]
        jobs[r] = [j for pair in zip(a, b) for j in pair] + a[len(b):] + b[len(a):]

    stats = {r: {"wanted": len(j), "looked_up": 0, "errors": 0, "named": 0, "no_name": 0, "waiting": 0}
             for r, j in jobs.items()}
    lock = threading.Lock()
    closed = threading.Event()   # set at the deadline: answers arriving later are dropped

    def work(reg: str) -> None:
        st, start = stats[reg], time.monotonic()
        for section, key, kind, query in jobs[reg]:
            e = entries[section].get(key)
            if e is not None and t - datetime.fromisoformat(e["checked"]) < (NAMES_MAX_AGE if e.get("name")
                                                                              else NAMES_MAX_AGE_NONE):
                continue
            if get is None:
                continue
            if (st["looked_up"] >= NAMES_MAX_LOOKUPS or st["errors"] >= NAMES_MAX_ERRORS
                    or time.monotonic() - start >= budget):
                st["waiting"] += 1
                continue
            if st["looked_up"] and pause:
                time.sleep(pause)
            st["looked_up"] += 1
            try:
                name, src = name_of(get(reg, kind, query))
            except Exception as exc:   # network, HTTP (404 too), JSON: keep what we had
                st["errors"] += 1
                print(f"RDAP {reg} {kind}/{query}: {exc}")
                continue
            with lock:
                if closed.is_set():
                    return
                entries[section][key] = {"name": name, "rir": reg, "src": src, "checked": now}

    threads = [threading.Thread(target=work, args=(r,), daemon=True) for r in RDAP if jobs[r]]
    deadline = time.monotonic() + budget + NAMES_GRACE
    for th in threads:
        th.start()
    for th in threads:
        th.join(max(0.0, deadline - time.monotonic()))
    with lock:
        closed.set()
        late = [r for r, th in zip([r for r in RDAP if jobs[r]], threads) if th.is_alive()]
        stats = {r: dict(st) for r, st in stats.items()}   # threads left behind no longer touch these
    for r in late:
        stats[r]["stalled"] = True
        print(f"RDAP {r}: still running at the deadline, left behind")

    used = {"asns": {str(a) for a in asns}, "blocks": blocks}
    out = {}
    for section in ("asns", "blocks"):
        keep = {}
        for k, v in entries[section].items():
            if v.get("name") and looks_like_person(v["name"]):   # cached before the check existed
                v = {**v, "name": None}
            if k in used[section]:
                v = {**v, "used": now}
                s = stats.get(v.get("rir"))
                if s is not None and v.get("src", "").startswith("rdap"):
                    s["named" if v.get("name") else "no_name"] += 1
            if t - datetime.fromisoformat(v.get("used", v["checked"])) < NAMES_KEEP:
                keep[k] = v
        out[section] = keep
    out["asns"] = dict(sorted(out["asns"].items(), key=lambda kv: int(kv[0])))
    out["blocks"] = dict(sorted(out["blocks"].items(), key=lambda kv: parse(kv[0])))
    doc = {"schema_version": 1, "generated_at": now,
           "source": "RDAP of AFRINIC, APNIC, ARIN, LACNIC and RIPE NCC (registrant organisation only); APNIC REx "
                     "for NIR members' ASNs",
           "asns": out["asns"], "blocks": out["blocks"],
           "prefixes": dict(sorted(((p, b) for p, b in prefix_block.items() if b in out["blocks"]),
                                   key=lambda kv: parse(kv[0])))}
    return doc, {r: s for r, s in stats.items() if s["wanted"]}
