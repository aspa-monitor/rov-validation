# rov-validation

Hourly Route Origin Validation (RPKI ROV, RFC 6811) of every route in the aspa-monitor feeds, published as GitHub
Releases:
- **ROV of every route** (`rov_routes.tsv.gz`): Valid / Invalid / NotFound for each prefix and origin seen.
- **Invalid routes** (`rov_invalids.json.gz`): every ROV Invalid route with the VRPs that make it Invalid, the feeds
  that carry it and the ASes that received it from the origin.
- **Loose ROAs** (`loose_roas.json.gz`): VRPs whose maxLength allows more-specifics the AS does not announce, which a
  forged-origin hijacker can take with a ROV Valid route.
- **ROV alerts** (`rov_alerts.json`): when an Invalid route, a lost ROA or a possible forged-origin more-specific
  appears, and when it clears.

| Repo | Role |
|---|---|
| ris-routing-data | RIS / RouteViews table dumps + updates → routes / paths / adjacency |
| rpki-aspa-data | Validated RPKI: ASPAs (with RIR tags), VRPs, ASPA history |
| aspa-validation | ASPA hygiene, ASPA-invalid pairs, ASPA alerts |
| **rov-validation** (this) | ROV of every route, loose ROAs, ROV alerts |
| aspa-monitor.github.io | The web portal |

## Getting the data
```
https://github.com/aspa-monitor/rov-validation/releases/download/latest/manifest.json
https://github.com/aspa-monitor/rov-validation/releases/download/latest/rov_routes.tsv.gz
https://github.com/aspa-monitor/rov-validation/releases/download/latest/rov_invalids.json.gz
https://github.com/aspa-monitor/rov-validation/releases/download/latest/loose_roas.json.gz
https://github.com/aspa-monitor/rov-validation/releases/download/latest/rov_alerts.json
https://github.com/aspa-monitor/rov-validation/releases/download/latest/rov_notify.json
https://github.com/aspa-monitor/rov-validation/releases/download/latest/holders_rex.json
https://github.com/aspa-monitor/rov-validation/releases/download/latest/holder_names.json
```
Each run is also kept as `snapshot-YYYYMMDD-HHMM-IST` (named after the routing snapshot it used) for 7 days.
`manifest.json` lists the inputs, counts, step timings and every asset with size and SHA-256, plus `schema_version`
(`1`). `latest/manifest.json` in this repo is the newest copy. Times are IST (`+05:30`).

## Inputs
- **Routing:** every feed in ris-routing-data's `latest` release (`<source>_routes.tsv.gz` for prefix and origin,
  `<source>_paths.tsv.gz` for the AS that received the route from the origin), checked against its manifest.
- **RPKI:** rpki-aspa-data's `vrps.tsv.gz` (and `aspas.json`, to say whether an origin has an ASPA), plus `meta.json`
  for the number of publication points that failed to sync.
- **AS relationships:** CAIDA serial-2 `as-rel2`, the newest monthly file available, used only to tell whether an AS
  is a known neighbour of an origin. Cite as: The CAIDA AS Relationships Dataset, <month used>,
  https://www.caida.org/catalog/datasets/as-relationships/ (CAIDA's
  [Acceptable Use Agreement](https://www.caida.org/about/legal/aua/public_aua/) applies; the file is not republished).
- **Registry and country of each ASN, and resource holders:** the NRO combined delegation stats (its opaque holder
  IDs, for the holder labels below; all five RIRs).
- **Real holders of NIR members' ASNs:** APNIC [REx](https://rex.apnic.net), see Holder labels.
- **Holder names:** the five RIRs' RDAP (registrant organisation only), see holder_names.json.

## Method
A VRP (ASN, prefix, maxLength) **covers** a route when the route's prefix is inside the VRP's prefix. The route is
- `valid` if a covering VRP names the route's origin (never AS0) and its maxLength is at least the route's length;
- `invalid` if VRPs cover it but none matches: reason `length` when a covering VRP names the origin but allows only
  shorter prefixes (the route is too specific), otherwise `asn` (no covering VRP names the origin; AS0 VRPs included);
- `notfound` if no VRP covers it.

A `valid` route is **valid by maxLength** (`detail` = `max_length`) when every matching VRP has a shorter prefix than
the route, so only the maxLength allows it. Each distinct (prefix, origin) is validated once, whatever feeds carry it.
Routes whose path ends in an AS_SET have no single origin and are skipped (`counts.no_origin_entries`).

## rov_routes.tsv.gz
Gzip TSV with a header row: `prefix, origin_asn, state, detail, feeds`. `state` is `valid`, `invalid` or `notfound`;
`detail` is `asn` / `length` for invalid, `max_length` for valid by maxLength, empty otherwise; `feeds` is how many
feeds carry the route. Sorted IPv4 first, then by address, prefix length and origin.

## rov_invalids.json.gz
Gzip JSON: `schema_version`, `generated_at`, `as_of`, `inputs`, `feeds_total`, `count` and `invalid_routes`, most
feeds first. Each entry:

| Field | Meaning |
|---|---|
| `prefix`, `origin` | the route |
| `reason` | `asn` or `length` (see Method) |
| `rir`, `cc` | the origin's registry and country (`unknown` / `ZZ` if not delegated) |
| `vrps` | `[[asn, prefix, max_length], …]`: every VRP covering the prefix |
| `feeds` | ris-routing-data source names carrying the route |
| `upstreams` | ASes seen receiving the route directly from the origin |
| `aspa` | whether the origin has an ASPA |
| `same_holder`, `roa_holder`, `holder_check` | holder labels, see below |

### Holder labels
Every allocated / assigned record in the NRO stats carries an opaque ID of the registry account that holds it, the
same for all IPv4, IPv6 and AS numbers of one account. Comparing IDs says whether two resources belong to one
organisation, without names (`pipeline/rov/holders.py`). All five RIRs (AFRINIC, APNIC, ARIN, LACNIC, RIPE NCC) are
used; each registry makes its own IDs, so IDs are only compared within one registry:
- `same_holder`: the holder of the prefix (the delegation, or the delegations without gap, that contain it) is the
  holder of the origin AS. `true` / `false` / `null` (unknown).
- `roa_holder` (reason `asn` only): the origin has the same holder as an AS named in a covering VRP (AS0 excluded).
- `holder_check`, one word for alert texts:

| `holder_check` | Meaning | Suggested text |
|---|---|---|
| `length` | the ROA names this AS, but not this prefix length | "The ROA allows only shorter prefixes: add this prefix or raise maxLength" |
| `sibling_as` | the ROA names another AS of the same holder | "Announced from another AS of the same holder: add this AS to the ROA or announce from the AS in it" |
| `same_holder` | the holder announces its own space, the ROA names someone else's AS (or AS0) | "Same holder: likely an outdated ROA" |
| `different_holder` | the origin is not the prefix's holder, and the ROA does not name an AS of the origin's holder | "Different holder: please check" |
| `unknown` | not decidable | no extra text |

`unknown` covers: a prefix and an AS (or the origin and the ROA's AS) from two different registries, as one
organisation has unrelated IDs in each; a prefix or AS not delegated, or a prefix spanning holders; and the APNIC
national registries' pools. Some IDs are not one organisation but an NIR's pool holding the AS
numbers (and older blocks) of many unrelated members: JPNIC, KRNIC, TWNIC, CNNIC, IDNIC, VNNIC and IRINN, each one
ID, plus JPNIC's own account, which holds 133.0.0.0/8 and other blocks used by many Japanese organisations (found by
sampling the IDs with the most ASNs through APNIC RDAP and those with the most IPv4 space through APNIC REx). The
same check of the other four RIRs found no pools: their largest IDs are single organisations, and LACNIC's national
registries' members (NIC.br, NIC Mexico) each have their own ID.

**APNIC REx for NIR members' ASNs.** REx knows, from APNIC's own NIR data, the real holder of most ASNs that the
stats list under an NIR pool (JPNIC, KRNIC, TWNIC, CNNIC, VNNIC, IRINN; not IDNIC, which stays one pool there too).
Each run looks up, at `https://api.rex.apnic.net/v1/holder?resource=<asn>`, the pool ASNs of this hour's Invalid
routes and of the VRPs covering them, and uses the holder ID REx gives (the same IDs as in the stats). Answers are kept
in `holders_rex.json` and carried to the next run: an ASN is looked up again after 24 hours and forgotten after 7 days
without use; at most 200 lookups a run, 0.3 s apart, and none after 3 failures. A failed lookup keeps the previous
answer; if there is none the ASN stays unknown. REx being down never fails a run.

**holders_rex.json**: `schema_version`, `generated_at`, `source`, and `asns`: `{"<asn>": {id, nir, name, checked,
used}}` (`name` is REx's holder name; `checked` when it was looked up, `used` when a run last needed it). Counts per
run in the manifest: `counts.rex` (`wanted`, `looked_up`, `errors`, `resolved`, `still_pooled`, `waiting`). They never count as a match.
Caveats: the holder is the registry's account holder (usually an LIR; at ARIN the Org ID), so an ISP's customer
announcing part of the ISP's block is `different_holder` with a perfectly normal setup; the words above stay neutral
for that reason. In
`forged`, an upstream with the same holder as the origin counts as known (the holder's own other AS).

## holder_names.json
Names of the holders of every AS and prefix in an open ROV finding, for the portal (e.g. "announced by AS64511,
held by Example Telecom"). Only the **registrant organisation's name** is kept: the RDAP entity with role
`registrant` and vCard kind `org`. No contacts (e-mail, phone, address) at all.

**No person's name.** The registries also hold private persons as "organisations" (at RIPE NCC an organisation of
type OTHER can be one person; RDAP gives it as kind `org`), so every name, from RDAP, REx or a description, also has
to look like an organisation's: a name of two or more words is kept only if it contains a legal form or a word
organisations use (Ltd, GmbH, S.A., FZCO, Telecom, Network, University, Bank, ...; list in `pipeline/rov/names.py`),
and a sole proprietor's name (IP, PE, FOP) is never kept. Otherwise `name` is `null`. Some organisations with short
names (e.g. "Bell Canada") lose their name too; that is the price of never publishing a person's name.
- `asns`: `{"<asn>": {name, rir, src, checked, used}}` for each AS of an open finding (origin, `asns`, VRP ASes,
  upstreams), from RDAP autnum at the RIR that delegated it (`src` `rdap`). An APNIC NIR member's AS takes REx's
  holder name (`src` `rex`).
- `blocks`: `{"<CIDR>": {name, rir, src, checked, used}}`: the delegation (from the NRO stats) containing a finding's
  prefix, looked up as RDAP ip of the delegation's first CIDR. So the name is the delegation's holder (the holder the
  labels compare), not a customer's assignment inside it. NIR-pool delegations are left out.
- `prefixes`: `{"<finding prefix>": "<block CIDR>"}`, to find a prefix's holder name.

`name` is the registrant organisation (`src` `rdap`); without one, the first line of the object's description when
it looks like a name, i.e. has no digits, e-mail or web address (`src` `rdap_descr`: APNIC objects without an
organisation carry the holder's name there). `null` when neither gives one; those are asked again after a day. Names
are looked up again after 7 days and dropped when no open finding has needed them for 7 days. Each registry is asked in its own thread, one
request at a time (0.2 s apart), at most 300 requests and 75 s a run, with no more requests after 3 failures; the rest
wait for the next run. The whole step never takes more than 100 s, even if a server stalls. A failed lookup keeps the
cached name. Counts per registry in the manifest: `counts.names` (`wanted`, `looked_up`, `errors`, `named`,
`no_name`, `waiting`, and `stalled` when a server stopped answering).

## loose_roas.json.gz
With a VRP (AS X, prefix P, maxLength M) and M longer than P, ROV accepts any prefix inside P up to length M with
origin X. An attacker who announces such a more-specific with a forged path ending in X (`… attacker X`) gets a ROV
**Valid** route, and the more-specific wins wherever it is accepted (RFC 9319, *The Use of maxLength in the RPKI*).
For each such VRP (AS0 excluded), the addresses of P under a Valid route of X that is at least M long cannot be taken
by a more-specific; the rest is **exposed**.

| Field | Meaning |
|---|---|
| `asn`, `prefix`, `max_length`, `tas`, `cc` | the VRP, the registries it is published under and the AS's country |
| `status` | `exposed` (X announces something in or over P, part of P is exposed) or `unannounced` (X announces nothing in or over P in our feeds: all of P is exposed) |
| `exposed_share` | exposed addresses / addresses of P |
| `exposed_blocks` | exposed space counted in /M blocks (the attacker's best prefix size) |
| `exposed` | the exposed space as the fewest prefixes, first 8 |
| `aspa` | whether X has an ASPA. With one, the forged path `… attacker X` is ASPA Invalid wherever ASPA is checked, since the attacker is not X's provider: ASPA closes the hole that the loose ROA opens |

`counts.vrps_by_status` also counts `tight` VRPs (maxLength longer than the prefix, but every address is under an
announced /M: nothing exposed) and `exact` ones (maxLength = prefix length); `exact_unannounced` are exact VRPs for
space X does not announce, which a forged origin can still claim, but only at the same length, where the real and the
forged route compete. Fix for a loose ROA: list exactly the prefixes announced (no maxLength), or announce the whole
range at length M; and publish an ASPA.

## rov_alerts.json
Plain JSON, times in IST. Each run compares this hour's results with the previous run's `rov_routes.tsv.gz` and
`rov_alerts.json` (`pipeline/rov/alerts.py`). Findings, keyed by kind, prefix and origin:

| `kind` | When | `asns` (who it concerns) |
|---|---|---|
| `invalid` | the route is ROV Invalid (`reason` `asn` / `length`) | the origin, and the AS of every covering VRP (not AS0): the origin's route is being dropped, or someone else is announcing the VRP holder's space |
| `lost` | the route was Valid in the previous run and is now NotFound: its ROA disappeared or expired | the origin |
| `forged` | a **new** route, Valid only by maxLength, received from the origin by an AS that is not a known neighbour of it (no CAIDA relationship, not in its ASPA, not seen next to it on any of its other routes): the shape of a forged-origin sub-prefix hijack under a loose ROA | the origin (whose ROA it is) |

- **Opens** after it holds in 2 runs in a row; **clears** after a clear reason holds in 2 runs in a row: `withdrawn`,
  `now_valid`, `now_notfound` (invalid); `valid_again`, `now_invalid` (lost); `not_max_length`, `upstream_known`
  (forged). One event when it opens, one when it clears.
- A run whose feed list changed opens nothing and only clears for RPKI-caused reasons. A run where a trust anchor
  lost more than 1% of its VRPs since the previous run (`run.rpki_unstable`, e.g. a repository could not be fetched)
  opens no `invalid` / `lost` findings and makes no RPKI-caused clears.
- At most 100 opens and 100 clears per run; the rest wait (`run.unusual`). A rerun on the same routing and RPKI data
  changes nothing. The first run loads the Invalid routes of that hour as open, without events (`seeded_at`).
- If the latest release has a `rov_alerts.json` but the run can't download it, the run fails instead of starting over.

| Field | Meaning |
|---|---|
| `open` | findings open now: `kind`, `prefix`, `origin`, `asns`, `feeds`, `rir`, `cc`, `since`, plus per kind `reason`, `vrps`, `as0`, `feed_names`, `upstreams`, `same_holder`, `roa_holder`, `holder_check` (invalid); `vrps`, `upstreams`, `unknown_upstreams`, `feed_names`, `aspa` (forged) |
| `events` | newest first, last 14 days: the finding's fields plus `id`, `type` (`opened` / `cleared`), `at` (run time), `as_of` (routing data), `feeds_total`, and `reason` and `since` when cleared. `id` = `<kind>\|<prefix>\|<origin>\|<type>\|<YYYYMMDDHHMM of as_of>` |
| `pending` | counters of findings on their way to opening or clearing (internal state) |
| `run`, `counts` | this run's `opened`, `cleared`, `waiting`, `feeds_changed`, `rpki_unstable`, `failed_repositories`, `unusual`; totals `open`, `open_by_kind`, `open_asns`, `events` |
| `rules`, `feeds`, `vrps_by_ta`, `run_key`, `seeded_at` | the thresholds used, and the state the next run compares with |

**`rov_notify.json`** is a small copy for the alerts Worker (its free plan allows little CPU per run):
`schema_version`, `generated_at`, `as_of`, `run_key`, `feeds_total`, `seeded_at`, the `events` of the last 3 days, and
`open_by_asn`: `{"<asn>": {counts: {kind: n}, items: [first 3 open findings: kind, prefix, origin, reason,
holder_check, feeds, since, vrps (first 2)]}}` for every AS in an open finding's `asns`.

Nothing about subscribers is stored in this project.

## Caveats
- **Many feeds drop Invalid routes.** Networks that do ROV filter Invalid routes, so they reach us only through
  feeds that don't. Seeing an Invalid route is firm evidence that it is announced; not seeing one proves nothing.
  `counts.invalid_by_feed` shows which feeds carry them.
- **"Not announced" means not seen in our feeds.** A route kept regional or at an IXP can be missed, so a prefix
  listed as exposed may be announced somewhere we cannot see.
- **`forged` is a heuristic.** A network that starts announcing a new more-specific through a new provider looks the
  same until CAIDA's monthly file or an ASPA lists that provider. The alert says "possible", and names the upstream.
- **Validator view.** The VRPs are one rpki-client run's view; a publication point that our validator could not reach
  removes its VRPs for that hour (the 2-run rule and the trust anchor check above keep that from raising alerts).
- An entry here describes data, not intent.

## How a run works (hourly, `:20` IST)
The aspa-scheduler Worker starts `rov.yml` at `:20` IST together with aspa-validation (after ris-routing-data at `:50`
and rpki-aspa-data at `:00`); the workflow's own GitHub cron (`50 * * * *` UTC) is a backup. It runs the tests, fetches the
inputs (`python -m pipeline.rov.fetch`), downloads the previous `rov_routes.tsv.gz`, `rov_alerts.json`, `holders_rex.json` and `holder_names.json`, computes the
results (`python -m pipeline.rov.run`), publishes the releases and commits `latest/manifest.json`.

## Running locally
Python 3.11+, standard library only.
```
python -m pipeline.rov.fetch --inputs inputs --caida-cache caida
python -m pipeline.rov.run --inputs inputs --previous prev --out dist --latest latest
python -m unittest discover -s tests -t .
```
