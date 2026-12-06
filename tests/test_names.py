"""Holder names of open findings from RDAP: registrant organisations only, cache, budget."""
import tempfile
import threading
import unittest
from pathlib import Path

from pipeline.rov import names
from pipeline.rov.holders import Holders

STATS = """2|nro|20261205|6|19821213|20261204|+0000
apnic|JP|asn|64500|1|20200101|allocated|ORG1|e-stats
apnic|JP|asn|64520|1|20200101|allocated|A91A7381|e-stats
ripencc|NL|asn|64530|1|20200101|allocated|R1|e-stats
apnic|JP|ipv4|192.0.2.0|256|20200101|allocated|ORG1|e-stats
apnic|JP|ipv4|203.0.113.0|256|20200101|allocated|A91A7381|e-stats
ripencc|NL|ipv4|198.51.100.0|384|20200101|allocated|R1|e-stats
"""


def vcard(fn, kind):
    return ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", fn], ["kind", {}, "text", kind]]]


ORG = {"entities": [{"roles": ["administrative"], "vcardArray": vcard("A Person", "individual")},
                    {"roles": ["registrant"], "vcardArray": vcard("Some  Person", "individual")},
                    {"roles": ["registrant"], "vcardArray": vcard("Example  Telecom\nLtd", "org")}]}
PERSON = {"entities": [{"roles": ["registrant"], "vcardArray": vcard("Jane Doe", "individual")},
                       {"roles": ["technical"], "vcardArray": vcard("NOC", "group")}]}
FINDINGS = [{"kind": "invalid", "prefix": "192.0.2.0/24", "origin": 64530, "asns": [64530, 64500],
             "vrps": [[64500, "192.0.2.0/24", 24], [0, "192.0.2.0/23", 24]]},
            {"kind": "forged", "prefix": "198.51.101.0/24", "origin": 64530, "asns": [64530], "upstreams": [64520],
             "vrps": [[64530, "198.51.100.0/22", 24]]},
            {"kind": "lost", "prefix": "203.0.113.0/24", "origin": 64500, "asns": [64500], "vrps": []}]


class TestNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "stats"
            p.write_text(STATS)
            cls.h = Holders.read(p)

    def test_registrant_org_only(self):
        self.assertEqual(names.registrant_org(ORG), "Example Telecom Ltd")
        self.assertIsNone(names.registrant_org(PERSON))       # a person's name is never taken
        self.assertIsNone(names.registrant_org({}))
        descr = lambda *lines: {"remarks": [{"title": "remarks", "description": ["x"]},
                                            {"title": "description", "description": list(lines)}]}
        self.assertEqual(names.name_of(descr("Sify  Limited", "Chennai 600002")), ("Sify Limited", "rdap_descr"))
        self.assertEqual(names.name_of(descr("No.31,Jin-rong Street", "Beijing")), (None, "rdap"))   # an address
        self.assertEqual(names.name_of(descr("noc@example.net")), (None, "rdap"))
        self.assertEqual(names.name_of({**ORG, **descr("Other")}), ("Example Telecom Ltd", "rdap"))  # org first

    def test_person_names_dropped(self):
        person = lambda n: names.looks_like_person(n)
        for n in ("Chengjie Guo", "Junxia Li", "HONG,GUANWAN", "Maria Dolores Sanabria Briones", "PE Brok-X",
                  "IP Odintsov Stepan Vladimirovich", "FOP Danik Vyacheslav Evgenievich", "Netanel Cohen"):
            self.assertTrue(person(n), n)
        for n in ("BIZNET", "Police Bank Ltd", "IP Communications Ltd.", "ACEVILLE PTE.LTD.", "VODAFONE ESPANA S.A.U.",
                  "Reseaux IP Europeens Network Coordination Centre (RIPE NCC)", "GOLD IP L.L.C-FZ",
                  "Shanghai JiYao nettech Co.Ltd", "Fundación Centro Nacional de Innovación Tecnológica (CENIT)",
                  "Massachusetts Institute of Technology", "Fiber@Home Global Limited"):
            self.assertFalse(person(n), n)
        # an "organisation" registrant that is a person: no name, also for a name cached before the check
        reg = {"entities": [{"roles": ["registrant"], "vcardArray": vcard("Chengjie Guo", "org")}]}
        self.assertEqual(names.name_of(reg), (None, "rdap"))
        cache = {"schema_version": 1, "asns": {"64530": {"name": "Junxia Li", "rir": "ripencc", "src": "rdap",
                                                         "checked": "2026-12-05T17:00:00+05:30"}}, "blocks": {}}
        doc, _ = names.resolve(self.h, FINDINGS, cache, "2026-12-05T18:00:00+05:30", get=None)
        self.assertIsNone(doc["asns"]["64530"]["name"])

    def test_block_of(self):
        self.assertEqual(names.block_of(self.h, "192.0.2.128/25"), ("apnic", "192.0.2.0/24"))
        self.assertEqual(names.block_of(self.h, "198.51.101.0/24"), ("ripencc", "198.51.100.0/24"))  # first CIDR
        self.assertIsNone(names.block_of(self.h, "203.0.113.0/24"))   # NIR pool
        self.assertIsNone(names.block_of(self.h, "100.64.0.0/24"))    # not delegated

    def test_resolve(self):
        calls = []

        def get(reg, kind, q):
            calls.append((reg, kind, q))
            if q == "64530":
                raise OSError("down")
            return PERSON if q == "198.51.100.0/24" else ORG

        rex = {"asns": {"64520": {"id": "X1", "name": "Pool Member KK", "checked": "2026-12-05T10:00:00+05:30"}}}
        now = "2026-12-05T18:00:00+05:30"
        doc, st = names.resolve(self.h, FINDINGS, {}, now, rex_doc=rex, get=get, pause=0)
        self.assertEqual(sorted(calls), [("apnic", "autnum", "64500"), ("apnic", "ip", "192.0.2.0/24"),
                                         ("ripencc", "autnum", "64530"), ("ripencc", "ip", "198.51.100.0/24")])
        self.assertEqual(doc["asns"]["64500"]["name"], "Example Telecom Ltd")
        self.assertEqual(doc["asns"]["64520"], {"name": "Pool Member KK", "rir": "apnic", "src": "rex",
                                                "checked": "2026-12-05T10:00:00+05:30", "used": now})
        self.assertNotIn("64530", doc["asns"])                          # failed, nothing cached yet
        self.assertIsNone(doc["blocks"]["198.51.100.0/24"]["name"])     # registrant is a person: no name
        self.assertEqual(doc["prefixes"], {"192.0.2.0/24": "192.0.2.0/24", "198.51.101.0/24": "198.51.100.0/24"})
        self.assertEqual(st["ripencc"], {"wanted": 2, "looked_up": 2, "errors": 1, "named": 0, "no_name": 1,
                                         "waiting": 0})

        # next hour: all cached, nothing asked except the AS that failed
        calls.clear()
        doc2, _ = names.resolve(self.h, FINDINGS, doc, "2026-12-05T19:00:00+05:30", rex_doc=rex, get=get, pause=0)
        self.assertEqual(calls, [("ripencc", "autnum", "64530")])
        # a week later with the RDAP servers down: the old names stay; not needed for a week: dropped
        doc3, st3 = names.resolve(self.h, FINDINGS, doc2, "2026-12-12T19:00:00+05:30", get=lambda *a: 1 / 0, pause=0)
        self.assertEqual(doc3["asns"]["64500"]["name"], "Example Telecom Ltd")
        self.assertEqual(st3["apnic"]["errors"], 3)   # 64500, its block, and pool AS 64520 (no REx data)
        doc4, _ = names.resolve(self.h, [], doc3, "2026-12-19T20:00:00+05:30", get=None)
        self.assertEqual((doc4["asns"], doc4["blocks"], doc4["prefixes"]), ({}, {}, {}))

    def test_budget_and_stall(self):
        release = threading.Event()

        def get(reg, kind, q):
            if reg == "ripencc":
                release.wait(5)        # a server that never answers in time
                return ORG
            return ORG

        old = names.NAMES_GRACE
        names.NAMES_GRACE = 0.3
        try:
            doc, st = names.resolve(self.h, FINDINGS, {}, "2026-12-05T18:00:00+05:30", get=get, pause=0, budget=0.2)
        finally:
            names.NAMES_GRACE = old
            release.set()
        self.assertTrue(st["ripencc"].get("stalled"))
        self.assertEqual(doc["asns"]["64500"]["name"], "Example Telecom Ltd")
        self.assertNotIn("64530", doc["asns"])


if __name__ == "__main__":
    unittest.main()
