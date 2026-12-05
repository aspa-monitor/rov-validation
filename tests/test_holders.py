"""Holder IDs from the NRO stats and the labels of a ROV Invalid route."""
import tempfile
import unittest
from pathlib import Path

from pipeline.rov.holders import Holders, classify, rex_resolve

STATS = """2|nro|20261205|9|19821213|20261204|+0000
apnic|JP|asn|64500|2|20200101|allocated|ORG1|e-stats
apnic|JP|asn|64510|1|20200101|allocated|ORG2|e-stats
apnic|JP|asn|64520|1|20200101|allocated|A91A7381|e-stats
apnic|JP|ipv4|192.0.2.0|256|20200101|allocated|ORG1|e-stats
apnic|JP|ipv4|198.51.100.0|128|20200101|allocated|ORG1|e-stats
apnic|JP|ipv4|198.51.100.128|128|20200101|allocated|ORG2|e-stats
apnic|JP|ipv4|203.0.113.0|256|20200101|allocated|A91A7381|e-stats
apnic|JP|ipv6|2001:db8::|32|20200101|allocated|ORG2|e-stats
ripencc|NL|asn|64530|1|20200101|allocated|ORG1|e-stats
ripencc|NL|asn|64531|1|20200101|allocated|ORG9|e-stats
ripencc|NL|ipv4|192.0.3.0|256|20200101|allocated|ORG1|e-stats
lacnic|BR|asn|64540|1|20200101|allocated|ORG1|e-stats
apnic|JP|ipv4|100.64.0.0|256|20200101|available||e-stats
"""


class TestHolders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "stats"
            p.write_text(STATS)
            cls.h = Holders.read(p)

    def test_lookup(self):
        h = self.h
        self.assertEqual((h.of_asn(64500), h.of_asn(64501), h.of_asn(64510)), ("apnic:ORG1", "apnic:ORG1", "apnic:ORG2"))
        self.assertIsNone(h.of_asn(64520))          # NIR pool
        self.assertEqual(h.of_asn(64530), "ripencc:ORG1")   # same raw ID, another registry: another holder
        self.assertIsNone(h.of_asn(64599))          # not delegated
        self.assertEqual(h.of_prefix("192.0.2.128/25"), "apnic:ORG1")
        self.assertEqual(h.of_prefix("2001:db8:1::/48"), "apnic:ORG2")
        self.assertIsNone(h.of_prefix("198.51.100.0/24"))   # spans two holders
        self.assertEqual(h.of_prefix("198.51.100.0/25"), "apnic:ORG1")
        self.assertIsNone(h.of_prefix("192.0.2.0/23"))      # spans two registries
        self.assertIsNone(h.same_asns(64500, 64530))        # different registries: unknown, never "different"
        self.assertIsNone(h.same_asns(64530, 64540))
        self.assertTrue(h.same_asns(64500, 64501))
        self.assertFalse(h.same_asns(64530, 64531))
        self.assertIsNone(h.of_prefix("192.0.2.0/22"))      # runs past the delegations
        self.assertIsNone(h.of_prefix("203.0.113.0/24"))    # NIR pool
        self.assertIsNone(h.of_prefix("100.64.0.0/24"))     # not delegated

    def test_classify(self):
        h = self.h
        c = lambda p, o, r, v: classify(h, p, o, r, v)["holder_check"]
        self.assertEqual(c("192.0.2.0/24", 64500, "length", [64500]), "length")
        self.assertEqual(c("192.0.2.0/24", 64501, "asn", [64500]), "sibling_as")
        self.assertEqual(c("192.0.2.0/24", 64501, "asn", [64510]), "same_holder")      # ROA names ORG2's AS
        self.assertEqual(c("192.0.2.0/24", 64501, "asn", [0]), "same_holder")          # AS0 ROA
        self.assertEqual(c("192.0.2.0/24", 64510, "asn", [64500]), "different_holder")
        self.assertEqual(c("192.0.2.0/24", 64530, "asn", [64500]), "unknown")         # RIPE AS, APNIC prefix
        self.assertEqual(c("192.0.3.0/24", 64530, "asn", [64531]), "same_holder")      # all within RIPE
        self.assertEqual(c("192.0.3.0/24", 64531, "asn", [64530]), "different_holder")
        self.assertEqual(c("192.0.3.0/24", 64531, "asn", [64500]), "different_holder")  # ROA AS in APNIC: roa unknown
        self.assertEqual(c("203.0.113.0/24", 64510, "asn", [64500]), "unknown")
        full = classify(h, "192.0.2.0/24", 64510, "asn", [64500])
        self.assertEqual(full, {"same_holder": False, "roa_holder": False, "holder_check": "different_holder"})


    def test_rex(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "stats"
            p.write_text(STATS + "apnic|JP|asn|64521|1|20200101|allocated|A91A7381|e-stats\n"
                                 "apnic|ID|asn|64522|1|20200101|allocated|A9186214|e-stats\n")
            h = Holders.read(p)
        answers = {64520: {"opaqueId": "ORG1", "registry": "apnic", "nir": "jpnic", "holderName": "Org One",
                           "asns": ["AS64500-AS64501", "AS64520"]},
                   64522: {"opaqueId": "A9186214", "registry": "apnic", "nir": "idnic", "holderName": "x",
                           "asns": ["AS64522"]}}
        calls = []

        def get(a):
            calls.append(a)
            if a not in answers:
                raise OSError("down")
            return answers[a]

        now = "2026-12-05T18:00:00+05:30"
        # 64500 is not in a pool (never looked up); 64521's lookup fails; 64522 stays pooled (IDNIC)
        doc, st = rex_resolve(h, [64500, 64520, 64521, 64522], {}, now, get=get, pause=0)
        self.assertEqual(sorted(calls), [64520, 64521, 64522])
        self.assertEqual(st, {"wanted": 3, "looked_up": 3, "errors": 1, "resolved": 1, "still_pooled": 1,
                              "waiting": 0})
        self.assertEqual(h.of_asn(64520), "apnic:ORG1")
        self.assertIsNone(h.of_asn(64522))
        self.assertEqual(classify(h, "192.0.2.0/24", 64520, "asn", [64510])["holder_check"], "same_holder")
        self.assertEqual(doc["asns"]["64520"]["name"], "Org One")

        # next hour: the cache answers, no lookups; a day later 64520 is looked up again, and REx is down
        h2 = Holders(); h2.asn, h2._ranges, h2._starts = h.asn, h._ranges, h._starts
        calls.clear()
        rex_resolve(h2, [64520], doc, "2026-12-05T19:00:00+05:30", get=get, pause=0)
        self.assertEqual((calls, h2.of_asn(64520)), ([], "apnic:ORG1"))
        answers.pop(64520)
        doc2, st = rex_resolve(h2, [64520], doc, "2026-12-06T19:00:00+05:30", get=get, pause=0)
        self.assertEqual((calls, st["errors"], h2.of_asn(64520)), ([64520], 1, "apnic:ORG1"))   # the old answer is kept
        # not needed for 7 days: dropped
        doc3, _ = rex_resolve(h2, [], doc2, "2026-12-14T19:00:00+05:30", get=get, pause=0)
        self.assertEqual(doc3["asns"], {})


if __name__ == "__main__":
    unittest.main()
