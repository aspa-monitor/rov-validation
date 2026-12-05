"""Holder IDs from the NRO stats and the labels of a ROV Invalid route."""
import tempfile
import unittest
from pathlib import Path

from pipeline.rov.holders import Holders, classify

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
        self.assertEqual((h.of_asn(64500), h.of_asn(64501), h.of_asn(64510)), ("ORG1", "ORG1", "ORG2"))
        self.assertIsNone(h.of_asn(64520))          # NIR pool
        self.assertIsNone(h.of_asn(64530))          # registry not covered
        self.assertEqual(h.of_prefix("192.0.2.128/25"), "ORG1")
        self.assertEqual(h.of_prefix("2001:db8:1::/48"), "ORG2")
        self.assertIsNone(h.of_prefix("198.51.100.0/24"))   # spans two holders
        self.assertEqual(h.of_prefix("198.51.100.0/25"), "ORG1")
        self.assertIsNone(h.of_prefix("192.0.2.0/23"))      # runs past the delegation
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
        self.assertEqual(c("192.0.2.0/24", 64530, "asn", [64500]), "unknown")
        self.assertEqual(c("203.0.113.0/24", 64510, "asn", [64500]), "unknown")
        full = classify(h, "192.0.2.0/24", 64510, "asn", [64500])
        self.assertEqual(full, {"same_holder": False, "roa_holder": False, "holder_check": "different_holder"})


if __name__ == "__main__":
    unittest.main()
