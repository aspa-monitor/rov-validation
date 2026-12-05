import gzip
import tempfile
import unittest
from pathlib import Path

from pipeline.rov import loose
from pipeline.rov.prefixes import cidrs, contains, parse
from pipeline.rov.validate import Routes, Vrp, VrpIndex, state


def vrp(asn, prefix, ml, ta="apnic"):
    afi, net, plen = parse(prefix)
    return Vrp((asn, afi, net, plen, ml, prefix, (ta,)))


def write_tsv(path: Path, header: list[str], rows: list[list]) -> Path:
    with gzip.open(path, "wt") as f:
        f.write("\t".join(header) + "\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    return path


class TestPrefixes(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse("192.0.2.77/24"), (4, (192 << 24) | (2 << 8), 24))
        self.assertEqual(parse("2001:db8::1/32")[2], 32)
        self.assertEqual(parse("2001:db8::1/32")[1], 0x20010DB8 << 96)

    def test_contains(self):
        self.assertTrue(contains(parse("10.0.0.0/8"), parse("10.1.0.0/16")))
        self.assertFalse(contains(parse("10.1.0.0/16"), parse("10.0.0.0/8")))
        self.assertFalse(contains(parse("10.0.0.0/8"), parse("2001:db8::/32")))

    def test_cidrs(self):
        _, s, _ = parse("192.0.2.0/24")
        self.assertEqual(cidrs(4, s, s + 256), ["192.0.2.0/24"])
        self.assertEqual(cidrs(4, s + 64, s + 256), ["192.0.2.64/26", "192.0.2.128/25"])
        self.assertEqual(cidrs(4, s, s + 3), ["192.0.2.0/31", "192.0.2.2/32"])
        self.assertEqual(cidrs(4, s + 64, s + 256, limit=1), ["192.0.2.64/26"])
        self.assertEqual(cidrs(4, 0, 1 << 32), ["0.0.0.0/0"])


class TestState(unittest.TestCase):
    idx = VrpIndex([vrp(64500, "192.0.2.0/22", 24), vrp(64501, "198.51.100.0/24", 24), vrp(0, "203.0.113.0/24", 32),
                    vrp(64502, "2001:db8::/32", 48)])

    def st(self, prefix, origin):
        afi, net, plen = parse(prefix)
        return state(self.idx.covering(afi, net, plen), origin, plen)

    def test_rfc6811(self):
        self.assertEqual(self.st("192.0.0.0/22", 64500), ("valid", None))
        self.assertEqual(self.st("192.0.2.0/24", 64500), ("valid", "max_length"))
        self.assertEqual(self.st("192.0.3.0/25", 64500), ("invalid", "length"))
        self.assertEqual(self.st("192.0.2.0/24", 64999), ("invalid", "asn"))
        self.assertEqual(self.st("198.51.100.0/24", 64501), ("valid", None))
        self.assertEqual(self.st("198.51.0.0/16", 64501), ("notfound", None))   # VRP is inside, not covering
        self.assertEqual(self.st("203.0.113.0/24", 0), ("invalid", "asn"))      # AS0 never validates
        self.assertEqual(self.st("203.0.113.0/24", 64500), ("invalid", "asn"))
        self.assertEqual(self.st("2001:db8:1::/48", 64502), ("valid", "max_length"))
        self.assertEqual(self.st("2001:db8:1::/49", 64502), ("invalid", "length"))

    def test_read_merges_tas(self):
        with tempfile.TemporaryDirectory() as d:
            p = write_tsv(Path(d) / "v.tsv.gz", ["asn", "prefix", "max_length", "ta", "expires"],
                          [["AS64500", "192.0.2.0/24", 24, "ripe", 1], [64500, "192.0.2.0/24", 24, "apnic", 1]])
            idx = VrpIndex.read(p)
        self.assertEqual(len(idx.vrps), 1)
        self.assertEqual(idx.vrps[0].tas, ("apnic", "ripencc"))
        self.assertEqual(idx.counts_by_ta(), {"apnic": 1, "ripencc": 1})


class TestRoutes(unittest.TestCase):
    def test_feeds_upstreams_and_marked(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            paths = write_tsv(d / "p.tsv.gz", ["path_id", "path", "flags"],
                              [[1, "3356 174 64500", ""], [2, "3356 666 64500", ""], [3, "64500", ""]])
            routes = write_tsv(d / "r.tsv.gz", ["afi", "prefix", "path_id", "origin_asn"],
                               [[4, "192.0.0.0/22", 1, 64500], [4, "192.0.2.0/24", 2, 64500],
                                [4, "192.0.1.0/24", 3, 64500], [4, "10.0.0.0/8", 1, ""]])
            r = Routes()
            r.add_feed(0, paths, routes, lambda k: 2 if k[0] == "192.0.2.0/24" else 0)
            r.add_feed(3, paths, routes, lambda k: 0)
        self.assertEqual(r.mask[("192.0.0.0/22", 64500)], 0b1001)
        self.assertEqual(r.ups[("192.0.2.0/24", 64500)], {666})
        self.assertEqual(r.origin_ups[64500], {174})   # 666 only on the marked route
        self.assertEqual(r.no_origin, 2)


class TestLoose(unittest.TestCase):
    def run_loose(self, vrps, routes):
        states = {(p, o): s for p, o, s in routes}
        by_origin = loose.origin_routes(states, {v.asn for v in vrps})
        return loose.analyse(vrps, by_origin, {64501}, {64500: ("apnic", "IN")})

    def test_exposed(self):
        e, c = self.run_loose([vrp(64500, "192.0.0.0/22", 24)],
                              [("192.0.0.0/22", 64500, ("valid", None)), ("192.0.1.0/24", 64500, ("valid", "max_length"))])
        self.assertEqual(len(e), 1)
        self.assertEqual(e[0]["status"], "exposed")
        self.assertEqual(e[0]["exposed_blocks"], 3)
        self.assertEqual(e[0]["exposed_share"], 0.75)
        self.assertEqual(e[0]["exposed"], ["192.0.0.0/24", "192.0.2.0/23"])
        self.assertEqual((e[0]["cc"], e[0]["aspa"]), ("IN", False))

    def test_tight_unannounced_exact(self):
        all24 = [(f"192.0.{i}.0/24", 64500, ("valid", "max_length")) for i in range(4)]
        e, c = self.run_loose([vrp(64500, "192.0.0.0/22", 24), vrp(64501, "198.51.100.0/23", 24),
                               vrp(64500, "203.0.113.0/24", 24), vrp(0, "10.0.0.0/8", 32)], all24)
        self.assertEqual(c["vrps_by_status"], {"exact": 1, "tight": 1, "unannounced": 1})
        self.assertEqual(c["exact_unannounced"], 1)
        self.assertEqual([(x["asn"], x["status"], x["exposed_blocks"], x["aspa"]) for x in e],
                         [(64501, "unannounced", 2, True)])

    def test_invalid_or_short_routes_do_not_cover(self):
        e, _ = self.run_loose([vrp(64500, "192.0.0.0/23", 24)],
                              [("192.0.0.0/24", 64500, ("invalid", "asn")), ("192.0.1.0/25", 64500, ("valid", None)),
                               ("192.0.0.0/23", 64500, ("valid", None))])
        self.assertEqual(e[0]["exposed_share"], 0.75)   # only the valid /25 covers (it is >= /24)
        self.assertEqual(e[0]["exposed"], ["192.0.0.0/24", "192.0.1.128/25"])

    def test_covering_route_counts_as_announced(self):
        e, _ = self.run_loose([vrp(64500, "192.0.2.0/24", 26)], [("192.0.0.0/16", 64500, ("valid", None))])
        self.assertEqual(e[0]["status"], "exposed")


if __name__ == "__main__":
    unittest.main()
