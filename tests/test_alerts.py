import unittest

from pipeline.rov import alerts as al

FEEDS = [f"f{i}" for i in range(10)]
VRPS = {"apnic": 1000, "ripencc": 2000}


def snap(hour, feeds=FEEDS, rpki="R", vrps=VRPS):
    t = f"2026-12-05T{hour:02d}:20:00+05:30"
    return {"now": t, "as_of": f"2026-12-05T{hour:02d}:00:00+05:30", "run_key": f"{hour}|{rpki}", "feeds": feeds,
            "vrps_by_ta": vrps, "failed_repositories": 0}


def inv(prefix="192.0.2.0/24", origin=64500, feeds=3):
    return {"kind": "invalid", "prefix": prefix, "origin": origin, "asns": [origin, 64501], "reason": "asn",
            "feeds": feeds}


def lost(prefix="198.51.100.0/24", origin=64502):
    return {"kind": "lost", "prefix": prefix, "origin": origin, "asns": [origin], "feeds": 9}


def world(*findings, gone=None):
    """candidates + a check() that clears everything not in findings with `gone` (default withdrawn)."""
    cand = {al.key(f["kind"], f["prefix"], f["origin"]): f for f in findings}
    return cand, (lambda k: None if k in cand else (gone or "withdrawn"))


def run(steps, prev=None):
    docs = []
    for s, (cand, check) in steps:
        prev = al.build(s, prev, cand, check)
        docs.append(prev)
    return docs


class TestAlerts(unittest.TestCase):
    def test_seed_is_quiet(self):
        d = run([(snap(1), world(inv()))])[0]
        self.assertEqual(d["counts"]["open"], 1)
        self.assertEqual(d["events"], [])
        self.assertTrue(d["open"][0]["seeded"])

    def test_opens_after_two_runs_and_clears_after_two(self):
        docs = run([(snap(1), world()), (snap(2), world(inv())), (snap(3), world(inv())),
                    (snap(4), world(gone="now_valid")), (snap(5), world(gone="now_valid"))])
        self.assertEqual(docs[1]["pending"], {"invalid|192.0.2.0/24|64500": 1})
        self.assertEqual(docs[2]["run"]["opened"], 1)
        ev = docs[2]["events"][0]
        self.assertEqual((ev["type"], ev["kind"], ev["asns"]), ("opened", "invalid", [64500, 64501]))
        self.assertEqual(ev["id"], "invalid|192.0.2.0/24|64500|opened|202612050300")
        self.assertEqual(docs[3]["counts"]["open"], 1)
        self.assertEqual(docs[4]["run"]["cleared"], 1)
        self.assertEqual(docs[4]["events"][0]["reason"], "now_valid")
        self.assertEqual(docs[4]["counts"]["open"], 0)

    def test_blip_resets(self):
        docs = run([(snap(1), world()), (snap(2), world(inv())), (snap(3), world()), (snap(4), world(inv()))])
        self.assertEqual(docs[3]["counts"]["open"], 0)
        self.assertEqual(docs[3]["pending"], {"invalid|192.0.2.0/24|64500": 1})

    def test_rerun_same_data(self):
        d1 = run([(snap(1), world())])[0]
        d2 = al.build(snap(1), d1, *world(inv()))
        self.assertIs(d2, d1)

    def test_feeds_changed_holds(self):
        f2 = FEEDS + ["new"]
        docs = run([(snap(1), world()), (snap(2), world(inv())), (snap(3, feeds=f2), world(inv()))])
        self.assertEqual(docs[2]["counts"]["open"], 0)
        self.assertTrue(docs[2]["run"]["feeds_changed"])
        self.assertEqual(docs[2]["pending"], {"invalid|192.0.2.0/24|64500": 1})

    def test_rpki_unstable_blocks_rpki_kinds_and_rpki_clears(self):
        low = {"apnic": 900, "ripencc": 2000}
        docs = run([(snap(1), world(lost())), (snap(2), world(gone="now_notfound")),
                    (snap(3, vrps=low), world(inv(), gone="now_notfound")),
                    (snap(4, vrps=low), world(inv(), gone="now_notfound"))])
        self.assertEqual(docs[2]["run"]["rpki_unstable"], ["apnic"])
        self.assertEqual(docs[2]["counts"]["open"], 1)          # the seeded lost finding is held open
        self.assertEqual(docs[2]["pending"], {"lost|198.51.100.0/24|64502": 1})
        self.assertEqual(docs[3]["run"]["rpki_unstable"], [])   # compared with the previous (already low) run
        self.assertEqual(docs[3]["run"]["cleared"], 1)

    def test_routing_clear_allowed_when_rpki_unstable(self):
        low = {"apnic": 900, "ripencc": 2000}
        docs = run([(snap(1), world(inv())), (snap(2), world()), (snap(3, vrps=low), world())])
        self.assertEqual(docs[2]["run"]["cleared"], 1)
        self.assertEqual(docs[2]["events"][0]["reason"], "withdrawn")

    def test_cap(self):
        many = [inv(prefix=f"10.{i // 256}.{i % 256}.0/24") for i in range(al.MAX_EVENTS + 5)]
        docs = run([(snap(1), world()), (snap(2), world(*many)), (snap(3), world(*many)), (snap(4), world(*many))])
        self.assertEqual(docs[2]["run"]["opened"], al.MAX_EVENTS)
        self.assertTrue(docs[2]["run"]["unusual"])
        self.assertEqual(docs[3]["run"]["opened"], 5)

    def test_open_details_refresh(self):
        docs = run([(snap(1), world()), (snap(2), world(inv())), (snap(3), world(inv())), (snap(4), world(inv(feeds=7)))])
        self.assertEqual(docs[3]["open"][0]["feeds"], 7)
        self.assertEqual(docs[3]["open"][0]["since"], docs[2]["generated_at"])


if __name__ == "__main__":
    unittest.main()
