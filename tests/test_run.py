"""End-to-end: three hourly runs of pipeline.rov.run on small synthetic inputs."""
import bz2
import gzip
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FEEDS = ["rrc00_AS1", "rrc00_AS2"]

# AS64500 holds 192.0.0.0/22 maxLength 24 and announces only the /22 (loose).
# AS64501 holds 198.51.100.0/24 exactly. AS64502's ROA disappears in hour 2 ("lost").
VRPS = [("64500", "192.0.0.0/22", 24), ("64501", "198.51.100.0/24", 24), ("64502", "203.0.113.0/24", 24)]
# padding, so that losing one VRP is a normal change and not a trust anchor outage (alerts.RPKI_DROP)
PAD = [("65000", f"100.{i}.0.0/16", 16) for i in range(200)]


def gz(path, header, rows):
    with gzip.open(path, "wt") as f:
        f.write("\t".join(header) + "\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")


def make_inputs(d: Path, hour: int, routes: list[tuple[str, str]], vrps=VRPS):
    """routes: (prefix, path) for every feed."""
    d.mkdir(parents=True, exist_ok=True)
    sources = []
    for name in FEEDS:
        paths = sorted({p for _, p in routes})
        pid = {p: i for i, p in enumerate(paths)}
        gz(d / f"{name}_paths.tsv.gz", ["path_id", "path", "flags"], [[pid[p], p, ""] for p in paths])
        gz(d / f"{name}_routes.tsv.gz", ["afi", "prefix", "path_id", "origin_asn"],
           [[4, pfx, pid[p], p.split()[-1]] for pfx, p in routes])
        sources.append({"name": name, "files": {"paths": {"asset": f"{name}_paths.tsv.gz"},
                                                "routes": {"asset": f"{name}_routes.tsv.gz"}}})
    as_of = f"2026-12-05T{hour:02d}:00:00+05:30"
    (d / "ris-manifest.json").write_text(json.dumps({"schema_version": 1, "as_of": as_of, "sources": sources}))
    (d / "rpki-manifest.json").write_text(json.dumps({"schema_version": 1, "as_of": as_of}))
    (d / "rpki-meta.json").write_text(json.dumps({"failed_repositories": []}))
    (d / "aspas.json").write_text(json.dumps({"schema_version": 1, "aspas": [
        {"customer_asn": 64501, "providers": [3356]}]}))
    gz(d / "vrps.tsv.gz", ["asn", "prefix", "max_length", "ta", "expires"],
       [[a, p, m, "apnic", 0] for a, p, m in vrps + PAD])
    with bz2.open(d / "20261101.as-rel2.txt.bz2", "wt") as f:
        f.write("# test\n3356|64500|-1|bgp\n3356|64501|-1|bgp\n3356|64502|-1|bgp\n")
    (d / "nro-delegated-stats").write_text("2|nro|20261205|3|19821213|20261204|+0000\n"
                                           "apnic|IN|asn|64500|1|20200101|assigned|H0|e-stats\n"
                                           "apnic|IN|asn|64501|1|20200101|assigned|H1|e-stats\n"
                                           "apnic|IN|asn|64502|1|20200101|assigned|H2|e-stats\n"
                                           "apnic|IN|asn|64999|1|20200101|assigned|H1|e-stats\n"
                                           "apnic|IN|ipv4|198.51.100.0|256|20200101|assigned|H1|e-stats\n")


BASE = [("192.0.0.0/22", "3356 64500"), ("198.51.100.0/24", "3356 64501"), ("203.0.113.0/24", "3356 64502"),
        ("198.51.100.0/25", "174 64999"), ("10.0.0.0/8", "3356 64503")]
HIJACK = [("192.0.2.0/24", "174 6666 64500")]   # forged origin under the loose ROA, via unknown AS6666


class TestRun(unittest.TestCase):
    def test_three_hours(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            plan = [(1, BASE, VRPS), (2, BASE + HIJACK, VRPS[:2]), (3, BASE + HIJACK, VRPS[:2])]
            # hour 1 seeds; hour 2: AS64502's ROA is gone and a forged /24 appears; hour 3: both open
            manifests = []
            for hour, routes, vrps in plan:
                inputs = t / f"in{hour}"
                make_inputs(inputs, hour, routes, vrps)
                out = t / f"out{hour}"
                prev = t / f"out{hour - 1}"
                prev.mkdir(exist_ok=True)
                subprocess.run([sys.executable, "-m", "pipeline.rov.run", "--inputs", str(inputs), "--previous",
                                str(prev), "--out", str(out), "--latest", str(t / "latest"), "--no-rex", "--no-names"],
                               cwd=ROOT, check=True, capture_output=True, text=True)
                manifests.append(json.loads((out / "manifest.json").read_text()))
            m1, m2, m3 = manifests
            self.assertEqual(m1["counts"]["routes_by_state"], {"invalid": 1, "notfound": 1, "valid": 3})
            self.assertEqual(m1["counts"]["invalid_by_reason"], {"asn": 1})
            # AS64999 announces 198.51.100.0/25 against AS64501's ROA; both ASes have the holder of the prefix
            self.assertEqual(m1["counts"]["invalid_by_holder_check"], {"sibling_as": 1})
            with gzip.open(t / "out1" / "rov_invalids.json.gz", "rt") as f:
                inv = json.load(f)["invalid_routes"][0]
            self.assertEqual((inv["same_holder"], inv["roa_holder"], inv["holder_check"]), (True, True, "sibling_as"))
            self.assertEqual(m1["counts"]["alerts"]["open_by_kind"], {"invalid": 1})   # seeded

            with gzip.open(t / "out1" / "rov_routes.tsv.gz", "rt") as f:
                lines = f.read().splitlines()
            self.assertEqual(lines[0], "prefix\torigin_asn\tstate\tdetail\tfeeds")
            self.assertIn("198.51.100.0/25\t64999\tinvalid\tasn\t2", lines)

            with gzip.open(t / "out1" / "loose_roas.json.gz", "rt") as f:
                lo = json.load(f)
            self.assertEqual([(e["asn"], e["status"], e["exposed_blocks"]) for e in lo["loose_roas"]],
                             [(64500, "exposed", 4)])
            self.assertEqual(lo["loose_roas"][0]["cc"], "IN")

            self.assertEqual(m2["counts"]["alerts"]["opened"], 0)
            a3 = json.loads((t / "out3" / "rov_alerts.json").read_text())
            opened = sorted((e["kind"], e["prefix"]) for e in a3["events"] if e["type"] == "opened")
            self.assertEqual(opened, [("forged", "192.0.2.0/24"), ("lost", "203.0.113.0/24")])
            forged = next(e for e in a3["events"] if e["kind"] == "forged")
            self.assertEqual((forged["unknown_upstreams"], forged["asns"], forged["vrps"]),
                             ([6666], [64500], [[64500, "192.0.0.0/22", 24]]))

            n3 = json.loads((t / "out3" / "rov_notify.json").read_text())
            self.assertEqual(n3["run_key"], a3["run_key"])
            self.assertEqual(len(n3["events"]), 2)
            self.assertEqual(n3["open_by_asn"]["64500"]["counts"], {"forged": 1})
            self.assertEqual(n3["open_by_asn"]["64501"]["counts"], {"invalid": 1})   # VRP holder of the /25
            self.assertEqual(n3["open_by_asn"]["64999"]["items"][0]["prefix"], "198.51.100.0/25")
            self.assertEqual(n3["open_by_asn"]["64999"]["items"][0]["holder_check"], "sibling_as")
            open_inv = next(r for r in a3["open"] if r["kind"] == "invalid")
            self.assertEqual(open_inv["holder_check"], "sibling_as")
            self.assertIn("rov_notify", m3["files"])
            self.assertIn("holders_rex", m3["files"])
            self.assertIn("holder_names", m3["files"])
            self.assertEqual(m3["counts"]["rex"]["wanted"], 0)

            with gzip.open(t / "out3" / "loose_roas.json.gz", "rt") as f:
                lo = json.load(f)
            self.assertEqual(lo["loose_roas"][0]["exposed_blocks"], 3)   # the hijacked /24 now "covers" its block


if __name__ == "__main__":
    unittest.main()
