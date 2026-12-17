import ipaddress
import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from iocfeed import config, engine
from iocfeed.netutil import IntervalSet, carve, parse_network
from iocfeed.parsers import parse_drop_json, parse_plain, parse_threatfox_csv

H = 3600
T0 = 1_800_000_000.0


class Parsers(unittest.TestCase):
    def test_plain(self):
        txt = "# c\n; c2\n1.2.3.4\n5.6.7.0/24 ; SBL1\n  9.9.9.9  # x\nlixo\n10.0.0.1/8\n2001:db8::1\n"
        got = {str(n) for n in parse_plain(txt)}
        self.assertEqual(got, {"1.2.3.4/32", "5.6.7.0/24", "9.9.9.9/32", "2001:db8::1/128"})

    def test_drop_json(self):
        txt = '{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}\n{"type":"metadata","timestamp":1}\n'
        self.assertEqual({str(n) for n in parse_drop_json(txt)}, {"1.10.16.0/20"})

    def test_threatfox(self):
        txt = textwrap.dedent('''\
            # header
            "2026-12-01 10:00:00", "1", "45.1.1.1:443", "ip:port", "botnet_cc", "x", "", "X", "", "100", "", "", "0", "r"
            "2026-12-01 10:00:00", "2", "45.1.1.2:80", "ip:port", "botnet_cc", "x", "", "X", "", "50", "", "", "0", "r"
            ''')
        self.assertEqual({str(n) for n in parse_threatfox_csv(txt, min_confidence=75)}, {"45.1.1.1/32"})

    def test_parse_network_port_and_v6(self):
        self.assertEqual(str(parse_network("[2001:db8::5]:443")), "2001:db8::5/128")
        self.assertIsNone(parse_network("300.1.1.1"))


class NetUtil(unittest.TestCase):
    def test_interval_and_carve(self):
        s = IntervalSet([ipaddress.ip_network("8.8.8.0/24"), ipaddress.ip_network("10.0.0.0/8")])
        self.assertTrue(s.covers(ipaddress.ip_network("8.8.8.8/32")))
        self.assertEqual(s.overlapping(ipaddress.ip_network("8.8.0.0/16")), [ipaddress.ip_network("8.8.8.0/24")])
        self.assertEqual(s.overlapping(ipaddress.ip_network("9.0.0.0/8")), [])
        parts = carve(ipaddress.ip_network("8.8.0.0/16"), [ipaddress.ip_network("8.8.8.0/24")])
        self.assertEqual(sum(p.num_addresses for p in parts), 65536 - 256)


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.src = self.tmp / "src"
        self.src.mkdir()
        (self.tmp / "allow.txt").write_text("203.0.114.7\n198.51.99.0/24\n")
        self.write(drop=["198.51.0.0/16", "100.64.5.0/24", "6.0.0.0/8"],
                   feodo=["45.1.1.1", "8.8.8.8"],
                   bl=["50.1.1.1", "50.1.1.2", "203.0.114.7", "198.51.7.7"],
                   et=["50.1.1.1", "50.1.1.3"],
                   cins=["50.1.1.1", "50.1.1.2"])
        cfgtxt = textwrap.dedent(f'''
            [general]
            state_dir = "state"
            output_dir = "output"
            [guards]
            max_change_ratio = 0.30
            [sources.drop]
            url = "file://{self.src}/drop.txt"
            tier = "A"
            parser = "plain"
            expire_on_removal = true
            [sources.feodo]
            url = "file://{self.src}/feodo.txt"
            tier = "A"
            parser = "plain"
            expire_on_removal = true
            [sources.bl]
            url = "file://{self.src}/bl.txt"
            tier = "B"
            parser = "plain"
            [sources.et]
            url = "file://{self.src}/et.txt"
            tier = "B"
            parser = "plain"
            [sources.cins]
            url = "file://{self.src}/cins.txt"
            tier = "B"
            parser = "plain"
            [allowlists.local]
            kind = "file"
            location = "allow.txt"
            [allowlists.dns]
            kind = "file"
            location = "dns.txt"
            ''')
        (self.tmp / "dns.txt").write_text("8.8.8.8\n")
        (self.tmp / "config.toml").write_text(cfgtxt)
        self.cfg = config.load(self.tmp / "config.toml")

    def write(self, **lists):
        names = {"drop": "drop.txt", "feodo": "feodo.txt", "bl": "bl.txt", "et": "et.txt", "cins": "cins.txt"}
        for k, v in lists.items():
            (self.src / names[k]).write_text("# teste\n" + "\n".join(v) + "\n")

    def out(self, name="ioc-ip.txt"):
        return (self.cfg.output_dir / name).read_text().split()

    def test_first_run(self):
        rep = engine.run(self.cfg, now=T0)
        self.assertEqual(rep.status, "ok", rep.reasons)
        got = set(self.out())
        self.assertIn("45.1.1.1", got)            # Tier A sozinha
        self.assertNotIn("8.8.8.8", got)          # allowlist DNS
        self.assertNotIn("100.64.5.0/24", got)    # CGNAT especial
        self.assertNotIn("6.0.0.0/8", got)        # demasiado largo -> revisão
        self.assertTrue(any("6.0.0.0/8" in r for r in rep.held_for_review))
        self.assertIn("50.1.1.1", got)            # 3 fontes B = 120
        self.assertNotIn("50.1.1.2", got)         # 2 fontes B = 80, sem persistência
        self.assertNotIn("50.1.1.3", got)
        self.assertNotIn("203.0.114.7", got)      # allowlist local
        self.assertNotIn("198.51.0.0/16", got)    # recortado por 198.51.99.0/24
        self.assertIn("198.51.0.0/18", got)
        self.assertNotIn("198.51.7.7", got)       # IP dentro de CIDR publicado
        meta = json.loads((self.cfg.output_dir / "metadata.json").read_text())
        self.assertEqual(meta["entries"], len(got))

    def test_persistence_bonus_and_decay(self):
        engine.run(self.cfg, now=T0)
        rep = engine.run(self.cfg, now=T0 + 25 * H, force=True)
        self.assertIn("50.1.1.2", self.out())     # 80 + 20 de persistência = 100
        # Fontes B deixam de listar 50.1.1.1: fica por histerese e depois sai por decaimento
        self.write(bl=["50.1.1.2"], et=["50.1.1.3"], cins=["50.1.1.2"])
        engine.run(self.cfg, now=T0 + 26 * H, force=True)
        self.assertIn("50.1.1.1", self.out())
        engine.run(self.cfg, now=T0 + 26 * H + 4 * 86400, force=True)
        self.assertNotIn("50.1.1.1", self.out())
        self.assertEqual(rep.status, "ok")

    def test_drop_removal_is_immediate(self):
        engine.run(self.cfg, now=T0)
        self.write(feodo=["8.8.8.8", "45.9.9.9"])
        engine.run(self.cfg, now=T0 + H, force=True)
        got = self.out()
        self.assertNotIn("45.1.1.1", got)
        self.assertIn("45.9.9.9", got)

    def test_guard_blocks_big_change_and_keeps_previous(self):
        engine.run(self.cfg, now=T0)
        before = self.out()
        self.write(drop=["1.0.0.0/24"], feodo=["45.200.0.1"], bl=[], et=[], cins=[])
        rep = engine.run(self.cfg, now=T0 + H)
        self.assertEqual(rep.status, "blocked")
        self.assertEqual(self.out(), before)

    def test_never_publishes_empty(self):
        self.write(drop=["10.0.0.0/24"], feodo=["8.8.8.8"], bl=[], et=[], cins=[])
        rep = engine.run(self.cfg, now=T0, force=False)
        self.assertEqual(rep.status, "blocked")
        self.assertFalse((self.cfg.output_dir / "ioc-ip.txt").exists())

    def test_trusted_source_skips_wide_prefix_review(self):
        self.cfg.sources[0].trust_wide_prefixes = True
        self.write(drop=["42.128.0.0/12", "4.0.0.0/7"])
        rep = engine.run(self.cfg, now=T0)
        self.assertIn("42.128.0.0/12", self.out())
        self.assertTrue(any("4.0.0.0/7" in r for r in rep.held_for_review))

    def test_allowlist_exclude_location(self):
        from iocfeed.config import Allowlist
        (self.tmp / "goog.json").write_text('{"prefixes":[{"ipv4Prefix":"35.192.0.0/11"}]}')
        (self.tmp / "cloud.json").write_text('{"prefixes":[{"ipv4Prefix":"35.208.0.0/12"}]}')
        self.cfg.allowlists.append(Allowlist(name="g", kind="google_json", location=f"file://{self.tmp}/goog.json",
                                             exclude_location=f"file://{self.tmp}/cloud.json"))
        self.write(feodo=["35.210.1.1", "35.193.1.1"])
        engine.run(self.cfg, now=T0)
        got = self.out()
        self.assertIn("35.210.1.1", got)      # GCP: não está na allowlist
        self.assertNotIn("35.193.1.1", got)   # serviço Google: allowlist

    def test_explain(self):
        engine.run(self.cfg, now=T0)
        txt = engine.explain(self.cfg, "50.1.1.1", now=T0)
        self.assertIn("score=120", txt)
        self.assertIn("bl", txt)


if __name__ == "__main__":
    unittest.main()
