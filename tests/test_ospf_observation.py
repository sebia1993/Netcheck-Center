"""Per-adjacency OSPF evidence, mixed states and recovery on both backbones."""
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from nc.collector import CmdResult, DeviceCollection
from nc.config import ConfigStore
from nc.credentials import CredentialStore
from nc.engine import Engine
from nc.store import Store


PLATFORMS = ("comware", "aos-s")
FIXTURES = Path(__file__).parent / "fixtures"


def neighbors(platform, *states):
    """Use the same router ID on two different links."""
    if platform == "aos-s":
        header = (FIXTURES / "aoss_ospf.txt").read_text(encoding="utf-8").split("192.0.2.201")[0]
        rows = [f"  192.0.2.201     1   10.0.{i}.2        {role:<9} {state.upper():<8} 0         6"
                for i, (state, role) in enumerate(states)]
    else:
        header = (FIXTURES / "comware_ospf.txt").read_text(encoding="utf-8").split("10.255.0.4")[0]
        rows = [f" 192.0.2.201     10.0.{i}.2        1   37         {state + '/' + role:<17} Vlan{100+i}"
                for i, (state, role) in enumerate(states)]
    return header.rstrip() + "\n" + "\n".join(rows)


FULL = ("Full", "BDR")
TWO = ("2-Way", "DROther")
INIT = ("Init", "DROther")
UNREADABLE = ("---", "BDR")


class OspfObservation(unittest.TestCase):
    def test_explicit_local_role_and_network_apply_only_to_the_matching_interface(self):
        from tests.test_evaluation_stability import backbone
        def sample(network, local, interface="Vlan100"):
            return (f"Interface: {interface}, Network Type: {network}, Local State: {local}\n"
                    "192.0.2.1 10.0.0.1 1 37 2-Way/DROther Vlan100")
        for network, local in [("P2P","DROther"), ("Broadcast","DR"), ("NBMA","BDR")]:
            checks, _, _ = backbone("ospf", sample(network, local))
            self.assertEqual(checks["ospf"]["level"], "warn")
        checks, _, _ = backbone("ospf", sample("Broadcast", "DR", "Vlan200"))
        self.assertEqual(checks["ospf"]["level"], "info")
        _, base, _ = backbone("ospf", sample("Broadcast", "DR").replace("2-Way", "Full"))
        checks, base, _ = backbone("ospf", sample("Broadcast", "DROther"), base)
        self.assertEqual(checks["ospf"]["level"], "ok")
        self.assertIn("DROther", checks["ospf"]["summary"])
        self.assertEqual(base["ospf_full"], [])

    def test_unrelated_two_way_does_not_delay_recovery(self):
        self.start("comware")
        self.observe(FULL, TWO)
        self.observe(INIT, TWO)
        self.observe(TWO, TWO)
        self.observe(FULL, TWO)
        self.observe(FULL, TWO)
        self.assertEqual(self.recovered(), [4])

    def start(self, platform):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.platform = platform
        self.config = ConfigStore(self.root / "config.json")
        self.config.save({"devices": [dict(id="bb", name="BB", role="BB", platform=platform, host="192.0.2.2")]})
        self.now = int(time.time()) - 3600
        self.open_engine()

    def open_engine(self):
        self.db = Store(self.root / "checks.sqlite3")
        self.addCleanup(self.db._db.close)
        self.engine = Engine(self.config, self.db, CredentialStore(persistent=False), object(), demo=True)
        self.engine.demo_quiet = True
        self.addCleanup(self.engine.stop)

    def observe(self, *states):
        self.now += 60
        command = "show ip ospf neighbor" if self.platform == "aos-s" else "display ospf peer"
        result = CmdResult("ospf", "OSPF", command, neighbors(self.platform, *states), True)
        dc = DeviceCollection("bb", True, results={"ospf": result})
        with patch("nc.engine.collect_device", return_value=dc):
            rid = self.engine.run_blocking(now=self.now)
        self.assertIsNotNone(rid, self.engine.last_error)
        run = self.db.get_run(rid)
        device = run["devices"]["bb"]
        self.assertEqual(device["status"], run["summary"]["overall"])
        check = next(c for c in device["checks"] if c["key"] == "ospf")
        return check, device["status"]

    def recovered(self):
        return [e["run_id"] for e in self.db.list_events() if e["kind"] == "recovered" and "OSPF" in e["text"]]

    def test_unreadable_row_is_not_a_disappeared_or_recovered_link(self):
        from nc import aoss, parsers
        for platform, parser in (("comware", parsers), ("aos-s", aoss)):
            with self.subTest(platform=platform):
                self.start(platform)
                raw = neighbors(platform, FULL, UNREADABLE)
                self.assertEqual(len(parser.parse_ospf(raw)), 1)
                self.observe(FULL, FULL)
                basis = self.db.baselines()["bb"]
                check, status = self.observe(FULL, UNREADABLE)
                self.assertEqual((check["level"], status), ("unknown", "unknown"))
                self.assertTrue(check["partial"])
                self.assertIn("상태 확인 불가", check["summary"])
                self.assertNotIn("사라짐", check["summary"])
                self.assertIn("Vlan101" if platform == "comware" else "10.0.1.2", " ".join(check["evidence"]))
                self.assertEqual(self.db.baselines()["bb"], basis)
                self.assertEqual(self.observe(FULL, FULL)[1], "ok")
                self.assertFalse([e for e in self.db.list_events() if "OSPF" in e["text"]])

    def test_unreadable_link_preserves_pending_alarm_and_prior_full_requirement(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                self.observe(FULL, FULL)
                self.assertEqual(self.observe(FULL, INIT)[1], "crit")
                check, status = self.observe(FULL, UNREADABLE)
                self.assertEqual(status, "unknown")
                self.assertIn("복구 미확인", check["summary"])
                self.assertEqual(self.observe(FULL, TWO)[1], "warn")
                self.assertEqual(self.recovered(), [])
                self.assertEqual(self.observe(FULL, FULL)[1], "ok")
                self.assertEqual(self.recovered(), [5])

    def test_recovery_waits_for_unreadable_parallel_link_to_return_at_two_way(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                self.assertEqual(self.observe(FULL, TWO)[1], "ok")
                self.assertEqual(self.observe(INIT, TWO)[1], "crit")
                self.assertEqual(self.observe(FULL, UNREADABLE)[1], "unknown")
                self.engine.stop()
                self.db._db.close()
                self.open_engine()
                self.assertEqual(self.observe(FULL, UNREADABLE)[1], "unknown")
                self.assertEqual(self.recovered(), [])
                check, status = self.observe(FULL, TWO)
                self.assertEqual((check["level"], status), ("info", "ok"))
                self.assertTrue(check.get("resolved_links"))
                self.assertFalse(self.observe(FULL, TWO)[0].get("resolved_links"))
                self.assertEqual(self.recovered(), [5])

    def test_partial_read_alone_or_new_fault_cannot_trigger_two_way_recovery(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                self.observe(FULL, UNREADABLE)
                self.assertFalse(self.observe(FULL, TWO)[0].get("resolved_links"))
                self.assertEqual(self.observe(INIT, TWO)[1], "crit")
                self.assertEqual(self.observe(FULL, UNREADABLE)[1], "unknown")
                self.assertEqual(self.observe(FULL, INIT)[1], "crit")
                self.assertEqual(self.observe(FULL, TWO)[1], "warn")
                self.assertEqual(self.recovered(), [])
                self.assertEqual(self.observe(FULL, FULL)[1], "ok")
                self.assertEqual(self.recovered(), [7])

    def test_unreadable_rows_never_establish_links_or_mask_other_faults(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                self.assertEqual(self.observe(FULL, UNREADABLE)[1], "unknown")
                self.assertEqual(self.observe(FULL)[1], "ok")
                self.observe(FULL, FULL, FULL)
                self.assertEqual(self.observe(TWO, FULL, UNREADABLE)[1], "warn")
                self.assertEqual(self.observe(INIT, FULL, UNREADABLE)[1], "crit")
                check, status = self.observe(FULL, UNREADABLE)
                self.assertEqual(status, "crit")
                self.assertIn("인접 사라짐 1개", check["summary"])
                self.assertIn("상태 확인 불가", check["summary"])

    def test_first_two_way_other_is_informational(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                check, status = self.observe(TWO)
                self.assertEqual((check["level"], status), ("info", "ok"))
                self.assertIn("2-Way 1개", check["summary"])
                self.assertNotIn("모두 Full", check["summary"])

    def test_dr_and_bdr_two_way_warn_even_without_prior_full(self):
        for platform in PLATFORMS:
            for role in ("DR", "BDR"):
                with self.subTest(platform=platform, role=role):
                    self.start(platform)
                    check, status = self.observe(("2-Way", role))
                    self.assertEqual((check["level"], status), ("warn", "warn"))

    def test_two_way_after_init_does_not_close_a_full_incident(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                self.assertEqual(self.observe(FULL)[1], "ok")
                self.assertEqual(self.observe(INIT)[1], "crit")
                self.engine.stop()
                self.db._db.close()
                self.open_engine()
                check, status = self.observe(TWO)
                self.assertEqual(status, "warn")
                self.assertIn("복구 미확인", check["summary"])
                self.assertEqual(self.recovered(), [])
                self.assertEqual(self.observe(FULL)[1], "ok")
                self.observe(FULL)
                self.assertEqual(self.recovered(), [4])

    def test_full_history_of_a_parallel_link_does_not_leak(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                for _ in range(2):
                    check, status = self.observe(FULL, TWO)
                    self.assertEqual(status, "ok")
                    self.assertIn("Full 1개 · 2-Way 1개", check["summary"])
                check, status = self.observe(TWO, FULL)
                self.assertEqual((check["level"], status), ("warn", "warn"))
                self.assertIn("Full 1개 · 2-Way 1개", check["summary"])

    def test_old_baseline_without_roles_does_not_prove_a_prior_full(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                adj = ("192.0.2.201 |  | 10.0.0.2 | 10.0.0.2" if platform == "aos-s"
                       else "192.0.2.201 | 0.0.0.0 | 10.0.0.2 | Vlan100")
                self.db.save_baselines({"bb": {"ospf": ["192.0.2.201"], "ospf_adjacencies": [adj]}})
                check, status = self.observe(TWO)
                self.assertEqual((check["level"], status), ("info", "ok"))
                self.assertEqual(self.recovered(), [])

    def test_init_or_missing_parallel_link_has_priority_over_two_way(self):
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.start(platform)
                self.observe(FULL, FULL)
                self.assertEqual(self.observe(TWO, INIT)[1], "crit")
                self.assertEqual(self.observe(TWO)[1], "crit")
                self.assertEqual(self.recovered(), [])
