"""Offline checks for cluster failover, VRRP continuity and monitoring deadlines."""
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from nc.collector import CmdResult, DeviceCollection
from nc.config import ConfigStore, validate
from nc.credentials import CredentialStore
from nc.engine import Engine
from nc.store import Store


def result(key, output, ok=True):
    return CmdResult(key, key, "demo", output, ok)


class EngineRelease(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.db = Store(self.root / "checks.sqlite3")
        self.addCleanup(self.db._db.close)
        self.start = int(time.time()) - 300
        self.bb = {"id": "bb", "role": "BB", "host": "192.0.2.10"}

    def engine(self, devices):
        cfg = validate({"devices": devices})
        config = ConfigStore(self.root / "engine-config.json")
        config.save(cfg)
        engine = Engine(config, self.db, CredentialStore(persistent=False), object(), demo=True)
        engine.demo_quiet = True
        return engine

    def test_each_cluster_table_keeps_its_own_source_and_raw_output(self):
        members = [{"id": f"w{i}", "role": "WLC", "host": f"192.0.2.1{i}",
                    "cluster": "IN", "name": f"WLC-{i}"} for i in (1, 2)]
        engine = self.engine(members)
        fixtures = Path(__file__).parent / "fixtures"
        membership = (fixtures / "group_membership_7240xm.txt").read_text(encoding="utf-8")
        membership = membership.replace("CONNECTED (Member", "DISCONNECTED (Member")
        load = (fixtures / "cluster_load_normal.txt").read_text(encoding="utf-8")
        tables = {"membership": membership, "load": load}
        for missing in tables:
            with self.subTest(missing=missing):
                def collect(driver, device, specs, *args, **kwargs):
                    ids = {spec.id for spec in specs}
                    outputs = {}
                    for key in ids.intersection(tables):
                        if device["id"] == "w1" and key == missing:
                            outputs[key] = result(key, "unparsed output", ok=(key == "load"))
                        else:
                            outputs[key] = result(key, tables[key])
                    return DeviceCollection(device["id"], True, results=outputs)

                with patch("nc.engine.collect_device", side_effect=collect):
                    rid = engine.run_blocking()
                self.assertIsNotNone(rid, engine.last_error)
                run = self.db.get_run(rid)
                checks = {c["key"]: c for c in run["devices"]["w2"]["checks"]}
                self.assertEqual(checks["cluster"]["level"], "crit")
                self.assertEqual(checks["clients"]["level"], "ok")
                for key, check in (("membership", "cluster"), ("load", "clients")):
                    self.assertEqual(checks[check]["source"], "WLC-2" if key == missing else "WLC-1")
                self.assertEqual(self.db.get_raw(rid, "w1", missing)["output"], "unparsed output")
                self.assertEqual(self.db.get_raw(rid, "w2", missing)["output"], tables[missing])

    def test_vrrp_after_missing_rounds_and_engine_restart(self):
        engine = self.engine([self.bb])
        for i, role in enumerate(("Master", None, None, "Backup")):
            if i == 2:
                engine = self.engine([self.bb])
            dc = DeviceCollection("bb", connected=bool(role))
            if role:
                dc.results["vrrp"] = result("vrrp", f"Vlan20 20 {role} 120 100 None 192.0.2.1")
            with patch("nc.engine.collect_device", return_value=dc):
                rid = engine.run_blocking(now=self.start + 30 * i)
            self.assertIsNotNone(rid, engine.last_error)
            if not role:
                self.assertNotIn("vrrp", self.db.get_run(rid)["devices"]["bb"]["metrics"])
        changes = self.db.list_vrrp()
        self.assertEqual([(r["prev_check"], r["old"], r["new"]) for r in changes],
                         [(self.start, "Master", "Backup")])

    def test_only_matching_vlan_direction_and_time_identify_a_transition(self):
        prev = {"started": 100, "devices": {"bb": {"metrics": {"vrrp": {"Vlan20/1": "Master"}}}}}
        logs = [dict(group=group, vrid="1", old=old, new="Backup", time=str(ts), ts=ts, text=str(ts))
                for group, old, ts in [("Vlan50/1", "Master", 110), ("Vlan20/1", "Initialize", 115),
                                       ("Vlan20/1", "Master", 80), ("Vlan20/1", "Master", 125)]]
        cur = {"devices": {"bb": {"name": "BB", "metrics": {
            "vrrp": {"Vlan20/1": "Backup"}, "vrrp_logs": logs}}}}
        rows = Engine._vrrp_rows(prev, cur, 2, 130)
        self.assertEqual([r["log_ts"] for r in rows if r["source"] == "check+log"], [125])
        self.assertEqual(len(rows), 4)
        self.db.add_vrrp(rows)
        # The same logbuffer on the next check must not hide a later transition.
        prev["started"] = 200
        self.db.add_vrrp(Engine._vrrp_rows(prev, cur, 3, 230))
        self.assertEqual([r["source"] for r in self.db.list_vrrp() if r["run_id"] == 3], ["check"])

    def test_busy_admin_blocks_a_new_run(self):
        engine = self.engine([self.bb])
        engine._admin_busy = True
        self.assertFalse(engine.start_check())
        self.assertFalse(engine.running)

    def test_sqlite_wait_is_bounded_and_never_publishes_late_results(self):
        engine = self.engine([self.bb])
        engine.max_run_seconds = 0.15
        other = sqlite3.connect(str(self.db.path), check_same_thread=False)
        self.addCleanup(other.close)
        other.execute("BEGIN IMMEDIATE")
        release = threading.Timer(1.0, other.rollback)
        release.start()
        try:
            with patch("nc.engine.collect_device", return_value=DeviceCollection("bb", False)):
                t = time.monotonic()
                rid = engine.run_bounded()
                elapsed = time.monotonic() - t
        finally:
            release.join()
        self.assertLess(elapsed, 0.8)
        self.assertIsNone(rid)
        self.assertFalse(engine.running)
        self.assertEqual(self.db.list_runs(), [])

    def test_timeout_after_commit_keeps_the_run_id(self):
        engine = self.engine([self.bb])
        engine.max_run_seconds = 0.3
        gate = threading.Event()
        finished = threading.Event()

        def after(*args):
            gate.wait(3)
            finished.set()

        with patch("nc.engine.collect_device", return_value=DeviceCollection("bb", False)), \
                patch.object(engine, "_after_run", side_effect=after):
            try:
                rid = engine.run_bounded()
            finally:
                gate.set()
                finished.wait(1)
        self.assertIsNotNone(rid)
        self.assertEqual(self.db.get_run()["id"], rid)
        self.assertIn("저장", engine.last_error)
