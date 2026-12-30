"""Offline regression tests. Run from the Netcheck Center source root.

Everything uses a fresh temporary
directory, local SQLite and synthetic device data. No real task is scheduled.
"""

import logging
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import app
from nc import credentials, instance, secure, wintask
from nc.collector import CmdResult, DeviceCollection
from nc.config import validate
from nc.engine import Engine
from nc.server import App
from nc.store import Store


class OfflineHistory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for guard in (
            patch.dict(
                os.environ,
                {"LOCALAPPDATA": temp.name, "NC_STATE_DIR": temp.name, "NC_NO_DIALOG": "1", "CI": "1"},
            ),
            patch.object(credentials, "_keyring", return_value=None),
            patch.object(secure, "dpapi_available", return_value=False),
            patch.object(app, "message_box"),
            patch.object(app, "NetmikoDriver"),
            patch.object(wintask, "_schtasks", side_effect=AssertionError("No OS tasks")),
            patch.object(instance, "_http", return_value=None),
        ):
            guard.start()
            self.addCleanup(guard.stop)
        self.cfg = validate({"devices": [{"id": "bb", "name": "BB", "role": "BB", "host": "192.0.2.21"}]})
        self.db = Store(self.root / "case.sqlite3")
        self.addCleanup(self.db._db.close)
        from nc.config import ConfigStore
        config = ConfigStore(self.root / "engine-config.json")
        config.save(self.cfg)
        self.engine = Engine(config, self.db, credentials.CredentialStore(persistent=False), object(), demo=True)
        self.engine.demo_quiet = True
        self.start = int(time.time()) - 120

    def observe(self, step, state, log=""):
        dc = DeviceCollection(
            "bb", connected=state is not None, error_kind="timeout" if not state else ""
        )
        if state:
            dc.results["vrrp"] = CmdResult(
                "vrrp", "VRRP", "display vrrp", f"Vlan20 20 {state} 120 100 None 192.0.2.1", True
            )
        if log:
            dc.results["log"] = CmdResult("log", "Logs", "display logbuffer reverse", log, True)
        with patch("nc.engine.collect_device", return_value=dc):
            rid = self.engine.run_blocking(now=self.start + 30 * step)
        self.assertIsNotNone(rid, self.engine.last_error)

    def test_vrrp_change_through_outage_is_recorded(self):
        for step, state in enumerate(("Master", None, "Backup")):
            self.observe(step, state)
        self.assertEqual([(r["old"], r["new"]) for r in self.db.list_vrrp()], [("Master", "Backup")])

    def test_previous_log_does_not_hide_new_vrrp_change(self):
        t = time.localtime(self.start + 15)
        month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[t.tm_mon - 1]
        stamp = month + time.strftime(" %d %H:%M:%S:123 %Y", t)
        log = (
            f"%{stamp} BB VRRP4/6/VRRP_STATUS_CHANGE: The status of IPv4 virtual router 20 "
            "(configured on Vlan-interface20) changed from Master to Backup."
        )
        self.observe(0, "Master")
        for step, state in enumerate(("Backup", "Master", "Backup"), 1):
            self.observe(step, state, log)
            if step < 3:
                self.db.ack_vrrp("bb")
        self.assertEqual((len(self.db.list_vrrp()), self.db.vrrp_unacked()), (3, 1))

    def test_first_vrrp_page_includes_outstanding_item(self):
        self.db.add_vrrp(
            [
                dict(
                    device_id="bb2" if i else "bb",
                    grp=f"Vlan{i + 1}/1",
                    old="Master",
                    new="Backup",
                    detected=self.start + i,
                    run_id=i + 1,
                )
                for i in range(301)
            ]
        )
        self.db.ack_vrrp("bb2")
        code, data = App(self.engine, self.root).handle_get("/api/vrrp", {})
        self.assertEqual((code, data["unacked"]), (200, 1))
        self.assertTrue(
            any(not row["acked"] for row in data["items"]),
            "Default history hides the only outstanding item",
        )

    def auto_calls(self, background, demo_open=False):
        self.cfg["schedule"].update(enabled=True, background=background)
        self.engine.cfg.save(self.cfg)
        if demo_open:
            instance.write_instance(8766, "synthetic", app.VERSION)
            instance._http.return_value = dict(
                app="netcheck", version=app.VERSION, window=True, demo=True
            )
        method = "run_bounded" if hasattr(Engine, "run_bounded") else "run_blocking"
        with (
            patch.object(sys, "argv", ["app.py", "--auto-check"]),
            patch.object(app, "base_dirs", return_value=(self.root, self.root)),
            patch.object(app, "migrate_old_config"),
            patch.object(wintask, "_task_folder", return_value=None),
            patch.object(app, "ConfigStore", return_value=self.engine.cfg),
            patch.object(app, "CredentialStore"),
            patch.object(app, "open_store", return_value=self.db),
            patch.object(app, "RotatingFileHandler", return_value=logging.NullHandler()),
            patch.object(logging, "basicConfig"),
            patch.object(logging, "shutdown"),
            patch.object(Engine, method, return_value=1) as run,
        ):
            self.assertEqual(app.main(), 0)
            return run.call_count

    def test_stale_task_honors_background_disabled(self):
        self.assertEqual(self.auto_calls(background=False), 0)

    def test_open_demo_does_not_suppress_production_check(self):
        self.assertEqual(self.auto_calls(background=True, demo_open=True), 1)

    def test_failed_scheduler_deletion_reports_failure(self):
        xml = wintask.build_xml(60, True, *wintask.launch_command())
        results = [
            subprocess.CompletedProcess([], 0, stdout=xml.encode("utf-16")),
            subprocess.CompletedProcess([], 1, stderr=b"simulated deletion failure"),
        ]
        with (
            patch.object(wintask.sys, "platform", "win32"),
            patch.object(wintask, "_schtasks", side_effect=results),
        ):
            result = wintask.sync({"enabled": True, "background": False})
        self.assertFalse(result["ok"], result)

    @unittest.skipUnless(hasattr(Engine, "run_bounded"), "No run_bounded in this version")
    def test_timed_out_sqlite_write_is_rolled_back(self):
        self.engine.max_run_seconds = 0.15
        other = sqlite3.connect(str(self.db.path), check_same_thread=False)
        self.addCleanup(other.close)
        other.execute("BEGIN IMMEDIATE")
        unlock = threading.Timer(0.75, other.rollback)
        unlock.start()
        try:
            with patch("nc.engine.collect_device", return_value=DeviceCollection("bb", False)):
                start = time.monotonic()
                rid = self.engine.run_bounded()
                elapsed = time.monotonic() - start
        finally:
            unlock.join()
        self.assertEqual(
            (rid, len(self.db.list_runs())),
            (None, 0),
            f"Timed out after {elapsed:.3f}s, persisted rows={len(self.db.list_runs())}",
        )
        self.assertLess(elapsed, 0.60)

    def test_missing_key_never_leaves_unreadable_active_database(self):
        folder = self.root / "synthetic"
        folder.mkdir()
        original = app.open_store(folder)
        try:
            original.save_run(
                time.time(), time.time(), "auto", {"summary": {"overall": "ok"}, "devices": {}}, {}, {}
            )
            self.assertEqual(len(original.list_runs()), 1)
        finally:
            original._db.close()
        (folder / "db.key").rename(folder / "synthetic.key.saved")
        try:
            reopened = app.open_store(folder)
        except secure.KeyUnavailable:
            return  # Explicitly ask for restoration before accepting the database.
        try:
            reopened.list_runs()
        except Exception as exc:
            self.fail(f"Active database unreadable after startup: {type(exc).__name__}")
        finally:
            reopened._db.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
