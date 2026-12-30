"""Last reliability gates: no scheduler required for a deadline; long histories stay indexed.

Uses only DemoWorld and synthetic SQLite data; never connects to an operating device.
"""
from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import nc.engine as engine_module
from nc.store import Store
from tests.test_vrrp_stability import make


class WholeRunDeadline(unittest.TestCase):
    def test_headless_check_returns_on_global_timeout_and_never_saves_late_evaluation(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, _ = make(Path(tmp), lambda c: c.update(devices=c["devices"][:1]))
            eng.max_run_seconds = 0.2
            entered, release = threading.Event(), threading.Event()
            original = engine_module.evaluate_run

            def blocked_evaluate(*args, **kwargs):
                if threading.current_thread().name == "netcheck-headless":
                    entered.set()
                    release.wait(3)
                return original(*args, **kwargs)

            try:
                with patch("nc.engine.evaluate_run", side_effect=blocked_evaluate):
                    started = time.monotonic()
                    try:
                        result = eng.run_bounded("auto")
                        self.assertIsNone(result)
                        self.assertLess(time.monotonic() - started, 1.3)
                        self.assertTrue(entered.is_set())
                        self.assertFalse(eng.status()["running"])
                        self.assertIn("중단", eng.status()["last_error"])
                    finally:
                        release.set()
                time.sleep(0.15)
                self.assertEqual(eng.store.list_runs(), [])
                self.assertIsNotNone(eng.run_blocking("manual"))
                self.assertEqual(len(eng.store.list_runs()), 1)
            finally:
                release.set()
                eng.store._db.close()

    def test_gui_manual_check_is_abandoned_even_without_scheduler_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, _ = make(Path(tmp), lambda c: c.update(devices=c["devices"][:1], schedule={**c["schedule"], "enabled": False}))
            eng.max_run_seconds = 0.2
            entered, release = threading.Event(), threading.Event()
            original = engine_module.evaluate_run

            def blocked_evaluate(*args, **kwargs):
                entered.set()
                release.wait(3)
                return original(*args, **kwargs)

            try:
                with patch("nc.engine.evaluate_run", side_effect=blocked_evaluate):
                    self.assertTrue(eng.start_check("manual"))
                    self.assertTrue(entered.wait(1.5))
                    try:
                        deadline = time.monotonic() + 1.1
                        while eng.status()["running"] and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertFalse(eng.status()["running"], "manual check needs an independent timeout watchdog")
                        self.assertIn("중단", eng.status()["last_error"])
                    finally:
                        release.set()
                time.sleep(0.15)
                self.assertEqual(eng.store.list_runs(), [])
            finally:
                release.set()
                eng.store._db.close()


    def test_global_deadline_requests_abort_for_an_open_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, driver = make(Path(tmp), lambda c: c.update(devices=c["devices"][:1]))
            eng.max_run_seconds = 0.25
            entered, released, aborted = threading.Event(), threading.Event(), threading.Event()

            class StalledSession:
                def run(self, command, timeout):
                    entered.set()
                    released.wait(3)
                    return ""
                def close(self):
                    released.set()
                def abort(self):
                    aborted.set()
                    released.set()

            driver.open = lambda device, credential, ssh: StalledSession()
            try:
                try:
                    result = eng.run_bounded("auto")
                    self.assertIsNone(result)
                    self.assertTrue(entered.is_set())
                    self.assertTrue(aborted.wait(1.0), "open SSH session should receive abort request")
                    self.assertFalse(eng.running)
                finally:
                    released.set()
                time.sleep(0.15)
                self.assertEqual(eng.store.list_runs(), [])
            finally:
                released.set()
                eng.store._db.close()


class IndexedHistory(unittest.TestCase):
    def test_time_based_index_survives_reopen_and_30_day_history_is_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "netcheck.sqlite3"
            store = Store(path)
            try:
                ix = {r[1] for r in store._db.execute("PRAGMA index_list('runs')")}
                self.assertIn("ix_runs_started", ix, "time-filtered trend queries require a persistent index")
                base = 1_800_000_000.0
                with store._db:
                    for i in range(31 * 24):
                        ts = base + i * 3600
                        cur = store._db.execute(
                            "INSERT INTO runs(started,finished,trigger,overall,summary) VALUES (?,?,?,?,?)",
                            (ts, ts + 30, "auto", "ok", "{}"),
                        )
                        for dev in ("bb1", "mm1", "wlc1"):
                            store._db.execute(
                                "INSERT INTO device_results(run_id,device_id,status,cpu,mem,data,uptime) "
                                "VALUES (?,?,?,?,?,?,?)",
                                (cur.lastrowid, dev, "ok", float(i % 100), 25.0, "{}", 10000 + i),
                            )
                since = base + (31 * 24 - 48) * 3600
                plan = store._db.execute(
                    "EXPLAIN QUERY PLAN " + store.TRENDS_ALL_SQL, (since,)
                ).fetchall()
                self.assertTrue(
                    any("ix_runs_started" in row[3] for row in plan),
                    f"time-range query should search the timestamp index: {plan}",
                )
                values = store.trends_all(since)
                self.assertEqual(set(values), {"bb1", "mm1", "wlc1"})
                self.assertEqual({k: len(v) for k, v in values.items()},
                                 {"bb1": 48, "mm1": 48, "wlc1": 48})
                self.assertEqual(values["bb1"][0]["t"], since)
            finally:
                store._db.close()
            again = Store(path)
            try:
                self.assertIn("ix_runs_started", {r[1] for r in again._db.execute("PRAGMA index_list('runs')")})
                self.assertEqual(len(again.trends_all(since)["bb1"]), 48)
            finally:
                again._db.close()


if __name__ == "__main__":
    unittest.main()
