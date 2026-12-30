"""Regression tests for baseline timestamps and bounded read-only API queries.

No network/device execution is performed.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from nc.server import App
from nc.store import Store


class BaselineTimestamps(unittest.TestCase):
    def test_updating_baseline_changes_its_last_saved_timestamp(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "history.sqlite3")
            try:
                with patch("nc.store.time.time", return_value=1000.0):
                    store.save_baselines({"bb": {"lagg": {"BAGG10": 2}}})
                self.assertEqual(store.baseline_times()["bb"], 1000.0)
                with patch("nc.store.time.time", return_value=2000.0):
                    store.save_baselines({"bb": {"lagg": {"BAGG10": 3}}})
                self.assertEqual(store.baselines()["bb"]["lagg"]["BAGG10"], 3)
                self.assertEqual(store.baseline_times()["bb"], 2000.0)
            finally:
                store._db.close()


class RecordingStore:
    def __init__(self):
        self.limits = {}
        self.since = None

    def list_runs(self, limit=50):
        self.limits["runs"] = limit
        return []

    def list_events(self, limit=100):
        self.limits["events"] = limit
        return []

    def vrrp_total(self):
        return 0

    def vrrp_page(self, limit=300, *, offset=0, unacked_only=False):
        self.limits["vrrp"] = limit
        return {"items": [], "total": 0, "unacked": 0}

    def vrrp_unacked(self):
        return 0

    def trends_all(self, since):
        self.since = since
        return {}


class RunHistoryFilters(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.store = Store(Path(folder) / "runs.sqlite3")
        self.addCleanup(self.store._db.close)
        self.app = App(SimpleNamespace(store=self.store), Path("."))
        # IDs increase even if the PC clock goes back or two checks share the same start.
        for started, trigger in ((100, "auto"), (150, "manual"), (200, "auto"),
                                 (150, "device-recheck"), (199.9, "manual")):
            self.store.save_run(started, started + 1, trigger,
                                {"summary": {"overall": "ok"}, "devices": {}}, {}, None)

    def ids(self, **query):
        code, rows = self.app.handle_get("/api/runs", query)
        self.assertEqual(code, 200)
        return [r["id"] for r in rows]

    def test_history_cursor_and_exact_run_preserve_existing_order_and_shape(self):
        self.assertEqual(self.ids(), [5, 4, 3, 2, 1])
        self.assertEqual(self.ids(limit="2", before="4"), [3, 2])
        self.assertEqual(self.ids(before="1"), [])
        self.assertEqual(self.ids(run="4"), [4])
        self.assertEqual(self.ids(run="99"), [])
        self.assertEqual(self.ids(run="4", before="4"), [])
        self.assertEqual(self.store.list_runs(run=4), [self.store.list_runs()[1]])

    def test_history_date_bounds_apply_before_limiting_and_include_single_checks(self):
        window = dict(since="150", until="200")
        self.assertEqual(self.ids(**window), [5, 4, 2])
        self.assertEqual(self.ids(**window, before="5", limit="2"), [4, 2])
        self.assertEqual(self.ids(**window, run="3"), [])
        self.assertEqual(self.ids(since="199.8", until="199.95"), [5])

    def test_bad_history_filters_never_fall_back_to_unfiltered_results(self):
        for key in ("before", "run"):
            for value in ("0", "-1", "1.5", "1 OR 1=1", str(2**63)):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.ids(**{key: value})
        for query in (dict(since="1"), dict(until="200"), dict(since="1", until="1"),
                      dict(since="10", until="9"), dict(since="-inf", until="1"),
                      dict(since="1", until="inf"), dict(since="nan", until="1")):
            with self.subTest(query=query), self.assertRaises(ValueError):
                self.ids(**query)


class ApiQueryBounds(unittest.TestCase):
    def setUp(self):
        self.store = RecordingStore()
        self.app = App(SimpleNamespace(store=self.store), Path("."))

    def test_huge_read_limits_are_capped(self):
        for path, name in (("/api/runs", "runs"), ("/api/events", "events"), ("/api/vrrp", "vrrp")):
            with self.subTest(path=path):
                status, _ = self.app.handle_get(path, {"limit": "999999999"})
                self.assertEqual(status, 200)
                self.assertLessEqual(self.store.limits[name], 500)
                self.assertGreater(self.store.limits[name], 0)

    def test_negative_or_zero_limits_do_not_request_unlimited_sqlite_rows(self):
        for path in ("/api/runs", "/api/events", "/api/vrrp"):
            for value in ("-1", "0"):
                with self.subTest(path=path, value=value):
                    with self.assertRaises(ValueError):
                        self.app.handle_get(path, {"limit": value})

    def test_nonfinite_negative_and_zero_trend_windows_are_rejected(self):
        for value in ("nan", "inf", "-inf", "-1", "0"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.app.handle_get("/api/trends", {"hours": value})

    def test_oversized_trend_window_is_bounded_to_90_days(self):
        with patch("nc.server.time.time", return_value=10_000_000.0):
            status, _ = self.app.handle_get("/api/trends", {"hours": "99999999"})
        self.assertEqual(status, 200)
        self.assertAlmostEqual(self.store.since, 10_000_000 - 90 * 24 * 3600)


if __name__ == "__main__":
    unittest.main()
