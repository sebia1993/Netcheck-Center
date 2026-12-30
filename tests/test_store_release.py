"""Offline checks for encrypted history, collection timestamps and atomic writes."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nc.collector import CmdResult, DeviceCollection
from nc.secure import KeyUnavailable, is_encrypted, load_or_create_key
from nc.store import Store


class StoreReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "netcheck.sqlite3"
        self.key = Path(temp.name) / "db.key"
        guard = patch("nc.secure.dpapi_available", return_value=False)
        guard.start()
        self.addCleanup(guard.stop)

    def encrypted_store(self):
        store = Store(self.db, load_or_create_key(self.key, database=self.db))
        self.addCleanup(store._db.close)
        return store

    def test_lost_or_incorrect_key_preserves_db_and_allows_restoration(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                store = self.encrypted_store()
                store.save_baselines({"bb": {"sample": 8}})
                if legacy:
                    # Previously encrypted databases have no completed-migration marker.
                    store._db.execute("DROP TABLE nc_encryption")
                store._db.close()
                saved, snapshot = self.key.read_bytes(), self.db.read_bytes()
                self.key.unlink()
                with self.assertRaises(KeyUnavailable):
                    self.encrypted_store()
                self.assertFalse(self.key.exists())
                wrong = b"PLAIN1" + b"X" * 32
                self.key.write_bytes(wrong)
                with self.assertRaises(KeyUnavailable):
                    self.encrypted_store()
                self.assertEqual(self.key.read_bytes(), wrong)
                self.assertEqual(self.db.read_bytes(), snapshot)
                self.key.write_bytes(saved)
                restored = self.encrypted_store()
                self.assertEqual(restored.baselines(), {"bb": {"sample": 8}})
                restored._db.close()

    def test_unreadable_db_cannot_trigger_key_creation(self):
        self.db.write_bytes(b"invalid SQLite file")
        with self.assertRaises(KeyUnavailable):
            self.encrypted_store()
        self.assertFalse(self.key.exists())

    def test_plaintext_is_migrated_in_pages_and_only_once(self):
        old = Store(self.db)
        try:
            old.add_events([(i, None, "bb", "info", "state", f"event {i}") for i in range(51)])
            old._db.execute("INSERT INTO raw_outputs(run_id,device_id,cmd_id,error) VALUES(1,'bb','log','timeout')")
            old._db.commit()
        finally:
            old._db.close()
        migrated = self.encrypted_store()
        self.assertEqual(migrated.migrated, 52)
        self.assertTrue(is_encrypted(migrated._db.execute("SELECT error FROM raw_outputs").fetchone()[0]))
        self.assertTrue(all(is_encrypted(r[0]) for r in migrated._db.execute("SELECT text FROM events")))
        migrated._db.close()
        with patch.object(Store, "_migrate", side_effect=AssertionError("repeated full migration")):
            reopened = self.encrypted_store()
        raw = reopened.get_raw(1, "bb", "log")
        self.assertEqual((raw["output"], raw["error"]), ("", "timeout"))
        self.assertEqual([r["text"] for r in reopened.list_events()], [f"event {i}" for i in reversed(range(51))])

    def test_log_success_is_independent_of_uptime_and_device(self):
        store = self.encrypted_store()
        for ts, successes in ((100, {"a"}), (200, {"b"})):
            devices = {d: {"status": "ok", "metrics": {"uptime": ts if d != "b" else None}} for d in "abc"}
            collected = {
                d: DeviceCollection(d, True, results={"wlog": CmdResult("wlog", "", "", "", d in successes)})
                for d in devices
            }
            store.save_run(ts, ts + 1, "auto", {"summary": {"overall": "ok"}, "devices": devices}, collected, None)
        self.assertEqual(store.previous_metrics(), {
            "a": {"ts": 200, "uptime": 200, "wlog_ts": 100},
            "b": {"ts": None, "uptime": None, "wlog_ts": 200},
            "c": {"ts": 200, "uptime": 200, "wlog_ts": None},
        })

    def test_vrrp_outstanding_items_are_first_and_pageable(self):
        store = self.encrypted_store()
        store.add_vrrp([{"device_id": "old", "detected": 1.0} for _ in range(301)])
        store.add_vrrp([{"device_id": "new", "detected": 2.0} for _ in range(300)])
        store.ack_vrrp("new")
        self.assertEqual(store.vrrp_total(), 601)
        self.assertEqual(store.vrrp_unacked(), 301)
        self.assertEqual([r["id"] for r in store.list_vrrp()], list(range(301, 1, -1)))
        self.assertEqual([r["id"] for r in store.list_vrrp(offset=300, unacked_only=True)], [1])
        self.assertEqual([r["id"] for r in store.list_vrrp(2, offset=300)], [1, 601])

    def test_expired_precommit_rolls_back_and_restores_busy_timeout(self):
        store = self.encrypted_store()
        store.save_baselines({"bb": {"sample": 8}})
        store._db.execute("PRAGMA busy_timeout=12345")
        with patch("nc.store.monotonic", return_value=5) as clock:
            with self.assertRaises(TimeoutError):
                with store.atomic(deadline=6):
                    self.assertEqual(store._db.execute("PRAGMA busy_timeout").fetchone()[0], 1000)
                    store.reset_baseline("bb")
                    store.add_events([(1, None, "bb", "info", "state", "discard")])
                    clock.return_value = 6
        self.assertEqual(store._db.execute("PRAGMA busy_timeout").fetchone()[0], 12345)
        self.assertEqual(store.baselines(), {"bb": {"sample": 8}})
        self.assertEqual(store.list_events(), [])
        with store.atomic():
            store.reset_baseline("bb")
        self.assertEqual(store.baselines(), {})
