"""Persist only the fact that a registered target requires a session credential."""
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from nc.config import ConfigStore
from nc.store import Store


class AccountRequirement(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        cfg = ConfigStore(folder / "settings.json")
        cfg.save({"devices":[{"id":"fixture-wlc", "host":"192.0.2.14","role":"WLC"},
                             {"id":"other-fixture","host":"192.0.2.15","role":"WLC"}]})
        self.device, self.other = cfg.get()["devices"]
        self.registration=cfg.account_target_revision(self.device)
        self.other_registration=cfg.account_target_revision(self.other)
        self.path = folder / "obs.sqlite3"

    def with_store(self):
        store = Store(self.path)
        self.addCleanup(store._db.close)
        return store

    def test_restart_keeps_requirement_but_not_connection_values(self):
        store = self.with_store()
        self.assertEqual(store.device_account_requirement(self.device,self.registration), "shared")
        self.assertTrue(store.require_session_device_account(self.device,self.registration))
        restarted = self.with_store()
        self.assertEqual(restarted.device_account_requirement(self.device,self.registration), "session_required")
        self.assertEqual(restarted.device_account_requirement(self.other,self.other_registration), "shared")
        self.assertEqual(restarted.device_account_requirement(
            dict(self.device, name="new display name"),self.registration), "session_required")
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute("SELECT device_id,target,mode FROM device_account_requirements").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertNotIn("192.0.2.", repr(rows))
        self.assertNotIn("username", repr(rows))

    def test_changed_target_is_blocked_and_cannot_overwrite_prior_binding(self):
        store = self.with_store()
        self.assertTrue(store.require_session_device_account(self.device,self.registration))
        for change in ({"host":"192.0.2.19"}, {"port":2222}, {"role":"BB"}, {"device_type":"other"}):
            moved = dict(self.device, **change)
            self.assertEqual(store.device_account_requirement(moved,self.registration), "blocked")
            self.assertFalse(store.require_session_device_account(moved,self.registration))
        self.assertEqual(store.device_account_requirement(self.device,self.registration), "session_required")

    def test_corrupt_or_unreadable_marker_does_not_allow_shared(self):
        store = self.with_store()
        self.assertTrue(store.require_session_device_account(self.device,self.registration))
        with store._db:
            store._db.execute("UPDATE device_account_requirements SET target=?",
                              ("x"*64,))
        self.assertEqual(store.device_account_requirement(self.device,self.registration), "blocked")
        with store._db:
            store._db.execute("DROP TABLE device_account_requirements")
        self.assertEqual(store.device_account_requirement(self.device,self.registration), "blocked")
        self.assertFalse(store.require_session_device_account(self.device,self.registration))

    def test_requirement_does_not_commit_or_join_an_unfinished_run(self):
        store = self.with_store()
        store._db.execute("BEGIN IMMEDIATE")
        self.assertFalse(store.require_session_device_account(self.device,self.registration))
        self.assertTrue(store._db.in_transaction)
        store._db.rollback()
        self.assertEqual(store.device_account_requirement(self.device,self.registration), "shared")
