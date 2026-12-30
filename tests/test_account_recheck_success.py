"""A corrected login can annotate, but never replace, a saved fleet result."""
import threading
import time
import unittest
from unittest.mock import patch

from nc.collector import DeviceCollection
from nc.credentials import Credential
from tests import test_device_account_commit


class AccountRecheckSuccess(unittest.TestCase):
    def setUp(self):
        case = self.case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.engine = case.engine
        self.db = self.engine.store
        self.fleet = case.run

    def hints(self):
        return self.engine.account_recheck_successes(self.fleet)

    def correct(self, did="reject", *, restore=False):
        run = None if restore else self.fleet
        scope = dict(owner="fixture", authorized=lambda: True)
        receipt = self.engine.prepare_exception_account(run, did, **scope)
        self.assertIsNotNone(receipt)
        status = self.engine.apply_exception_account(run, did, receipt, Credential("alternate", "dummy"), **scope)
        self.assertEqual(status, "applied")

    def recheck(self, did="reject", *, connected=True):
        started, release = threading.Event(), threading.Event()
        def collect(*args, **kwargs):
            started.set()
            release.wait(3)
            return DeviceCollection(did, connected, error_kind="" if connected else "timeout")
        with patch("nc.engine.collect_device", side_effect=collect):
            self.assertTrue(self.engine.start_device_recheck(did, authorized=lambda: True))
            try:
                self.assertTrue(started.wait(3))
                self.assertNotIn(did, self.hints())
            finally:
                release.set()
                deadline = time.monotonic() + 5
                while self.engine.running and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertFalse(self.engine.running)
        row = self.db.latest_history()
        self.assertEqual(row["trigger"], "device-recheck")
        return {"id": row["id"], "started": row["started"]}

    def test_only_corrected_authentication_and_saved_connection_qualify(self):
        self.recheck("slow")
        self.assertEqual(self.hints(), {})
        self.recheck()
        self.assertEqual(self.hints(), {})
        self.fleet = self.engine.run_blocking()
        snapshot = self.db.get_run()
        self.correct()
        self.assertEqual(self.hints(), {})
        result = self.recheck()
        self.assertEqual(self.hints(), {"reject": result})
        self.assertEqual(self.engine.account_recheck_successes(result["id"]), {})
        self.assertEqual(self.db.get_run(), snapshot)
        self.recheck(connected=False)
        self.assertEqual(self.hints(), {})

    def test_saved_results_for_two_corrected_devices_are_independent(self):
        def refused(driver, device, *args, **kwargs):
            return DeviceCollection(device["id"], False, error_kind="auth")
        with patch("nc.engine.collect_device", side_effect=refused):
            self.fleet = self.engine.run_blocking()
        self.correct("reject")
        self.correct("slow")
        first = self.recheck("reject")
        second = self.recheck("slow")
        self.assertEqual(self.hints(), {"reject": first, "slow": second})
        self.recheck("reject", connected=False)
        self.assertEqual(self.hints(), {"slow": second})

    def test_failed_commit_never_publishes_a_successful_connection(self):
        self.correct()
        self.recheck()
        self.assertTrue(self.hints())
        history = self.db.latest_history()
        with self.assertLogs("netcheck", level="ERROR"), patch.object(self.db, "save_run", side_effect=OSError("test")):
            self.recheck()
        self.assertEqual(self.db.latest_history(), history)
        self.assertEqual(self.hints(), {})

    def test_rejected_correction_does_not_authorize_a_hint(self):
        self.case.driver.outcome = "rejected"
        self.assertEqual(self.case.apply(self.case.prepare()), "rejected")
        self.recheck()
        self.assertEqual(self.hints(), {})

    def test_another_fleet_and_replaced_registration_invalidate_success(self):
        self.correct()
        self.recheck()
        self.assertTrue(self.hints())
        previous = self.fleet
        self.fleet = self.engine.run_blocking()
        self.assertEqual(self.engine.account_recheck_successes(previous), {})
        self.assertEqual(self.hints(), {})
        self.correct(restore=True)
        self.recheck()
        self.assertTrue(self.hints())
        cfg = self.engine.cfg.get()
        original = cfg["devices"][0]["host"]
        cfg["devices"][0]["host"] = "192.0.2.15"
        self.engine.cfg.save(cfg)
        cfg["devices"][0]["host"] = original
        self.engine.cfg.save(cfg)
        self.assertEqual(self.hints(), {})
