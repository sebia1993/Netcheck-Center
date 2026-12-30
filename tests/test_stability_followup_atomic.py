"""A check run must not partially persist its result, baselines and audit history.

All collection uses DemoWorld; no live network device is accessed.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.test_vrrp_stability import make


class AtomicCheckPersistence(unittest.TestCase):
    def _assert_aborted_check_was_rolled_back(self, stage):
        with tempfile.TemporaryDirectory() as tmp:
            engine, _ = make(Path(tmp))
            store = engine.store
            try:
                with patch.object(store, stage, side_effect=RuntimeError("injected persistence failure")):
                    self.assertIsNone(engine.run_blocking("manual"))
                self.assertEqual(store.list_runs(), [], "partial run must not be visible")
                self.assertEqual(store.baselines(), {}, "baselines may not advance without the matching run")
                self.assertEqual(store.list_events(), [], "events must not point to an absent run")
                self.assertEqual(store.list_vrrp(), [], "VRRP history must not point to an absent run")
                self.assertIn("injected persistence failure", engine.last_error)
            finally:
                store._db.close()

    def test_baseline_save_failure_rolls_back_run(self):
        self._assert_aborted_check_was_rolled_back("save_baselines")

    def test_event_save_failure_rolls_back_run_and_baselines(self):
        self._assert_aborted_check_was_rolled_back("add_events")

    def test_vrrp_save_failure_rolls_back_run_and_baselines(self):
        self._assert_aborted_check_was_rolled_back("add_vrrp")

    def test_successful_check_persists_run_and_matching_baselines(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, _ = make(Path(tmp))
            try:
                run_id = engine.run_blocking("manual")
                self.assertIsNotNone(run_id)
                self.assertEqual(len(engine.store.list_runs()), 1)
                self.assertTrue(engine.store.baselines(), "baseline should be committed together with run")
                self.assertIsNotNone(engine.store.get_run(run_id))
            finally:
                engine.store._db.close()


if __name__ == "__main__":
    unittest.main()
