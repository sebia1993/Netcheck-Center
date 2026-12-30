"""Regressions for persistence, cancelled runs and API recovery boundaries."""
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from nc.collector import DeviceCollection
from nc.credentials import Credential
from nc.engine import Engine
from nc.excel import save_report
from nc.server import App
from tests.test_vrrp_stability import make


class ReportPersistence(unittest.TestCase):
    def test_two_checks_in_same_minute_keep_both_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            minute = int(time.time() // 60) * 60
            with patch("nc.excel.build_workbook", side_effect=[b"first report", b"second report"]):
                first = save_report({"id": 11, "started": minute + 10}, "", {}, lambda *a: None, folder, 30)
                second = save_report({"id": 12, "started": minute + 20}, "", {}, lambda *a: None, folder, 30)
            self.assertNotEqual(first, second)
            self.assertEqual(first.read_bytes(), b"first report")
            self.assertEqual(second.read_bytes(), b"second report")

    def test_concurrent_reexport_uses_independent_temporary_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            gate = threading.Barrier(2)
            replace = Path.replace
            first_attempts = set()
            attempts_lock = threading.Lock()

            def synchronized_replace(source, destination):
                with attempts_lock:
                    first = threading.get_ident() not in first_attempts
                    first_attempts.add(threading.get_ident())
                if first:
                    gate.wait(5)
                return replace(source, destination)

            run = {"id": 17, "started": time.time()}
            with patch("nc.excel.build_workbook", return_value=b"complete report"), \
                    patch.object(Path, "replace", synchronized_replace), ThreadPoolExecutor(2) as pool:
                jobs = [pool.submit(save_report, run, "", {}, lambda *a: None, folder, 30) for _ in range(2)]
                paths = [job.result(8) for job in jobs]
            self.assertEqual(paths[0].read_bytes(), b"complete report")
            self.assertEqual(list(folder.glob("*.tmp")), [])

    def test_transient_windows_replace_denial_retries_complete_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            run = {"id": 19, "started": time.time()}
            busy = PermissionError("Windows replacement is briefly busy")
            busy.winerror = 5
            replace = Path.replace
            attempts = []

            def contended_replace(source, destination):
                attempts.append(source)
                if len(attempts) == 1:
                    raise busy
                return replace(source, destination)

            with patch("nc.excel.build_workbook", return_value=b"complete new report"), \
                    patch.object(Path, "replace", contended_replace), patch("nc.excel.time.sleep"):
                result = save_report(run, "", {}, lambda *a: None, folder, 30)
            self.assertEqual(result.read_bytes(), b"complete new report")
            self.assertGreater(len(attempts), 1)
            self.assertEqual(list(folder.glob("*.tmp")), [])

    def test_persistent_windows_denial_is_bounded_and_preserves_previous_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            run = {"id": 20, "started": time.time()}
            with patch("nc.excel.build_workbook", return_value=b"valid original"):
                original = save_report(run, "", {}, lambda *a: None, folder, 30)
            busy = PermissionError("Windows sharing violation")
            busy.winerror = 32
            with patch("nc.excel.build_workbook", return_value=b"replacement"), \
                    patch.object(Path, "replace", side_effect=busy) as replace, \
                    patch("nc.excel.time.sleep") as pause:
                with self.assertRaises(PermissionError) as caught:
                    save_report(run, "", {}, lambda *a: None, folder, 30)
            self.assertIs(caught.exception, busy)
            self.assertGreater(replace.call_count, 1)
            self.assertLessEqual(replace.call_count, 5)
            self.assertLessEqual(sum(call.args[0] for call in pause.call_args_list), 1)
            self.assertEqual(original.read_bytes(), b"valid original")
            self.assertEqual(list(folder.glob("*.tmp")), [])

    def test_publish_failure_keeps_previous_file_and_cleans_temporary(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            run = {"id": 4, "started": time.time()}
            with patch("nc.excel.build_workbook", return_value=b"valid original"):
                original = save_report(run, "", {}, lambda *a: None, folder, 30)
            with patch("nc.excel.build_workbook", return_value=b"replacement"), \
                    patch.object(Path, "replace", side_effect=PermissionError("Excel has file open")):
                with self.assertRaises(PermissionError):
                    save_report(run, "", {}, lambda *a: None, folder, 30)
            self.assertEqual(original.read_bytes(), b"valid original")
            self.assertEqual(list(folder.glob("*.tmp")), [])

    def test_report_error_remains_visible_after_successful_collection(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, _ = make(Path(tmp), lambda c: c.update(report={"excel_auto": True, "notify": False}))
            eng.demo_quiet = False
            try:
                with patch("nc.excel.save_report", side_effect=OSError("audit storage full")):
                    rid = eng.run_blocking()
                self.assertIsNotNone(rid)
                self.assertIn("audit storage full", eng.status()["last_error"])
            finally:
                eng.store._db.close()


class RunIsolation(unittest.TestCase):
    def test_abandoned_evaluation_cannot_commit_after_next_run(self):
        import nc.engine as module
        real_evaluate = module.evaluate_run
        entered, release = threading.Event(), threading.Event()
        with tempfile.TemporaryDirectory() as tmp:
            eng, _ = make(Path(tmp))
            old_result = []

            def evaluate(*args, **kwargs):
                result = real_evaluate(*args, **kwargs)
                if threading.current_thread().name == "audit-old-run":
                    entered.set()
                    if not release.wait(10):
                        raise RuntimeError("audit test release timed out")
                return result

            with patch("nc.engine.evaluate_run", side_effect=evaluate):
                old = threading.Thread(target=lambda: old_result.append(eng.run_blocking("old")), name="audit-old-run")
                old.start()
                try:
                    self.assertTrue(entered.wait(8))
                    eng.max_run_seconds = -1
                    self.assertTrue(eng.abandon_stuck_run())
                    new_id = eng.run_blocking("new")
                    self.assertIsNotNone(new_id)
                finally:
                    release.set()
                    old.join(10)
                self.assertFalse(old.is_alive())
                self.assertEqual(old_result, [None])
                self.assertEqual([r["trigger"] for r in eng.store.list_runs()], ["new"])
            eng.store._db.close()

    def test_abandoned_worker_cannot_replace_current_progress(self):
        entered, release = threading.Event(), threading.Event()
        callbacks = []
        with tempfile.TemporaryDirectory() as tmp:
            eng, _ = make(Path(tmp), lambda c: c.update(devices=c["devices"][:1]))

            def collect(driver, device, specs, credential, ssh, progress, **kwargs):
                if not entered.is_set():
                    callbacks.append(progress)
                    entered.set()
                    release.wait(10)
                return DeviceCollection(device["id"], False, error="synthetic offline", error_kind="connection")

            with patch("nc.engine.collect_device", side_effect=collect):
                old = threading.Thread(target=lambda: eng.run_blocking("old"))
                old.start()
                try:
                    self.assertTrue(entered.wait(5))
                    eng.max_run_seconds = -1
                    self.assertTrue(eng.abandon_stuck_run())
                    self.assertIsNotNone(eng.run_blocking("new"))
                    expected = eng.status()["progress"]
                    callbacks[0]("stale progress from old device")
                    self.assertEqual(eng.status()["progress"], expected)
                finally:
                    release.set()
                    old.join(10)
            eng.store._db.close()


class ApiCredentialBoundaries(unittest.TestCase):
    def test_console_uses_captured_credential_mask_after_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, _ = make(Path(tmp), lambda c: c.update(devices=c["devices"][:1]))
            eng.creds.set("shared", Credential("audit_operator", "audit_secret"), False)

            class Session:
                def run(self, command, timeout):
                    eng.creds.clear("shared")
                    return "audit_operator audit_secret"
                def close(self):
                    pass

            try:
                with patch.object(eng.driver, "open", return_value=Session()):
                    result = eng.console(eng.cfg.get()["devices"][0]["id"], "display version")
                self.assertTrue(result["ok"])
                self.assertNotIn("audit_operator", result["output"])
                self.assertNotIn("audit_secret", result["output"])
            finally:
                eng.store._db.close()

    def test_clear_api_does_not_hide_vault_deletion_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng, _ = make(Path(tmp))
            try:
                with patch.object(eng.creds, "clear", return_value="saved account could not be removed"):
                    status, result = App(eng, Path(tmp)).handle_post("/api/credentials", {
                        "profile": "shared", "clear": True,
                        "credential_version": eng.creds.edit_snapshot()["credential_version"]})
                self.assertEqual(status, 200)
                self.assertIn("could not be removed", result.get("note") or "")
            finally:
                eng.store._db.close()


if __name__ == "__main__":
    unittest.main()
