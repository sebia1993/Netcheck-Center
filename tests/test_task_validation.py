"""Task Scheduler smoke evidence must not confuse a skipped app with no logon."""
import unittest
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tests import windows_task_check as native
from tests.windows_task_check import backdate_fixture_auto_runs, classify_task_execution


class TaskFixture(unittest.TestCase):
    def test_failed_task_query_is_not_proof_of_deletion(self):
        task = "NetcheckCenter AutoCheck"
        denied = subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"denied")
        listed = subprocess.CompletedProcess([], 0, stdout=f'"\\{task}","N/A"'.encode())
        absent = subprocess.CompletedProcess([], 0, stdout=b'"\\Other","N/A"')
        with patch.object(native, "TASK", task, create=True):
            for response in (denied, listed):
                with patch.object(native.subprocess, "run", side_effect=[denied, response]), self.assertRaises(AssertionError):
                    native.task_xml(confirm_absence=True)
            with patch.object(native.subprocess, "run", side_effect=[denied, absent]):
                self.assertEqual(native.task_xml(confirm_absence=True), "")

    def test_new_profile_requires_idle_engine_and_successful_task_absence(self):
        state = {
            "config": {"schedule": {"enabled": False}, "onboarding": True},
            "engine": {"running": False, "next_run": None},
            "background": {"ok": True, "supported": True, "registered": False},
            "latest_run_id": 7,
        }
        native.assert_unscheduled_profile(state, 7)
        for key, value in (
            ("config", {"schedule": {"enabled": True}, "onboarding": True}),
            ("engine", {"running": True, "next_run": None}),
            ("engine", {"running": False, "next_run": 1}),
            ("background", {"ok": False, "supported": True, "registered": False}),
            ("background", {"ok": True, "supported": True, "registered": True}),
            ("latest_run_id", None),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(AssertionError):
                native.assert_unscheduled_profile({**state, key: value}, 7)

    def test_backdate_closes_connection_on_success(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "fixture.sqlite3"
            connection = sqlite3.connect(db)
            try:
                with connection:
                    connection.execute("CREATE TABLE runs (started REAL, finished REAL, trigger TEXT)")
                    connection.execute("INSERT INTO runs VALUES (9990, 9995, 'auto')")
                with patch("tests.windows_task_check.sqlite3.connect", return_value=connection):
                    self.assertEqual(backdate_fixture_auto_runs(db, 30), 1)
                with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed"):
                    connection.execute("SELECT 1")
            finally:
                connection.close()  # also release the real handle when this regression is RED

    def test_backdate_closes_connection_when_update_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "fixture.sqlite3"
            connection = sqlite3.connect(db)
            try:
                with patch("tests.windows_task_check.sqlite3.connect", return_value=connection):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "no such table"):
                        backdate_fixture_auto_runs(db, 30)
                with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed"):
                    connection.execute("SELECT 1")
            finally:
                connection.close()

    def test_backdate_makes_auto_due_without_altering_manual_or_losing_duration(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "fixture.sqlite3"
            with closing(sqlite3.connect(db)) as connection, connection:
                connection.execute("CREATE TABLE runs (started REAL, finished REAL, trigger TEXT)")
                connection.executemany("INSERT INTO runs VALUES (?, ?, ?)",
                                       [(9990, 9995, "auto"), (9990, 9995, "manual")])
            self.assertEqual(backdate_fixture_auto_runs(db, 30), 1)
            with closing(sqlite3.connect(db)) as connection:
                rows = connection.execute("SELECT started, finished, trigger FROM runs").fetchall()
            self.assertGreater(10000 - rows[0][0], 30 * 60)
            self.assertEqual(rows[0][1] - rows[0][0], 5)
            self.assertEqual(rows[1], (9990, 9995, "manual"))


class TaskExecutionEvidence(unittest.TestCase):
    def evidence(self, **changes):
        data = {
            "before": {"last_run_time": "2026-11-10T12:00:00Z", "last_result": 0,
                       "state": 3, "logon_type": 3},
            "after": {"last_run_time": "2026-11-10T12:01:00Z", "last_result": 0,
                      "state": 3, "logon_type": 3},
            "command_returncode": 0, "run_delta": 1, "report_delta": 1,
            "log_delta": "[작업 스케줄러] 창이 닫혀 있어 백그라운드로 점검합니다\n[작업 스케줄러] 점검 완료 (fixture.xlsx)",
        }
        data.update(changes)
        return data

    def classify(self, **changes):
        return classify_task_execution(**self.evidence(**changes))["outcome"]

    def test_completed_requires_new_scheduler_run_and_app_outputs(self):
        self.assertEqual(self.classify(), "completed")

    def test_running_result_pending_even_after_scheduler_state_becomes_ready(self):
        observed = {**self.evidence()["after"], "state": 3, "last_result": 267009}
        self.assertEqual(self.classify(after=observed), "pending")

    def test_overlap_repolls_mixed_snapshot_without_starting_another_task(self):
        from tests import windows_task_overlap_02a as overlap
        from contextlib import ExitStack

        data = self.evidence()
        transient = {**data["after"], "state": 3, "last_result": 0x41301}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            (root / "보고서").mkdir()
            (root / "보고서" / "before.xlsx").touch()
            log = root / "scheduler.log"
            log.touch()
            def launch(*args, **kwargs):
                log.write_text(data["log_delta"], encoding="utf-8")
                (root / "보고서" / "after.xlsx").touch()
                return subprocess.CompletedProcess([], 0)
            snapshots = stack.enter_context(patch.object(native, "scheduler_snapshot",
                side_effect=[data["before"], transient, data["after"]]))
            stack.enter_context(patch.object(native, "LOG", log, create=True))
            stack.enter_context(patch.object(native, "TASK", "test-only", create=True))
            stack.enter_context(patch.object(native, "scheduler_events", return_value={"events": []}))
            stack.enter_context(patch.object(native, "runs", return_value=[(1, "auto"), (2, "auto")]))
            command = stack.enter_context(patch.object(overlap.subprocess, "run", side_effect=launch))
            result = overlap.native_run(root, False, lambda *a, **kw: None)
            self.assertEqual(result["outcome"], "completed")
            self.assertEqual(result["last_result"], 0)
            self.assertEqual(snapshots.call_count, 3)
            command.assert_called_once()

    def test_interval_skip_is_started_skipped_not_no_session(self):
        self.assertEqual(self.classify(
            run_delta=0, report_delta=0,
            log_delta="[작업 스케줄러] 설정한 주기(30분)가 아직 안 돼 건너뜁니다(마지막 자동 점검 12:00)"),
            "started_skipped")

    def test_no_new_evidence_is_unverified_even_when_run_request_succeeded(self):
        before = self.evidence()["before"]
        self.assertEqual(self.classify(after=before, run_delta=0, report_delta=0, log_delta=""),
                         "unverified")

    def test_only_fresh_explicit_no_logon_error_is_environment_blocked(self):
        after = {**self.evidence()["after"], "last_result": 0x80041320}
        self.assertEqual(self.classify(after=after, run_delta=0, report_delta=0, log_delta=""),
                         "blocked_no_session")

    def test_stale_no_logon_error_does_not_explain_current_request(self):
        unchanged = {**self.evidence()["before"], "last_result": 0x80041320}
        self.assertEqual(self.classify(before=unchanged, after=unchanged,
                                       run_delta=0, report_delta=0, log_delta=""), "unverified")

    def test_signed_scheduler_hresult_has_same_meaning(self):
        after = {**self.evidence()["after"], "last_result": 0x80041320 - 2**32}
        self.assertEqual(self.classify(after=after, run_delta=0, report_delta=0, log_delta=""),
                         "blocked_no_session")

    def test_matching_fresh_event_can_explain_unchanged_snapshot(self):
        unchanged = {**self.evidence()["before"], "last_result": 0x80041320}
        self.assertEqual(self.classify(before=unchanged, after=unchanged, run_delta=0,
                                       report_delta=0, log_delta="", event_results=[0x80041320]),
                         "blocked_no_session")

    def test_noninteractive_task_is_not_excused_as_interactive_environment_limit(self):
        after = {**self.evidence()["after"], "last_result": 0x80041320, "logon_type": 2}
        self.assertEqual(self.classify(after=after, run_delta=0, report_delta=0, log_delta=""),
                         "failed")

    def test_actual_action_error_fails(self):
        after = {**self.evidence()["after"], "last_result": 1}
        self.assertEqual(self.classify(after=after, run_delta=0, report_delta=0, log_delta=""),
                         "failed")

    def test_missing_new_report_fails_even_with_new_database_run(self):
        self.assertEqual(self.classify(report_delta=0), "failed")

    def test_missing_completion_log_fails(self):
        self.assertEqual(self.classify(log_delta=""), "failed")

    def test_failed_run_command_is_not_a_success(self):
        self.assertEqual(self.classify(command_returncode=1), "failed")

    def test_app_outputs_without_new_scheduler_time_are_not_attributed_to_scheduler(self):
        before = self.evidence()["before"]
        self.assertEqual(self.classify(after=before), "unverified")

    def test_older_scheduler_timestamp_cannot_prove_current_request(self):
        after = {**self.evidence()["after"], "last_run_time": "2026-11-10T11:59:00Z"}
        self.assertEqual(self.classify(after=after), "unverified")

    def test_changed_principal_cannot_pass_production_interactive_verification(self):
        after = {**self.evidence()["after"], "logon_type": 2}
        self.assertEqual(self.classify(after=after), "failed")

    def test_contradictory_new_report_does_not_qualify_for_no_session_exception(self):
        after = {**self.evidence()["after"], "last_result": 0x80041320}
        self.assertEqual(self.classify(after=after, run_delta=0, log_delta=""), "failed")

    def test_still_running_is_pending_not_a_success(self):
        after = {**self.evidence()["after"], "state": 4, "last_result": 0x41301}
        self.assertEqual(self.classify(after=after), "pending")


if __name__ == "__main__":
    unittest.main()
