"""Bulk counter reset results. Only synthetic sessions and in-memory SQLite."""
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from nc.store import Store
from tests import test_admin_review as fixtures


class BulkResultTests(TestCase):
    def setUp(self):
        fixture = fixtures.AdminReviewTests()
        self.path, self.body = fixture.request_for(True)
        self.single_path, self.single_body = fixture.request_for(False)
        self.app, self.fake, self.session = fixture.make_app()
        self.app.engine.start_check.return_value = True
        self.store = Store(Path(":memory:"))
        self.addCleanup(self.store._db.close)
        self.store.get_run = self.fake.get_run
        self.store.save_baselines(self.fake.baseline)
        self.app.engine.store = self.store

    def approve(self):
        status, result = self.app.handle_post(self.path, dict(self.body, preview=True))
        self.assertEqual(status, 200, result)
        return dict(self.body, review=result["review"])

    def test_bulk_blocks_previous_and_fresh_overlapping_approvals_until_next_run(self):
        first, other = self.approve(), self.approve()
        self.assertNotEqual(first, other)
        _, single = self.app.handle_post(self.single_path, dict(self.single_body, preview=True))
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(lambda req: self.app.handle_post(self.path, req), (first, other)))
        self.assertEqual(sorted(code for code, _ in replies), [200, 409])
        self.assertEqual(len(self.session.commands), 1)
        self.assertEqual(len(self.store.list_events()), 1)
        self.assertEqual(self.app.handle_post(self.single_path, dict(self.single_body, review=single["review"]))[0], 409)
        self.assertEqual(self.app.handle_post(self.path, dict(self.body, preview=True))[0], 409)
        self.assertEqual(self.app.handle_post(self.single_path, dict(self.single_body, preview=True))[0], 409)
        self.assertEqual(self.store.admin_receipts(7), [dict(device="bb", key="crc", target=None, status="done")])
        self.assertEqual(len(self.session.commands), 1)
        self.body["run_id"] = self.fake.run["id"] = 8
        self.assertEqual(self.app.handle_post(self.path, self.approve())[0], 200)
        self.assertEqual(len(self.session.commands), 2)

    def test_reservation_storage_failure_sends_nothing_and_rejection_is_retryable(self):
        with patch.object(self.store, "save_admin_receipts", side_effect=OSError("private")):
            code, result = self.app.handle_post(self.path, self.approve())
        self.assertEqual(code, 500)
        self.assertTrue(result["claim_failed"])
        self.assertNotIn("private", repr(result))
        self.assertEqual(self.session.commands, [])
        self.session.responses["reset counters interface"] = "% Permission denied"
        self.assertEqual(self.app.handle_post(self.path, self.approve())[0], 400)
        self.assertEqual(self.store.admin_receipts(7), [])
        self.session.responses["reset counters interface"] = ""
        self.assertEqual(self.app.handle_post(self.path, self.approve())[0], 200)

    def test_invalid_request_does_not_cancel_another_preview(self):
        tampered, valid = self.approve(), self.approve()
        tampered["review"]["devices"][0]["name"] = "changed"
        self.assertEqual(self.app.handle_post(self.path, tampered)[0], 409)
        self.assertEqual(self.app.handle_post(self.path, valid)[0], 200)
        self.assertEqual(len(self.session.commands), 1)

    def test_history_failure_after_dispatch_preserves_result_and_blocks_old_tokens(self):
        for stage in ("save_baselines", "add_events", "commit"):
            with self.subTest(stage=stage):
                self.fake.run["id"] += 1
                self.body["run_id"] = self.fake.run["id"]
                first, other = self.approve(), self.approve()
                before = len(self.session.commands)
                failure = OSError("private db details test-password")
                if stage == "commit":
                    @contextmanager
                    def fail_commit():
                        with self.store.atomic():
                            yield
                            raise failure
                    fault = patch.object(self.app.engine, "_admin_transaction", fail_commit)
                else:
                    fault = patch.object(self.store, stage, side_effect=failure)
                with fault:
                    status, result = self.app.handle_post(self.path, first)
                self.assertEqual(status, 500)
                self.assertTrue(result["history_failed"])
                self.assertFalse(result["ok"])
                self.assertFalse(result["uncertain"])
                self.assertEqual(result["commands"], 1)
                self.assertEqual(result["cleared"], [{"device": "bb", "keys": ["crc"]}])
                self.assertIn("이력", result["error"])
                response = json.dumps(result)
                for secret in ("private db details", "test-password", first["review"]["approval"]):
                    self.assertNotIn(secret, response)
                self.assertFalse(self.app.engine._admin_busy)
                self.assertEqual(self.store.baselines(), self.fake.baseline)
                self.assertEqual(self.store.list_events(), [])
                for old in (first, other):
                    self.assertEqual(self.app.handle_post(self.path, old)[0], 409)
                self.assertEqual(len(self.session.commands), before + 1)
                self.assertEqual(self.app.handle_post(self.path, dict(self.body, preview=True))[0], 409)
                self.assertEqual(self.store.admin_receipts(self.body["run_id"])[0]["status"], "history_failed")
                self.app.engine.start_check.assert_not_called()

    def test_history_failure_keeps_partial_and_unknown_outcomes_and_requested_recheck(self):
        cfg = self.app.engine.cfg.data
        cfg["devices"][0].update(role="WLC")
        radius, port = "clear aaa authentication-server radius statistics", "clear port link-event"
        cfg["admin_clear"].update(radius=radius, port=port)
        self.session.responses.update({radius: "", port: TimeoutError("test-password")})
        body = dict(self.approve(), recheck=True)
        with patch.object(self.store, "add_events", side_effect=OSError("private db details")):
            status, result = self.app.handle_post(self.path, body)
        self.assertEqual(status, 500)
        self.assertTrue(result["history_failed"] and result["uncertain"] and result["recheck"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["commands"], 1)
        self.assertEqual(result["cleared"], [{"device": "bb", "keys": ["radius"]}])
        self.assertEqual(len(result["errors"]), 1)
        self.assertNotIn("test-password", repr(result))
        self.app.engine.start_check.assert_called_once_with("manual")

    def test_unconfirmed_command_is_not_a_success_in_the_result_or_history(self):
        self.session.responses["reset counters interface"] = TimeoutError("test-password")
        status, result = self.app.handle_post(self.path, dict(self.approve(), recheck=True))
        self.assertEqual(status, 400)
        self.assertFalse(result["ok"])
        self.assertTrue(result["uncertain"] and result["recheck"])
        self.assertEqual(result["commands"], 0)
        self.assertEqual(result["cleared"], [])
        self.assertEqual(self.store.baselines(), self.fake.baseline)
        event, = self.store.list_events()
        self.assertEqual(event["level"], "warn")
        self.assertIn("일괄 작업", event["text"])
        self.assertIn("응답 미확정", event["text"])
        self.assertEqual(self.store.admin_receipts(7)[0]["status"], "uncertain")
        for path, body in ((self.path, self.body), (self.single_path, self.single_body)):
            self.assertEqual(self.app.handle_post(path, dict(body, preview=True))[0], 409)
        self.assertEqual(len(self.session.commands), 1)
        self.assertNotIn("test-password", event["text"])

    def test_skipped_devices_cannot_appear_as_full_success(self):
        devices = self.app.engine.cfg.data["devices"]
        for name in ("offline", "missing", "unconfigured", "paused", "mm"):
            role = {"mm": "MM", "unconfigured": "WLC"}.get(name, "BB")
            devices.append(dict(devices[0], id=name, name=name, host=f"192.0.2.{len(devices)+1}",
                                role=role, enabled=name != "paused"))
            if name != "missing":
                self.fake.run["devices"][name] = {"connected": name != "offline"}
        request = self.approve()
        self.assertEqual([(d["name"], d["reason"]) for d in request["review"]["exclusions"]],
                         [("offline", "접속 실패"), ("missing", "점검 결과 없음"), ("unconfigured", "초기화 명령 미설정")])
        self.app.engine.driver.open.assert_not_called()
        status, result = self.app.handle_post(self.path, request)
        self.assertEqual(status, 200)
        self.assertFalse(result["ok"])
        self.assertTrue(result["error"])
        self.assertEqual(result["skipped"], ["offline", "missing", "unconfigured"])
        self.assertEqual(result["exclusions"], request["review"]["exclusions"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["commands"], 1)
        self.assertEqual(len(self.session.commands), 1)

    def test_exclusion_changed_after_review_requires_a_new_approval(self):
        devices = self.app.engine.cfg.data["devices"]
        devices.append(dict(devices[0], id="offline", name="offline", host="192.0.2.2"))
        request = self.approve()
        devices[-1]["name"] = "another name"
        self.assertEqual(self.app.handle_post(self.path, request)[0], 409)
        self.app.engine.driver.open.assert_not_called()

    def test_no_eligible_devices_discloses_exclusions_without_dispatch(self):
        self.fake.run["devices"]["bb"]["connected"] = False
        status, result = self.app.handle_post(self.path, dict(self.body, preview=True))
        self.assertEqual(status, 400)
        self.assertFalse(result["ok"])
        self.assertEqual(result["skipped"], ["Backbone"])
        self.assertEqual(result["commands"], 0)
        self.app.engine.driver.open.assert_not_called()
