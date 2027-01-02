"""Individual counter operations against temporary SQLite and a synthetic session."""
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from nc.config import ConfigStore, validate
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.secure import Cipher, is_encrypted
from nc.server import App
from nc.store import Store
from tests.test_stability_followup_admin import FIRST, SECOND, Session

PATH = "/api/admin/clear"
COMMAND = "reset counters interface"


class IndividualClearReceipts(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cfg = ConfigStore(self.root / "config.json")
        self.cfg.save(validate({"devices": [{"id": "bb", "role": "BB", "name": "Test", "host": "192.0.2.1"}]}))
        self.creds = CredentialStore(persistent=False)
        self.creds.set("shared", Credential("fixture", "private-password"), False)
        self.session = Session({COMMAND: "", f"{COMMAND} {FIRST}": "", f"{COMMAND} {SECOND}": ""})
        self.driver = Mock()
        self.driver.open.return_value = self.session
        self.app = self.new_app()
        self.store = self.app.engine.store
        self.initial = {"bb": {"crc_ack": {FIRST: 10, SECOND: 20}}}
        self.store.save_baselines(self.initial)
        self.rid = self.save_run()

    def new_app(self, cipher=None):
        store = Store(self.root / "test.sqlite", cipher)
        self.addCleanup(store._db.close)
        engine = Engine(self.cfg, store, self.creds, self.driver)
        engine.start_check = Mock(return_value=False)
        return App(engine, self.root)

    def save_run(self, trigger="manual"):
        device = dict(self.cfg.get()["devices"][0], status="warn", connected=True,
                      checks=[{"key": "crc", "items": [{"target": FIRST}, {"target": SECOND}]}],
                      metrics={"crc": {FIRST: 110, SECOND: 220}})
        now = time.time()
        return self.store.save_run(now - 1, now, trigger,
                                   {"summary": {"overall": "warn"}, "devices": {"bb": device}}, {}, None)

    def template(self, command):
        cfg = self.cfg.get()
        cfg["admin_clear"]["crc_comware"] = command
        self.cfg.save(cfg)

    def preview(self, target=FIRST, app=None):
        return (app or self.app).handle_post(PATH, dict(device="bb", key="crc", target=target,
                                                       run_id=self.rid, preview=True))

    def approve(self, target=FIRST, app=None):
        status, reply = self.preview(target, app)
        self.assertEqual(status, 200, reply)
        return dict(run_id=self.rid, device="bb", key="crc", target=target, review=reply["review"])

    def receipts(self, app=None):
        state = (app or self.app).handle_get("/api/state", {})[1]["admin_receipts"]
        self.assertEqual(state["run_id"], self.rid)
        return state["items"]

    def test_two_windows_and_restart_cannot_repeat_but_next_fleet_run_can(self):
        before = self.store.get_run()
        requests = [self.approve(), self.approve()]
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(lambda body: self.app.handle_post(PATH, body), requests))
        self.assertEqual(sorted(code for code, _ in replies), [200, 409])
        self.assertEqual(self.store.get_run(), before)
        self.assertEqual(self.receipts(), [dict(device="bb", key="crc", target=FIRST, status="done")])
        self.assertEqual(self.preview()[0], 409)
        self.assertEqual(self.driver.open.call_count, 1)
        self.assertEqual(len(self.store.list_events()), 1)
        self.assertEqual(self.app.handle_post(PATH, self.approve(SECOND))[0], 200)
        self.store.reset_baseline("bb")
        self.save_run("device-recheck")
        self.store._db.close()
        self.app = self.new_app(Cipher(bytes(range(32)), protected=False))
        self.store = self.app.engine.store
        self.assertTrue(is_encrypted(self.store._db.execute("SELECT data FROM admin_receipts").fetchone()[0]))
        self.assertEqual(len(self.receipts()), 2)
        self.assertEqual(self.preview()[0], 409)
        self.rid = self.save_run()
        self.assertEqual(self.receipts(), [])
        self.assertEqual(self.app.handle_post(PATH, self.approve())[0], 200)
        self.assertEqual(len(self.session.commands), 3)
        self.store.prune(0)
        self.assertFalse(self.store._db.execute("SELECT * FROM admin_receipts").fetchall())

    def test_global_scope_blocks_sibling_and_later_template_change(self):
        self.template(COMMAND)
        other = self.approve(SECOND)
        self.assertEqual(self.app.handle_post(PATH, self.approve())[0], 200)
        self.assertEqual(self.receipts(), [dict(device="bb", key="crc", target=None, status="done")])
        self.assertEqual(self.app.handle_post(PATH, other)[0], 409)
        self.template(COMMAND + " {target}")
        self.assertEqual(self.preview(SECOND)[0], 409)
        self.assertEqual(self.session.commands, [COMMAND])

    def test_no_dispatch_when_durable_reservation_fails(self):
        with patch.object(self.store, "save_admin_receipts", side_effect=OSError("private db")):
            code, result = self.app.handle_post(PATH, dict(self.approve(), recheck=True))
        self.assertEqual(code, 500)
        self.assertTrue(result["claim_failed"])
        self.assertNotIn("private db", repr(result))
        self.assertEqual(self.session.commands, [])
        self.assertEqual(self.receipts(), [])
        self.app.engine.start_check.assert_not_called()
        self.assertEqual(self.preview()[0], 200)

    def test_claim_is_durable_during_dispatch_and_survives_loss_of_all_later_writes(self):
        observer = self.new_app()
        def run(command, timeout):
            self.assertEqual(self.receipts(observer)[0]["status"], "uncertain")
            self.assertEqual(self.preview(app=observer)[0], 409)
            self.store._db.execute("PRAGMA query_only=ON")
            return ""
        with patch.object(self.session, "run", side_effect=run) as sent:
            code, result = self.app.handle_post(PATH, self.approve())
        self.assertEqual(code, 500)
        self.assertTrue(result["history_failed"])
        self.assertEqual(result["commands"], 1)
        self.assertEqual(self.preview(app=observer)[0], 409)
        sent.assert_called_once()

    def test_history_errors_keep_wire_outcome_and_prevent_replay(self):
        failure = OSError("private db details")
        @contextmanager
        def fail_commit():
            with self.store.atomic():
                yield
                raise failure
        for stage in ("save_baselines", "add_events", "commit"):
            with self.subTest(stage=stage):
                self.rid = self.save_run()
                other, approved = self.approve(), self.approve()
                fault = (patch.object(self.app.engine, "_admin_transaction", fail_commit)
                         if stage == "commit" else patch.object(self.store, stage, side_effect=failure))
                with fault:
                    code, result = self.app.handle_post(PATH, dict(approved, recheck=True))
                self.assertEqual(code, 500)
                self.assertFalse(result["ok"] or result["uncertain"] or result["recheck"])
                self.assertTrue(result["history_failed"])
                self.assertEqual(result["commands"], 1)
                self.assertEqual(result["ran"][0]["command"], f"{COMMAND} {FIRST}")
                self.assertIn("반복하지", result["error"])
                self.assertNotIn("private db", repr(result))
                self.assertEqual(self.store.baselines(), self.initial)
                self.assertEqual(self.store.list_events(), [])
                self.assertEqual(self.receipts(self.new_app())[0]["status"], "history_failed")
                self.assertEqual(self.app.handle_post(PATH, other)[0], 409)
                self.assertEqual(self.preview()[0], 409)
        self.assertEqual(self.app.engine.start_check.call_count, 3)
        self.assertEqual(len(self.session.commands), 3)

    def test_denial_allows_new_review_but_timeout_does_not(self):
        cmd = f"{COMMAND} {FIRST}"
        self.session.responses[cmd] = "Permission denied"
        self.assertFalse(self.app.handle_post(PATH, self.approve())[1]["ok"])
        self.assertEqual(self.receipts(), [])
        self.session.responses[cmd] = TimeoutError("private-password")
        code, result = self.app.handle_post(PATH, dict(self.approve(), recheck=True))
        self.assertEqual(code, 200)
        self.assertTrue(result["uncertain"])
        self.assertNotIn("private-password", repr(result))
        self.assertEqual(self.receipts()[0]["status"], "uncertain")
        self.assertEqual(self.preview()[0], 409)
        self.assertEqual(self.store.baselines(), self.initial)
        self.app.engine.start_check.assert_called_once_with("manual")

    def test_app_only_baseline_is_atomic_and_retryable_after_rollback(self):
        self.template("")
        with patch.object(self.store, "add_events", side_effect=OSError()):
            code, result = self.app.handle_post(PATH, self.approve())
        self.assertEqual(code, 500)
        self.assertFalse(result["device_command"])
        self.assertEqual(self.receipts(), [])
        self.assertEqual(self.store.baselines(), self.initial)
        self.assertTrue(self.app.handle_post(PATH, self.approve())[1]["ok"])
        self.assertEqual(self.receipts()[0]["status"], "done")
        self.assertEqual(self.preview()[0], 409)
        self.driver.open.assert_not_called()

    def test_unresolved_individual_blocks_bulk_approval_and_fresh_preview_until_fleet_run(self):
        path = "/api/admin/clear_all"
        for status in ("uncertain", "history_failed"):
            with self.subTest(status=status):
                self.rid = self.save_run()
                body = dict(run_id=self.rid, preview=True)
                code, preview = self.app.handle_post(path, body)
                self.assertEqual(code, 200)
                before = len(self.session.commands)
                if status == "uncertain":
                    self.session.responses[f"{COMMAND} {FIRST}"] = TimeoutError()
                    self.app.handle_post(PATH, self.approve())
                else:
                    self.session.responses[f"{COMMAND} {FIRST}"] = ""
                    with patch.object(self.store, "add_events", side_effect=OSError()):
                        self.app.handle_post(PATH, self.approve())
                self.assertEqual(self.receipts()[0]["status"], status)
                for request in (dict(run_id=self.rid, review=preview["review"]), body):
                    code, reply = self.app.handle_post(path, request)
                    self.assertEqual(code, 409)
                    self.assertIn("재점검", reply["error"])
                    self.assertIn("링크 CRC", reply["error"])
                    self.assertIn("bb", reply["error"])
                self.assertEqual(len(self.session.commands), before + 1)
        self.rid = self.save_run()
        self.assertEqual(self.app.handle_post(path, dict(run_id=self.rid, preview=True))[0], 200)

    def test_bulk_receipts_survive_restart_and_only_a_new_fleet_run_reopens_the_scope(self):
        path = "/api/admin/clear_all"
        for response, status in (("", "done"), (TimeoutError(), "uncertain")):
            with self.subTest(status=status):
                self.rid = self.save_run()
                self.session.responses[COMMAND] = response
                before = len(self.session.commands)
                body = dict(run_id=self.rid, preview=True)
                code, preview = self.app.handle_post(path, body)
                self.assertEqual(code, 200)
                self.app.handle_post(path, dict(run_id=self.rid, review=preview["review"]))
                self.save_run("device-recheck")
                restarted = self.new_app()
                self.assertEqual(self.receipts(restarted), [dict(device="bb", key="crc", target=None, status=status)])
                self.assertEqual(restarted.handle_post(path, body)[0], 409)
                self.assertEqual(self.preview(app=restarted)[0], 409)
                self.assertEqual(len(self.session.commands), before + 1)

    def test_bulk_retains_other_device_and_other_category_of_same_device(self):
        cfg = self.cfg.get()
        cfg["devices"].append(dict(id="wlc", name="WLC", role="WLC", host="192.0.2.2"))
        self.cfg.save(cfg)
        devices = {d["id"]: dict(d, status="warn", connected=True) for d in self.cfg.get()["devices"]}
        now = time.time()
        self.rid = self.store.save_run(now - 1, now, "manual",
                                      {"summary": {"overall": "warn"}, "devices": devices}, {}, None)
        self.assertIsNone(self.app.engine._claim_clear(self.rid, "wlc", "radius", {None}))
        path = "/api/admin/clear_all"
        code, preview = self.app.handle_post(path, dict(run_id=self.rid, preview=True))
        self.assertEqual(code, 200)
        commands = {d["id"]: d["commands"] for d in preview["review"]["devices"]}
        self.assertEqual(commands, {"bb": [COMMAND], "wlc": ["clear port link-event"]})
        skipped, = preview["review"]["exclusions"]
        self.assertTrue(skipped["partial"])
        self.assertIn("RADIUS", skipped["reason"])
        self.session.responses["clear port link-event"] = ""
        code, result = self.app.handle_post(path, dict(run_id=self.rid, review=preview["review"], recheck=True))
        self.assertEqual(code, 200)
        self.assertFalse(result["ok"])
        self.assertEqual(result["skipped"], preview["skipped"])
        self.assertIn("RADIUS", result["skipped"][0])
        self.assertIn("재점검", result["skipped"][0])
        self.assertCountEqual(self.session.commands, [COMMAND, "clear port link-event"])
        self.app.engine.start_check.assert_called_once_with("manual")

    def test_bulk_skips_individual_claim_recorded_by_another_process_during_login(self):
        path = "/api/admin/clear_all"
        _, preview = self.app.handle_post(path, dict(run_id=self.rid, preview=True))
        other = self.new_app()
        def reserve(*args):
            self.assertIsNone(other.engine._claim_clear(self.rid, "bb", "crc", {FIRST}))
            return self.session
        self.driver.open.side_effect = reserve
        code, result = self.app.handle_post(path, dict(run_id=self.rid, review=preview["review"]))
        self.assertEqual(code, 400)
        self.assertIn("재점검", result["error"])
        self.assertEqual(self.session.commands, [])
