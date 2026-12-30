"""A manual check follows its own committed fleet result, even across later runs."""
import json
from contextlib import contextmanager
from http.client import HTTPConnection
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import patch

from nc.remote import RemoteAccess, make_remote_handler
from nc.server import App, _Server, serve
from tests import test_engine_execution_modes


class ManualCheckTracking(TestCase):
    def setUp(self):
        # Real engine, model selection and SQLite; the driver is synthetic.
        self.fixture = test_engine_execution_modes.EngineExecutionModeTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.engine = self.fixture.engine
        self.engine.demo_quiet = True
        self.addCleanup(self.engine.stop)
        self.app = App(self.engine, self.fixture.root)
        self.done = []
        watchdog = self.engine._arm_watchdog

        def observe(gen, done):
            self.done.append(done)
            watchdog(gen, done)

        self.enterContext(patch.object(self.engine, "_arm_watchdog", observe))
        self.addCleanup(self.wait_for_workers)

    def wait_for_workers(self):
        for done in self.done:
            self.assertTrue(done.wait(10))

    def start(self, **body):
        code, reply = self.app.handle_post("/api/check", body)
        self.assertEqual(code, 202)
        self.assertIs(reply["started"], True)
        self.assertRegex(reply.get("request_id", ""), r"^[a-f0-9]{32}$")
        return reply["request_id"]

    def check_status(self, request_id, status, run_id=None):
        code, state = self.app.handle_get("/api/state", {"request_id": request_id})
        self.assertEqual(code, 200)
        self.assertEqual(state["requested_check"], {
            "request_id": request_id, "status": status, "run_id": run_id,
        })
        return state

    def test_manual_selection_stays_bound_after_auto_and_device_recheck(self):
        entered, release = Event(), Event()
        self.fixture.pending_version = lambda: (entered.set(), release.wait(10))
        try:
            request = self.start(selections={"a": ["ospf"]})
            self.assertTrue(entered.wait(5))
            self.check_status(request, "running")
            self.assertNotIn("requested_check", self.app.handle_get("/api/state", {})[1])
            self.assertIs(self.engine.start_check("auto"), False)
            code, reply = self.app.handle_post("/api/check", {})
            self.assertEqual(code, 409)
            self.assertNotIn("request_id", reply)
        finally:
            release.set()
        self.wait_for_workers()
        self.assertIn(("a", "display ospf peer"), self.fixture.calls)
        manual = self.engine.store.get_run()
        self.assertEqual(manual["trigger"], "manual")
        self.assertIs(self.engine.start_check("auto"), True)
        self.wait_for_workers()
        latest = self.engine.store.get_run()
        self.assertGreater(latest["id"], manual["id"])
        self.assertTrue(self.engine.start_device_recheck("a", authorized=lambda: True))
        self.wait_for_workers()
        state = self.check_status(request, "completed", manual["id"])
        self.assertEqual(state["latest_run_id"], latest["id"])

    def test_rollback_never_claims_a_reused_row_id(self):
        with self.assertLogs("netcheck", level="ERROR"), patch.object(
                self.engine.store, "add_events", side_effect=RuntimeError("synthetic rollback")):
            request = self.start()
            self.wait_for_workers()
        self.assertEqual(self.engine.store.list_runs(), [])
        self.assertIsNotNone(self.engine.run_blocking("auto"))
        self.check_status(request, "failed")

    def test_abandon_before_storage_never_reassigns_the_request(self):
        entered, release = Event(), Event()
        self.fixture.pending_version = lambda: (entered.set(), release.wait(10))
        try:
            request = self.start()
            self.assertTrue(entered.wait(5))
            self.assertTrue(self.engine.abandon_stuck_run(force=True))
            self.check_status(request, "failed")
            self.fixture.pending_version = None
            another = self.start()
            self.assertTrue(self.done[-1].wait(5))
        finally:
            release.set()
        self.wait_for_workers()
        run, = self.engine.store.list_runs()
        self.check_status(request, "failed")
        self.check_status(another, "completed", run["id"])

    def test_stop_on_commit_boundary_waits_for_sqlite_outcome(self):
        entered, release = Event(), Event()
        atomic = self.engine.store.atomic

        @contextmanager
        def before_commit(*args, **kwargs):
            with atomic(*args, **kwargs):
                yield
                entered.set()
                if not release.wait(10):
                    raise TimeoutError("fixture transaction not released")

        with patch.object(self.engine.store, "atomic", before_commit):
            try:
                request = self.start()
                self.assertTrue(entered.wait(5))
                self.engine.stop()
                # The SQLite write lock is held. Read the independent receipt only.
                self.assertEqual(self.engine.requested_check(request)["status"], "running")
            finally:
                release.set()
            self.wait_for_workers()
        run, = self.engine.store.list_runs()
        self.check_status(request, "completed", run["id"])

    def test_reporting_stall_does_not_lose_a_committed_result(self):
        entered, release = Event(), Event()

        def after_run(*args):
            entered.set()
            release.wait(10)

        with patch.object(self.engine, "_after_run", after_run):
            try:
                request = self.start()
                self.assertTrue(entered.wait(5))
                run, = self.engine.store.list_runs()
                self.check_status(request, "completed", run["id"])
                self.assertTrue(self.engine.abandon_stuck_run(force=True))
            finally:
                release.set()
            self.wait_for_workers()
        self.check_status(request, "completed", run["id"])

    def test_excel_write_error_keeps_the_saved_check_available(self):
        cfg = self.engine.cfg.get()
        cfg["report"].update(excel_auto=True, notify=False, open_after=False)
        self.engine.cfg.save(cfg)
        self.engine.demo_quiet = False
        self.engine.reports_dir = self.fixture.root / "reports"
        with self.assertLogs("netcheck", level="WARNING"), patch(
                "nc.excel.save_report", side_effect=PermissionError("synthetic locked file")):
            request = self.start()
            self.wait_for_workers()
        run, = self.engine.store.list_runs()
        state = self.check_status(request, "completed", run["id"])
        self.assertIn("엑셀", state["engine"]["last_error"])

    def test_bound_history_and_reject_invalid_inputs(self):
        for body, expected in (({"request_id": "a" * 32}, 400), ({"selections": {"a": ["crc"]}}, 409)):
            code, reply = self.app.handle_post("/api/check", body)
            self.assertEqual(code, expected)
            self.assertNotIn("request_id", reply)
        for invalid in ("abc", "a" * 33, "x" * 32):
            self.assertEqual(self.app.handle_get("/api/state", {"request_id": invalid})[0], 400)
        with patch("nc.engine.MANUAL_REQUEST_LIMIT", 2):
            recorded = {}
            for _ in range(3):
                request = self.start()
                self.wait_for_workers()
                recorded[request] = self.engine.store.latest_fleet_run_id()
        first, second, third = recorded
        self.check_status(first, "unknown")
        for request in (second, third):
            self.check_status(request, "completed", recorded[request])

    def test_local_and_remote_http_require_auth_and_do_not_list_receipts(self):
        remote = RemoteAccess(self.app, self.fixture.root / "remote.json")
        remote.set_password("synthetic-only")
        token, _ = remote.login("127.0.0.1", "synthetic-only")
        for local in (True, False):
            server = (serve(self.app, "127.0.0.1", 0) if local else
                      _Server(("127.0.0.1", 0), make_remote_handler(remote)))
            Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

            def api(path, auth, body=None):
                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                try:
                    conn.request("GET" if body is None else "POST", path,
                                 None if body is None else json.dumps(body),
                                 {"X-NC-Token": auth, "Content-Type": "application/json"})
                    response = conn.getresponse()
                    return response.status, json.loads(response.read())
                finally:
                    conn.close()

            auth = self.app.token if local else token
            code, accepted = api("/api/check", auth, {})
            self.assertEqual(code, 202)
            request = accepted["request_id"]
            self.wait_for_workers()
            path = f"/api/state?request_id={request}"
            self.assertEqual(api(path, "invalid")[0], 403 if local else 401)
            self.assertNotIn("requested_check", api("/api/state", auth)[1])
            status, state = api(path, auth)
            self.assertEqual(status, 200)
            self.assertEqual(state["requested_check"], {
                "request_id": request, "status": "completed",
                "run_id": self.engine.store.latest_fleet_run_id(),
            })
            if not local:
                self.assertEqual(state["credentials"], {})
                self.assertEqual(api("/api/console", auth, {})[0], 403)
