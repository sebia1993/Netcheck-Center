"""Synthetic registration cancellation and stale-commit proof on the real HTTP server."""
import http.client
import json
from pathlib import Path
from threading import Thread
from urllib.parse import urlencode
import unittest
from unittest.mock import patch

from nc.server import App, serve
from nc.switch_identity import SwitchIdentity
from tests import test_device_account_commit


class RegistrationBoundaryJourney(unittest.TestCase):
    def test_temporary_cancel_and_stale_confirm_preserve_inventory_and_prior_report(self):
        case = test_device_account_commit.AccountCommit()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.assertEqual(case.apply(case.prepare()), "applied")
        engine = case.engine
        app = App(engine, Path("."))
        calls = []
        canary = "temporary-fixture-never-persisted"

        def observe(endpoint, account, _):
            calls.append((endpoint.host, account.username))
            if account.username == "temporary":
                return SwitchIdentity("comware", "fixture", "HPE FF 5940", None, "7.1", "verified")
            return "auth_rejected"

        app.switch_inspector = observe
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"

        def request(method, path, body=None, token=app.token):
            c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=4)
            try:
                c.request(method, path, json.dumps(body) if body is not None else None,
                          {"X-NC-Token": token, "Origin": origin, "Content-Type": "application/json"})
                r = c.getresponse()
                return r.status, r.read()
            finally:
                c.close()

        def post(action, expected, **fields):
            token = fields.pop("token", app.token)
            status, raw = request("POST", "/api/switch-registration",
                                  {"action": action, "window": "a"*32, **fields}, token)
            self.assertEqual(status, expected, raw)
            self.assertNotIn(canary.encode(), raw)
            return json.loads(raw)

        def inventory():
            return (engine.creds.review_shared(), engine.creds.status(),
                    [engine.resolve_device_account(d) for d in engine.cfg.get()["devices"]])

        endpoint = {"host": "192.0.2.78", "port": 22}
        prior_cfg = engine.cfg.path.read_bytes()
        prior_inventory = inventory()
        prior_run = engine.store.get_run(case.run)
        report_path = "/report?" + urlencode({"id": case.run, "t": app.token})
        code, report = request("GET", report_path)
        self.assertEqual(code, 200)

        def retry():
            refused = post("preview", 422, allow_temporary=True, **endpoint)
            return post("retry_temporary", 200, receipt=refused["retry_receipt"],
                        username="temporary", password=canary, **endpoint)["receipt"]

        pending = retry()
        post("cancel", 200, receipt=pending)
        post("confirm", 409, receipt=pending, **endpoint)
        self.assertEqual(engine.cfg.path.read_bytes(), prior_cfg)
        self.assertEqual(inventory(), prior_inventory)

        pending = retry()
        post("confirm", 403, receipt=pending, token="read-only-fixture", **endpoint)
        post("confirm", 409, receipt=pending, **dict(endpoint, host="192.0.2.79"))
        # Save identical ordinary configuration to advance the revision alone.
        engine.cfg.save(engine.cfg.get())
        exact_saved = engine.cfg.path.read_bytes()
        post("confirm", 409, receipt=pending, **endpoint)
        pending = retry()
        with patch.object(engine.cfg, "_replace_config", side_effect=OSError("synthetic save failure")):
            with self.assertLogs("netcheck", level="WARNING") as logs:
                self.assertEqual(post("confirm", 500, receipt=pending, **endpoint),
                                 {"status": "unverified"})
        self.assertNotIn(canary, "\n".join(logs.output))
        post("confirm", 409, receipt=pending, **endpoint)
        self.assertEqual(engine.cfg.path.read_bytes(), exact_saved)
        self.assertEqual(inventory(), prior_inventory)
        self.assertEqual(engine.store.get_run(case.run), prior_run)
        self.assertEqual(request("GET", report_path), (200, report))
        self.assertNotIn(canary.encode(), report + exact_saved)
        self.assertEqual(calls, [(endpoint["host"], u) for u in ("fixture", "temporary")]*3)
