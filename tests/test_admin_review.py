"""Counter resets use only the run, endpoints and commands the operator reviewed."""
from pathlib import Path
import unittest
from unittest.mock import Mock

from nc.config import validate
from nc.evaluate import evaluate_run
from nc.server import App
from tests.test_stability_followup_admin import FIRST, setup


class AdminReviewTests(unittest.TestCase):
    def make_app(self, template="reset counters interface {target}"):
        eng, store, session = setup({"reset counters interface": "", f"reset counters interface {FIRST}": ""}, template)
        eng.cfg.data["devices"][0].update(host="192.0.2.1", port=22, protocol="ssh")
        store.run["devices"]["bb"].update(connected=True, host="192.0.2.1")
        eng.driver.open = Mock(wraps=eng.driver.open)
        eng.start_check = Mock()
        return App(eng, Path("web")), store, session

    def request_for(self, bulk):
        return ("/api/admin/clear_all", {"run_id": 7}) if bulk else (
            "/api/admin/clear", {"run_id": 7, "device": "bb", "key": "crc", "target": FIRST})

    def test_only_reviewed_current_plan_can_open_devices(self):
        for bulk in (False, True):
            with self.subTest(bulk=bulk):
                app, store, session = self.make_app()
                path, body = self.request_for(bulk)
                for invalid in ({}, body, dict(body, review={})):
                    self.assertGreaterEqual(app.handle_post(path, invalid)[0], 400)
                code, result = app.handle_post(path, dict(body, preview=True, recheck=True))
                self.assertEqual(code, 200)
                review = result["review"]
                self.assertEqual(review["run_id"], 7)
                device = review["devices"][0]
                self.assertEqual((device["id"], device["host"], device["port"]), ("bb", "192.0.2.1", 22))
                command = "reset counters interface" if bulk else f"reset counters interface {FIRST}"
                self.assertEqual(device["commands"], [command])
                self.assertFalse(store.events)
                app.engine.driver.open.assert_not_called()
                app.engine.start_check.assert_not_called()
                self.assertEqual(app.handle_post(path, dict(body, review=review))[0], 200)
                self.assertEqual(session.commands, [command])

    def test_stale_run_configuration_or_device_set_rejects_entire_reset(self):
        for bulk in (False, True):
            changes = ("run", "host", "port", "template", "enabled", "extra_device" if bulk else "target")
            for change in changes:
                with self.subTest(bulk=bulk, change=change):
                    app, store, _ = self.make_app()
                    path, body = self.request_for(bulk)
                    _, preview = app.handle_post(path, dict(body, preview=True))
                    cfg = app.engine.cfg.data
                    device = cfg["devices"][0]
                    if change == "run":
                        store.run["id"] += 1
                    elif change == "template":
                        cfg["admin_clear"]["crc_comware"] = ""
                    elif change == "target":
                        store.run["devices"]["bb"]["checks"][0]["items"] = []
                    elif change == "extra_device":
                        cfg["devices"].append(dict(device, id="bb2", host="192.0.2.2"))
                        store.run["devices"]["bb2"] = {"connected": True}
                    else:
                        device[change] = {"host": "192.0.2.99", "port": 2222, "enabled": False}[change]
                    code, result = app.handle_post(path, dict(body, review=preview["review"], recheck=True))
                    self.assertEqual(code, 409, result)
                    app.engine.driver.open.assert_not_called()
                    app.engine.start_check.assert_not_called()
                    self.assertEqual(store.events, [])

    def test_explicit_telnet_driver_requires_matching_review_transport(self):
        for bulk in (False, True):
            with self.subTest(bulk=bulk):
                app, _, session = self.make_app()
                dev = app.engine.cfg.data["devices"][0]
                dev.update(device_type="hp_comware_telnet", protocol="ssh", port=2323)
                path, body = self.request_for(bulk)
                self.assertEqual(app.handle_post(path, dict(body, preview=True))[0], 409)
                app.engine.driver.open.assert_not_called()
                dev["protocol"] = "telnet"
                code, result = app.handle_post(path, dict(body, preview=True))
                self.assertEqual(code, 200, result)
                review = result["review"]
                self.assertEqual(review["devices"][0]["protocol"], "telnet")
                self.assertEqual(review["devices"][0]["port"], 2323)
                self.assertEqual(app.handle_post(path, dict(body, review=review))[0], 200)
                self.assertEqual(len(session.commands), 1)

    def test_run_captures_the_configured_port(self):
        cfg = validate({"devices": [{"id": "bb", "role": "BB", "host": "192.0.2.1", "port": 2222}]})
        run, _ = evaluate_run(cfg, {}, {}, {}, {})
        self.assertEqual(run["devices"]["bb"]["port"], 2222)

    def test_new_run_with_reassigned_port_requires_fresh_check(self):
        app, store, _ = self.make_app()
        store.run["devices"]["bb"]["port"] = 22
        app.engine.cfg.data["devices"][0]["port"] = 2222
        path, body = self.request_for(True)
        self.assertEqual(app.handle_post(path, dict(body, preview=True))[0], 409)
        app.engine.driver.open.assert_not_called()

    def test_reassigned_device_id_cannot_reuse_measurements_from_another_host(self):
        for bulk in (False, True):
            with self.subTest(bulk=bulk):
                app, store, _ = self.make_app()
                path, body = self.request_for(bulk)
                app.engine.cfg.data["devices"][0]["host"] = "192.0.2.99"
                code, result = app.handle_post(path, dict(body, preview=True))
                self.assertEqual(code, 409, result)
                app.engine.driver.open.assert_not_called()
                self.assertEqual(store.events, [])

    def test_software_only_ack_is_also_bound_to_the_reviewed_run(self):
        app, store, _ = self.make_app(template="")
        path, body = self.request_for(False)
        _, preview = app.handle_post(path, dict(body, preview=True))
        review = preview["review"]
        self.assertEqual(review["devices"][0]["commands"], [])
        store.run["id"] += 1
        self.assertEqual(app.handle_post(path, dict(body, review=review))[0], 409)
        self.assertEqual(store.baseline["bb"]["crc_ack"][FIRST], 10)
        app.engine.driver.open.assert_not_called()
