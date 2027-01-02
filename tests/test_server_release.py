"""Regression tests for application boundaries and device identity."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import Mock, patch

from nc.collector import IncompleteOutput, NetmikoSession, strip_echo_and_prompt
from nc.config import ConfigError, ConfigStore, validate
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.secure import Redactor
from nc.server import App
from tests.test_collection_stability import Clock, Channel


class SharedCredentialWrites(TestCase):
    def setUp(self):
        self.creds = CredentialStore(persistent=False)
        self.creds.set("shared", Credential("fixture", "first"), False)
        self.addCleanup(self.creds.clear, "shared")
        self.engine = Engine(Mock(), Mock(), self.creds, Mock())
        self.app = App(self.engine, Path("."))
        self.save = {"profile": "shared", "username": "replacement", "password": "second"}
        self.clear = {"profile": "shared", "clear": True}

    def versioned(self, body):
        return {**body, "credential_version": self.creds.edit_snapshot()["credential_version"]}

    def test_stale_account_version_never_saves_or_clears_even_when_name_is_unchanged(self):
        old = self.versioned(self.save)
        changed = dict(old, username="fixture", password="updated")
        code, reply = self.app.handle_post("/api/credentials", changed)
        self.assertEqual(code, 200)
        self.assertNotEqual(reply["credential_version"], old["credential_version"])
        self.assertNotIn("updated", str(reply))
        code, error = self.app.handle_post("/api/check", {"credential_version": old["credential_version"]})
        self.assertEqual((code, error["status"]), (409, "credential_changed"))
        self.assertFalse(self.engine.running)
        for body in (old, self.clear, dict(old, clear=True), dict(old, profile="aruba")):
            code, error = self.app.handle_post("/api/credentials", body)
            self.assertEqual((code, error["status"]), (409, "credential_changed"))
            self.assertEqual(self.creds.get(), Credential("fixture", "updated"))
        self.assertEqual(self.app.handle_post("/api/credentials", self.versioned(self.clear))[0], 200)
        self.assertEqual(self.app.handle_post("/api/credentials", changed)[0], 409)
        self.assertIsNone(self.creds.get())

    def test_save_and_clear_wait_for_explicit_retry_after_each_kind_of_check(self):
        before = self.creds.review_shared()
        for trigger in ("manual", "auto", "device-recheck"):
            with self.subTest(trigger=trigger):
                def during_check(*args):
                    return [self.app.handle_post("/api/credentials", {**body, "profile": profile})
                            for profile in ("shared", "backbone", "aruba")
                            for body in (self.save, self.clear)]

                with patch.object(self.engine, "_run", during_check):
                    responses = self.engine.run_blocking(trigger)
                for status, reply in responses:
                    self.assertEqual(status, 409)
                    self.assertIn("점검", reply["error"])
                self.assertEqual(self.creds.review_shared(), before)
        self.assertEqual(self.app.handle_post("/api/credentials", self.versioned(self.save))[0], 200)
        self.assertEqual(self.creds.get().username, "replacement")
        self.assertEqual(self.app.handle_post("/api/credentials", self.versioned(self.clear))[0], 200)
        self.assertIsNone(self.creds.get())

    def test_automatic_check_waits_for_an_admitted_credential_write(self):
        for action, body in (("set", self.save), ("clear", self.clear)):
            with self.subTest(action=action), ThreadPoolExecutor(2) as pool:
                writing, release, starting = Event(), Event(), Event()
                original = getattr(self.creds, action)

                def delayed_write(*args):
                    writing.set()
                    if not release.wait(5):
                        raise TimeoutError("credential write was not released")
                    return original(*args)

                def start():
                    starting.set()
                    return self.engine.run_blocking("auto")

                with patch.object(self.creds, action, delayed_write), patch.object(
                        self.engine, "_run", lambda *_: self.creds.review_shared()):
                    try:
                        write = pool.submit(self.app.handle_post, "/api/credentials", self.versioned(body))
                        self.assertTrue(writing.wait(5))
                        check = pool.submit(start)
                        self.assertTrue(starting.wait(5))
                        self.assertFalse(check.done())
                    finally:
                        release.set()
                    self.assertEqual(write.result(5)[0], 200)
                    self.assertEqual(check.result(5), self.creds.review_shared())


class Boundaries(TestCase):
    def test_identity_changes_only_when_replacing_device(self):
        with TemporaryDirectory() as tmp:
            store = ConfigStore(Path(tmp) / "settings.json")
            cfg = store.save({"devices": [{"id": "bb", "role": "BB", "host": "192.0.2.1"}]})
            cfg["devices"][0]["name"] = "renamed"
            self.assertEqual(store.save(cfg)["devices"][0]["id"], "bb")
            cfg["devices"][0]["host"] = "192.0.2.2"
            saved = store.save(cfg)
            self.assertNotEqual(saved["devices"][0]["id"], "bb")
            self.assertEqual(ConfigStore(store.path).get(), saved)
            saved["devices"][0]["role"] = "WLC"
            self.assertNotEqual(store.save(saved)["devices"][0]["id"], saved["devices"][0]["id"])

    def test_invalid_thresholds_rejected_and_legacy_profiles_load(self):
        for key, value in (("cpu_crit", 101), ("mem_warn", -0.1), ("client_ratio_pct", "inf"),
                           ("client_min_total", 1.3), ("crc_min", 0), ("cpu_warn", True)):
            with self.subTest(key=key):
                cfg = {"thresholds": {key: value}}
                with self.assertRaises(ConfigError):
                    validate(cfg)
                self.assertEqual(validate(cfg, loading=True)["thresholds"][key], validate({})["thresholds"][key])

    def test_no_reset_during_run_and_gate_released_after_exception(self):
        storage = Mock()
        engine = Engine(Mock(), storage, Mock(), Mock())
        app = App(engine, Path("."))
        engine.running = True
        for path in ("admin/clear", "admin/clear_all", "baseline/reset", "vrrp/ack"):
            self.assertEqual(app.handle_post("/api/" + path, {})[0], 409)
        self.assertEqual(storage.mock_calls, [])
        engine.running = False
        storage.reset_baseline.side_effect = OSError
        with self.assertRaises(OSError):
            app.handle_post("/api/baseline/reset", {})
        self.assertFalse(engine._admin_busy)
        engine.start_check = Mock(side_effect=lambda trigger: not engine._admin_busy)
        storage.ack_vrrp_if_current.return_value = ["bb"]
        self.assertTrue(app.handle_post("/api/vrrp/ack", {"recheck": True, "revision": "0:0:0"})[1]["recheck"])

    def test_vrrp_page_filter_and_bounds(self):
        storage = Mock()
        app = App(Engine(Mock(), storage, Mock(), Mock()), Path("."))
        app.handle_get("/api/vrrp", {"limit": "999", "offset": "300", "open": "1"})
        storage.vrrp_page.assert_called_once_with(500, offset=300, unacked_only=True)
        for query in ({"offset": "-1"}, {"offset": str(2**63)}, {"open": "yes"}):
            with self.assertRaises(ValueError):
                app.handle_get("/api/vrrp", query)

    def test_pending_confirmation_and_silence_are_not_success(self):
        for line in ("[Y/N]", "[N/Y]", "[yes/no]", "[confirm]", "[Error]",
                     "Permission denied: clear statistics global", "clear statistics global [confirm]"):
            self.assertEqual(strip_echo_and_prompt(line, "clear statistics global"), line)
        clock = Clock()
        with patch("nc.collector.time", clock):
            with self.assertRaises(IncompleteOutput):
                NetmikoSession(Channel("reset counters interface"), timing=True).run("reset counters interface", 15)

    def test_cli_measurements_preserved_and_secrets_hidden(self):
        redact = Redactor()
        for name, row in (("admin", "Admin State UP, VR State MASTER"),
                          ("user", "user 7.2%, system 9.1%, idle 83.7%")):
            redact.set_account(name, "secret-123")
            self.assertEqual(redact(row), row)
            self.assertEqual(redact(f"login: {name} password: secret-123"), "login: **** password: ****")
            redact.set_account("tester", name)
            self.assertNotIn(name, redact(row).lower())
