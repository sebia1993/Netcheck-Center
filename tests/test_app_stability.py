"""Application identity, one-shot failure, diagnostic masking and socket ownership."""
import io
import json
import logging
import os
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import app as entry
from nc.credentials import Credential, CredentialStore
from nc.remote import local_ips
from nc.secure import redact
from nc.server import App
from tests.test_vrrp_stability import make


class BuildIdentity(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_resource_build_metadata_loads_and_rejects_malformed_values(self):
        with tempfile.TemporaryDirectory() as directory:
            resource = Path(directory)
            self.assertEqual(entry.load_build_info(resource), {})
            metadata = {"version": "1.6.19-rc1", "commit": "a" * 40}
            (resource / "build-info.json").write_text(json.dumps(metadata), encoding="utf-8")
            self.assertEqual(entry.load_build_info(resource), metadata)
            for malformed in ("not json", "[]", '{"version": [], "commit": {}}'):
                (resource / "build-info.json").write_text(malformed, encoding="utf-8")
                self.assertEqual(entry.load_build_info(resource), {})

    def test_state_exposes_build_commit_and_constructor_remains_compatible(self):
        with tempfile.TemporaryDirectory() as directory:
            eng, _ = make(Path(directory))
            try:
                app = App(eng, Path(directory), version="1.6.19-rc1", build_commit="a" * 40)
                code, state = app.handle_get("/api/state", {})
                self.assertEqual(code, 200)
                self.assertEqual(state["build_commit"], "a" * 40)
                self.assertEqual(state["version"], "1.6.19-rc1")
                self.assertEqual(App(eng, Path(directory), False, "old-caller").state()["build_commit"], "")
            finally:
                eng.store._db.close()

    def test_startup_uses_packaged_identity_and_preserves_version_override(self):
        class ReachedServer(Exception):
            pass
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build-info.json").write_text(json.dumps({
                "version": "1.6.19-rc1", "commit": "a" * 40}), encoding="utf-8")
            for override, expected in (("", "1.6.19-rc1"), ("old-ci-version", "old-ci-version")):
                with self.subTest(override=override):
                    observed = {}
                    def reach_server(app, host, port):
                        observed.update(version=app.version, commit=app.build_commit)
                        raise ReachedServer()
                    store = Mock()
                    store.list_runs.return_value = [{"id": 1}]
                    with patch.object(entry, "base_dirs", return_value=(root, root)), \
                            patch.object(entry, "open_store", return_value=store), \
                            patch.object(entry, "Engine"), \
                            patch.object(entry, "serve", side_effect=reach_server), \
                            patch.object(entry, "RotatingFileHandler", return_value=logging.NullHandler()), \
                            patch.object(entry.logging, "basicConfig"), \
                            patch("nc.credentials._keyring", return_value=None), \
                            patch.dict(os.environ, {"NC_VERSION_OVERRIDE": override}), \
                            patch("sys.argv", ["app.py", "--demo", "--no-browser"]):
                        with self.assertRaises(ReachedServer):
                            entry.main()
                    self.assertEqual(observed, {"version": expected, "commit": "a" * 40})


class CheckOnceFailure(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_failed_run_is_nonzero_and_never_prints_previous_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Mock()
            store.list_runs.return_value = [{"id": 1}]
            store.get_run.return_value = {"summary": {"previous_success": True}}
            engine = Mock()
            engine.run_bounded.return_value = None
            engine.last_error = "current check failed"
            output = io.StringIO()
            with patch.object(entry, "base_dirs", return_value=(root, root)), \
                    patch.object(entry, "open_store", return_value=store), \
                    patch.object(entry, "Engine", return_value=engine), \
                    patch.object(entry, "RotatingFileHandler", return_value=logging.NullHandler()), \
                    patch.object(entry.logging, "basicConfig"), \
                    patch("nc.credentials._keyring", return_value=None), \
                    patch("sys.argv", ["app.py", "--demo", "--check-once"]), redirect_stdout(output):
                status = entry.main()
            self.assertNotEqual(status, 0)
            engine.run_bounded.assert_called_once_with("manual")
            self.assertNotIn("previous_success", output.getvalue())
            self.assertIn("실패", output.getvalue())

    def test_demo_startup_never_accesses_or_changes_production_vault(self):
        class Vault:
            def __init__(self):
                self.entries = {key: 'plain1:{"u":"real_operator","p":"real_password"}'
                                for key in ("shared", "backbone", "aruba")}
            def get_password(self, service, key):
                return self.entries.get(key)
            def set_password(self, service, key, value):
                self.entries[key] = value
            def delete_password(self, service, key):
                self.entries.pop(key, None)
        vault = Vault()
        original = dict(vault.entries)
        accesses = []
        def keyring():
            accesses.append(True)
            return vault
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Mock()
            store.list_runs.return_value = [{"id": 1}]
            store.get_run.return_value = {"summary": {"demo": True}}
            engine = Mock()
            engine.run_bounded.return_value = 2
            with patch.object(entry, "base_dirs", return_value=(root, root)), \
                    patch.object(entry, "open_store", return_value=store), \
                    patch.object(entry, "Engine", return_value=engine), \
                    patch.object(entry, "RotatingFileHandler", return_value=logging.NullHandler()), \
                    patch.object(entry.logging, "basicConfig"), \
                    patch("nc.credentials._keyring", side_effect=keyring), \
                    patch("sys.argv", ["app.py", "--demo", "--check-once"]), redirect_stdout(io.StringIO()):
                self.assertEqual(entry.main(), 0)
            self.assertEqual(vault.entries, original)
            self.assertEqual(accesses, [])

    def test_memory_only_account_mode_never_touches_vault_for_any_lifecycle_operation(self):
        accesses = []
        def unavailable():
            accesses.append(True)
            raise AssertionError("memory-only credentials must never query the vault")
        with patch("nc.credentials._keyring", side_effect=unavailable):
            store = CredentialStore(persistent=False)
            self.assertFalse(store.keyring_available)
            store.load_saved(["shared"])
            self.assertIsNone(store.get())
            account = Credential("demo_operator", "demo_password")
            self.assertIsNone(store.set("shared", account, False))
            self.assertEqual(store.get(), account)
            self.assertIsInstance(store.set("shared", account, True), str)
            self.assertFalse(store.status()["shared"]["remembered"])
            self.assertIsNone(store.forget_saved("shared"))
            self.assertIsNone(store.clear("shared"))
            self.assertIsNone(store.get())
            self.assertEqual(accesses, [])


class DiagnosticAccountSnapshot(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_diagnostic_reply_masks_captured_account_after_clear(self):
        with tempfile.TemporaryDirectory() as directory:
            eng, _ = make(Path(directory))
            eng.demo = False
            # Inject a legacy credential so diagnostics also masks enable secrets.
            account = Credential("audit_operator", "audit_password", "audit_enable_secret")
            def changed_account(device, captured, ssh):
                self.assertEqual(captured, account)
                eng.creds.clear("shared")
                return {"ok": False, "steps": [{"detail": "audit_operator audit_password audit_enable_secret"}],
                        "log": "audit_password", "copy_text": "audit_enable_secret", "summary": "failed"}
            try:
                with patch.object(eng.creds, "review_shared", return_value=(account, 1)), \
                        patch("nc.diagnose.diagnose", side_effect=changed_account), \
                        patch("nc.credentials._keyring", return_value=None):
                    code, result = App(eng, Path(directory)).handle_post("/api/diagnose", {
                        "device": eng.cfg.get()["devices"][0]["id"]})
                self.assertEqual(code, 200)
                self.assertFalse(result["ok"])
                text = json.dumps(result)
                for secret in (account.username, account.password, account.secret):
                    self.assertNotIn(secret, text)
                self.assertIn("****", text)
            finally:
                eng.store._db.close()

    def test_diagnostic_error_masks_captured_account_after_clear(self):
        with tempfile.TemporaryDirectory() as directory:
            eng, _ = make(Path(directory))
            eng.demo = False
            account = Credential("audit_operator", "quoted\"password\\\n", "audit_enable_secret")
            def changed_account(*args):
                eng.creds.clear("shared")
                raise RuntimeError(account.password + account.secret)
            try:
                with patch.object(eng.creds, "review_shared", return_value=(account, 1)), \
                        patch("nc.diagnose.diagnose", side_effect=changed_account), \
                        patch("nc.credentials._keyring", return_value=None), \
                        self.assertLogs("netcheck", level="ERROR") as logs:
                    code, result = App(eng, Path(directory)).handle_post("/api/diagnose", {
                        "device": eng.cfg.get()["devices"][0]["id"]})
                self.assertEqual(code, 500)
                self.assertIn("****", result["error"])
                for text in [result["error"], *logs.output]:
                    self.assertNotIn(account.password, text)
                    self.assertNotIn(account.secret, text)
            finally:
                eng.store._db.close()

    def test_diagnostic_strings_are_masked_before_json_escaping(self):
        with tempfile.TemporaryDirectory() as directory:
            eng, _ = make(Path(directory))
            eng.demo = False
            account = Credential("audit_operator", "quoted\"password\\\n")
            try:
                with patch.object(eng.creds, "review_shared", return_value=(account, 1)), \
                        patch("nc.diagnose.diagnose", return_value={"ok": True, "log": account.password}):
                    code, result = App(eng, Path(directory)).handle_post("/api/diagnose", {
                        "device": eng.cfg.get()["devices"][0]["id"]})
                self.assertEqual(code, 200)
                self.assertEqual(result, {"ok": True, "log": "****"})
            finally:
                eng.store._db.close()


    def test_diagnostic_real_snapshot_masks_after_live_account_clear(self):
        for failed in (False, True):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as directory:
                eng, _ = make(Path(directory))
                eng.demo = False
                account = Credential("synthetic-live-operator", 'synthetic-"quoted"\\-password')
                eng.creds.set("shared", account, False)
                def changed_account(device, captured, ssh):
                    self.assertEqual(captured, account)
                    eng.creds.clear("shared")
                    if failed:
                        raise RuntimeError(captured.password)
                    return {"ok": True, "log": captured.password, "nested": [captured.username]}
                try:
                    with patch("nc.diagnose.diagnose", side_effect=changed_account):
                        code, result = App(eng, Path(directory)).handle_post("/api/diagnose", {
                            "device": eng.cfg.get()["devices"][0]["id"]})
                    self.assertEqual(code, 500 if failed else 200)
                    self.assertIsNone(eng.creds.get())
                    text = repr(result)
                    self.assertNotIn(account.username, text)
                    self.assertNotIn(account.password, text)
                    self.assertIn("****", text)
                finally:
                    eng.store._db.close()


class LocalAddressSocket(unittest.TestCase):
    def test_route_failure_closes_udp_socket_and_keeps_hostname_fallback(self):
        class NoRouteSocket(socket.socket):
            def connect(self, address):
                raise OSError("synthetic no route")
        udp = NoRouteSocket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            fallback = [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.25", 0))]
            with patch("nc.remote.socket.socket", return_value=udp), \
                    patch("nc.remote.socket.getaddrinfo", return_value=fallback):
                self.assertEqual(local_ips(), ["192.0.2.25"])
            self.assertEqual(udp.fileno(), -1)
        finally:
            udp.close()


if __name__ == "__main__":
    unittest.main()
