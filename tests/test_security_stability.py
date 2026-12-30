"""First-launch keys, saved account lifecycle and exception-log regressions."""
import io
import errno
import json
import logging
import multiprocessing
import os
import tempfile
import threading
import time
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from nc.credentials import Credential, CredentialStore, SERVICE
from nc.secure import KeyUnavailable, RedactLogFilter, load_or_create_key, protect_text, redact


def _slow_key_random(real_random, size):
    if size == 32:
        time.sleep(0.2)
    return real_random(size)


def _key_process(path, ready, start, results):
    """Spawn-compatible worker; delay entropy so first launches overlap."""
    ready.put(True)
    if not start.wait(15):
        results.put(("error", "start timed out"))
        return
    real_random = os.urandom
    try:
        with patch("nc.secure.os.urandom", side_effect=lambda n: _slow_key_random(real_random, n)):
            cipher = load_or_create_key(Path(path))
        results.put(("ok", cipher.enc(b"first-launch result")))
    except Exception as exc:
        results.put(("error", type(exc).__name__))


class Vault:
    def __init__(self, entries=None, fail_delete=(), fail_save=False):
        self.entries = dict(entries or {})
        self.fail_delete = set(fail_delete)
        self.fail_save = fail_save

    def get_password(self, service, profile):
        assert service == SERVICE
        return self.entries.get(profile)

    def set_password(self, service, profile, value):
        assert service == SERVICE
        if self.fail_save:
            raise OSError("vault unavailable")
        self.entries[profile] = value

    def delete_password(self, service, profile):
        assert service == SERVICE
        if profile in self.fail_delete:
            raise OSError("vault unavailable")
        if profile not in self.entries:
            raise ValueError("not saved")
        del self.entries[profile]


def _saved(user="old_operator", password="old_password"):
    return protect_text(json.dumps({"u": user, "p": password}))


class FirstLaunchKeys(unittest.TestCase):
    def test_windows_lock_retries_without_reading_another_process_locked_byte(self):
        # Windows byte locks deny reads as well as writes. Model that boundary
        # here; native Windows CI also runs the real spawned-process regression.
        state = {"acquired": False, "attempts": 0}
        original_fdopen = os.fdopen
        class GuardedFile:
            def __init__(self, file):
                self.file = file
            def __enter__(self):
                self.file.__enter__()
                return self
            def __exit__(self, *args):
                return self.file.__exit__(*args)
            def __getattr__(self, name):
                return getattr(self.file, name)
            def read(self, *args):
                if not state["acquired"]:
                    raise PermissionError(errno.EACCES, "byte owned by another process")
                return self.file.read(*args)
            def write(self, *args):
                if not state["acquired"]:
                    raise PermissionError(errno.EACCES, "byte owned by another process")
                return self.file.write(*args)
        def locking(fd, mode, count):
            self.assertEqual(count, 1)
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            if mode == 1:
                state["attempts"] += 1
                if state["attempts"] == 1:
                    raise PermissionError(errno.EACCES, "synthetic lock contention")
                state["acquired"] = True
            else:
                self.assertTrue(state["acquired"])
                state["acquired"] = False
        msvcrt = types.SimpleNamespace(LK_NBLCK=1, LK_UNLCK=2, locking=locking)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "db.key"
            with patch("nc.secure.sys", types.SimpleNamespace(platform="win32")), \
                    patch("nc.secure.dpapi_available", return_value=False), \
                    patch.dict("sys.modules", {"msvcrt": msvcrt}), \
                    patch("nc.secure.os.fdopen", side_effect=lambda *a, **kw: GuardedFile(original_fdopen(*a, **kw))):
                cipher = load_or_create_key(path)
            self.assertEqual(state, {"acquired": False, "attempts": 2})
            self.assertEqual(cipher.dec(cipher.enc(b"first Windows-launch result")), b"first Windows-launch result")

    def test_existing_plain_key_is_preserved_and_invalid_key_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "db.key"
            original = b"PLAIN1" + b"K" * 32
            path.write_bytes(original)
            first = load_or_create_key(path)
            self.assertEqual(load_or_create_key(path).dec(first.enc(b"existing result")), b"existing result")
            self.assertEqual(path.read_bytes(), original)
            path.write_bytes(b"not-a-key")
            with self.assertRaises(KeyUnavailable):
                load_or_create_key(path)
            self.assertEqual(path.read_bytes(), b"not-a-key")

    def test_dpapi_envelope_requires_original_256_bit_key(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "db.key"
            path.write_bytes(b"DPAPI1protected-key")
            with patch("nc.secure.dpapi_available", return_value=True), patch("nc.secure._dpapi", return_value=b"K" * 16):
                with self.assertRaises(KeyUnavailable):
                    load_or_create_key(path)
            self.assertEqual(path.read_bytes(), b"DPAPI1protected-key")

    def test_concurrent_threads_reopen_every_first_launch_result(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "db.key"
            start = threading.Event()
            real_random = os.urandom
            def open_key(_):
                start.wait(5)
                return load_or_create_key(path)
            with patch("nc.secure.os.urandom", side_effect=lambda n: _slow_key_random(real_random, n)):
                with ThreadPoolExecutor(max_workers=6) as pool:
                    futures = [pool.submit(open_key, i) for i in range(6)]
                    start.set()
                    results = [future.result(timeout=10) for future in futures]
            reopened = load_or_create_key(path)
            for cipher in results:
                self.assertEqual(reopened.dec(cipher.enc(b"thread result")), b"thread result")

    def test_spawned_processes_reopen_every_first_launch_result(self):
        ctx = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "db.key"
            ready, results, start = ctx.Queue(), ctx.Queue(), ctx.Event()
            workers = [ctx.Process(target=_key_process, args=(str(path), ready, start, results)) for _ in range(5)]
            try:
                for worker in workers:
                    worker.start()
                for _ in workers:
                    self.assertTrue(ready.get(timeout=20))
                start.set()
                outcome = [results.get(timeout=20) for _ in workers]
                for worker in workers:
                    worker.join(10)
                    self.assertEqual(worker.exitcode, 0)
                self.assertEqual([kind for kind, _ in outcome], ["ok"] * len(workers), outcome)
                reopened = load_or_create_key(path)
                for _, blob in outcome:
                    self.assertEqual(reopened.dec(blob), b"first-launch result")
            finally:
                start.set()
                for worker in workers:
                    if worker.is_alive():
                        worker.terminate()
                    worker.join(10)
                ready.close()
                results.close()


class SavedCredentialLifecycle(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_model_approval_epoch_is_stable_only_for_remembered_credential(self):
        vault=Vault({})
        with patch("nc.credentials._keyring",return_value=vault):
            first=CredentialStore()
            first.set("shared",Credential("fixture","fixture-password"),True)
            epoch=first.model_approval_epoch()
            self.assertRegex(epoch,r"^[a-f0-9]{32}$")
            self.assertNotIn(epoch,str(first.status()))
            second=CredentialStore();second.load_saved(["shared"])
            self.assertEqual(second.model_approval_epoch(),epoch)
            second.set("shared",Credential("fixture","different"),True)
            self.assertNotEqual(second.model_approval_epoch(),epoch)
            third=CredentialStore();third.load_saved(["shared"])
            self.assertEqual(third.model_approval_epoch(),second.model_approval_epoch())
            third.set("shared",Credential("fixture","session-only"),False)
            self.assertNotEqual(third.model_approval_epoch(),second.model_approval_epoch())
            fourth=CredentialStore();fourth.load_saved(["shared"])
            self.assertIsNone(fourth.model_approval_epoch())

    def test_migration_removes_obsolete_profiles_before_opt_out_and_restart(self):
        vault = Vault({"backbone": _saved(), "aruba": _saved("other_operator")})
        with patch("nc.credentials._keyring", return_value=vault):
            store = CredentialStore()
            store.load_saved(["shared"])
            self.assertEqual(store.get().username, "old_operator")
            self.assertEqual(set(vault.entries), {"shared"})
            self.assertIsNone(store.set("shared", Credential("new_operator", "new_password"), False))
            restarted = CredentialStore()
            restarted.load_saved(["shared"])
            self.assertIsNone(restarted.get())

    def test_opt_out_removes_all_legacy_profiles_even_without_loading(self):
        vault = Vault({name: _saved() for name in ("shared", "backbone", "aruba")})
        with patch("nc.credentials._keyring", return_value=vault):
            store = CredentialStore()
            self.assertIsNone(store.set("shared", Credential("new_operator", "new_password"), False))
            self.assertEqual(vault.entries, {})

    def test_malformed_saved_values_are_skipped_for_valid_legacy_account(self):
        for raw in ("[]", "null", "42", '"string"', '{"u": [], "p": {}}',
                    '{"u": "user", "p": 123}', '{"u": null, "p": "password"}',
                    '{"u": "", "p": "password"}', [], {"u": "user"}, 42):
            with self.subTest(raw=raw):
                vault = Vault({"shared": raw, "backbone": _saved()})
                with patch("nc.credentials._keyring", return_value=vault):
                    store = CredentialStore()
                    store.load_saved(["shared"])
                    self.assertEqual(store.get(), Credential("old_operator", "old_password"))

    def test_failed_migration_preserves_only_copy_of_saved_account(self):
        vault = Vault({"backbone": _saved()}, fail_save=True)
        with patch("nc.credentials._keyring", return_value=vault):
            store = CredentialStore()
            store.load_saved(["shared"])
            self.assertEqual(store.get().username, "old_operator")
            self.assertEqual(set(vault.entries), {"backbone"})
            self.assertTrue(store.status()["shared"]["remembered"])

    def test_failed_opt_out_reports_saved_credential_still_present(self):
        vault = Vault({"shared": _saved()}, fail_delete={"shared"})
        with patch("nc.credentials._keyring", return_value=vault):
            store = CredentialStore()
            store.load_saved(["shared"])
            warning = store.set("shared", Credential("new_operator", "new_password"), False)
            self.assertIsInstance(warning, str)
            self.assertTrue(store.status()["shared"]["remembered"])
            self.assertIn("shared", vault.entries)

    def test_clear_removes_memory_and_reports_failed_legacy_deletion(self):
        vault = Vault({"backbone": _saved()}, fail_delete={"backbone"})
        with patch("nc.credentials._keyring", return_value=vault):
            store = CredentialStore()
            warning = store.clear("shared")
            self.assertIsInstance(warning, str)
            self.assertIsNone(store.get())
            self.assertIn("backbone", vault.entries)

    def test_unavailable_vault_does_not_claim_saved_account_was_forgotten(self):
        vault = Vault({"shared": _saved()})
        store = CredentialStore()
        with patch("nc.credentials._keyring", return_value=vault):
            store.load_saved(["shared"])
        with patch("nc.credentials._keyring", return_value=None):
            self.assertIsInstance(store.forget_saved("shared"), str)
            self.assertTrue(store.status()["shared"]["remembered"])

    def test_fresh_unavailable_vault_warns_that_old_account_may_return_after_restart(self):
        vault = Vault({name: _saved() for name in ("shared", "backbone", "aruba")})
        store = CredentialStore()
        with patch("nc.credentials._keyring", return_value=None):
            store.load_saved(["shared"])
            warning = store.set("shared", Credential("new_operator", "new_password"), False)
            self.assertIsInstance(warning, str)
            self.assertTrue(store.status()["shared"]["remembered"])
        with patch("nc.credentials._keyring", return_value=vault):
            restarted = CredentialStore()
            restarted.load_saved(["shared"])
            self.assertEqual(restarted.get(), Credential("old_operator", "old_password"))


class ExceptionLogMasking(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_exception_chain_stack_and_cached_exception_are_masked(self):
        redact.set_account("saved_operator", "PrivatePassword!")
        output = io.StringIO()
        handler = logging.StreamHandler(output)
        handler.addFilter(RedactLogFilter())
        logger = logging.Logger("security-regression")
        logger.addHandler(handler)
        try:
            try:
                raise ValueError("auth rejected saved_operator PrivatePassword!")
            except ValueError as cause:
                raise RuntimeError("PrivatePassword! follow-up") from cause
        except RuntimeError:
            logger.exception("connect %s", "saved_operator", stack_info=True)
        text = output.getvalue()
        self.assertNotIn("saved_operator", text)
        self.assertNotIn("PrivatePassword!", text)
        self.assertIn("ValueError", text)
        self.assertIn("RuntimeError", text)
        self.assertIn("Traceback", text)
        record = logging.LogRecord("cached", logging.ERROR, __file__, 1, "cached", (), None)
        record.exc_text = "ValueError: PrivatePassword! saved_operator"
        record.stack_info = "saved_operator PrivatePassword! stack"
        RedactLogFilter().filter(record)
        self.assertNotIn("PrivatePassword!", logging.Formatter().format(record))
        self.assertNotIn("saved_operator", logging.Formatter().format(record))

    def test_custom_exception_formatter_is_preserved(self):
        class CustomFormatter(logging.Formatter):
            def formatException(self, exc_info):
                return "CUSTOM TRACE " + super().formatException(exc_info)
        redact.set_account("saved_operator", "PrivatePassword!")
        formatter = CustomFormatter("%(levelname)s %(message)s")
        try:
            raise ValueError("PrivatePassword!")
        except ValueError:
            import sys
            record = logging.LogRecord("custom", logging.ERROR, __file__, 1,
                                       "account %s", ("saved_operator",), sys.exc_info())
        RedactLogFilter(formatter).filter(record)
        text = formatter.format(record)
        self.assertIn("ERROR account ****", text)
        self.assertIn("CUSTOM TRACE", text)
        self.assertNotIn("PrivatePassword!", text)

    def test_malformed_message_does_not_expose_arguments_in_logging_error(self):
        redact.set_account("saved_operator", "PrivatePassword!")
        record = logging.LogRecord("malformed", logging.ERROR, __file__, 1,
                                   "bad %d %d", ("saved_operator", "PrivatePassword!"), None)
        RedactLogFilter().filter(record)
        # A format error makes logging.handleError print raw arguments to stderr.
        text = logging.Formatter().format(record)
        self.assertNotIn("PrivatePassword!", text)
        self.assertNotIn("saved_operator", text)


if __name__ == "__main__":
    unittest.main()
