"""Local account display and window-close readiness, with synthetic accounts only."""
import unittest
from unittest.mock import patch

from nc.credentials import Credential, CredentialStore
from nc.secure import redact
from tests import test_device_account_http
from tests.test_security_stability import Vault


class SharedStorage(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_storage_tracks_current_account_and_restart(self):
        store = CredentialStore()
        account = Credential("fixture", "synthetic")
        with patch("nc.credentials._keyring", return_value=Vault()):
            store.load_saved(["shared"])
            self.assertEqual(store.shared_storage(), "missing")
            store.set("shared", account, True)
            self.assertEqual(store.shared_storage(), "saved")
            restarted = CredentialStore()
            restarted.load_saved(["shared"])
            self.assertEqual(restarted.shared_storage(), "saved")
            restarted.set("shared", account, False)
            self.assertEqual(restarted.shared_storage(), "session")
            restarted.clear("shared")
            self.assertEqual(restarted.shared_storage(), "missing")

    def test_failed_replacement_or_removal_never_promises_a_background_login(self):
        vault = Vault()
        store = CredentialStore()
        with patch("nc.credentials._keyring", return_value=vault):
            store.set("shared", Credential("prior", "synthetic"), True)
            vault.fail_save = True
            self.assertTrue(store.set("shared", Credential("next", "synthetic"), True))
            self.assertEqual(store.get().username, "next")
            self.assertEqual(store.shared_storage(), "unknown")
            vault.fail_delete.add("shared")
            self.assertTrue(store.set("shared", Credential("temporary", "synthetic"), False))
            self.assertEqual(store.shared_storage(), "unknown")
            self.assertTrue(store.clear("shared"))
            self.assertEqual(store.shared_storage(), "unknown")
            self.assertIsNone(store.get())
        with patch("nc.credentials._keyring", return_value=None):
            fresh = CredentialStore()
            fresh.load_saved(["shared"])
            self.assertEqual(fresh.shared_storage(), "unknown")
        with patch("nc.credentials._keyring", return_value=Vault({"shared":"bad-data"})):
            broken = CredentialStore()
            broken.load_saved(["shared"])
            self.assertEqual(broken.shared_storage(), "unknown")


class LocalReadiness(unittest.TestCase):
    request = {"action": "status", "readiness": True}

    def setUp(self):
        case = test_device_account_http.AccountHttp()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case = case
        self.eng = case.eng

    def status(self):
        code, data = self.case.post(self.request)
        self.assertEqual(code, 200)
        return data

    def test_local_only_and_no_probes_or_private_fields(self):
        post = self.case.post
        self.assertEqual(post(self.request, {"Origin":None})[0], 403)
        for key in (1, False, "true", []):
            self.assertEqual(post(dict(self.request, readiness=key))[0], 400)
        self.assertEqual(post(dict(self.request, device_id="reject"))[0], 400)
        legacy = post({"action": "status"})[1]
        with patch.object(self.case.driver, "open") as connect:
            data = self.status()
            connect.assert_not_called()
        self.assertEqual(self.case.driver.calls, [])
        self.assertEqual(data, {**legacy, "shared_storage":"session", "rejected_shared":["reject"],
                                "unverified_exceptions":[]})
        self.assertEqual(data["account_states"], {"reject":"needs_account", "slow":"common"})
        self.assertNotIn("shared_storage", self.case.app.state())
        self.assertNotIn("rejected_shared", self.case.app.state())

    def test_rejection_tracks_account_revision_and_device_registration(self):
        self.assertEqual(self.status()["rejected_shared"], ["reject"])
        devices = self.eng.cfg.get()["devices"]
        self.eng.cfg.save({"devices":[dict(devices[0], port=2222), devices[1]]})
        self.assertEqual(self.status()["rejected_shared"], [])
        self.eng.cfg.save({"devices":devices})
        self.assertEqual(self.status()["rejected_shared"], [])
        self.eng.run_blocking()
        self.assertEqual(self.status()["rejected_shared"], ["reject"])
        self.eng.creds.set("shared", Credential("updated", "synthetic"), False)
        data = self.status()
        self.assertEqual(data["rejected_shared"], [])
        self.assertEqual(data["account_states"]["reject"], "common")
        self.eng.creds.clear("shared")
        data = self.status()
        self.assertEqual(data["shared_storage"], "missing")
        self.assertEqual(data["account_states"]["reject"], "needs_account")
        self.assertEqual(data["rejected_shared"], [])

    def test_other_device_recheck_keeps_warning_without_reusing_the_approval(self):
        self.assertEqual(self.status()["rejected_shared"], ["reject"])
        with patch.object(self.eng, "_arm_watchdog") as watchdog:
            self.assertTrue(self.eng.start_device_recheck("slow", authorized=lambda: True))
            self.assertTrue(watchdog.call_args.args[1].wait(10))
        data = self.status()
        self.assertEqual(data["rejected_shared"], ["reject"])
        self.assertEqual(data["targets"], [])
        self.assertIsNone(self.eng.current_common_refusal(self.case.run, "reject"))

    def test_rejected_exception_keeps_session_storage_and_does_not_use_shared(self):
        post = self.case.post
        token = post(self.case.prepare)[1]["receipt"]
        request = dict(self.case.prepare, action="apply", receipt=token,
                       username="alternate", password="synthetic", storage="session")
        self.assertEqual(post(request)[0], 200)
        self.assertEqual(self.status()["rejected_shared"], [])
        self.eng.run_blocking()
        data = self.status()
        self.assertEqual(data["account_states"]["reject"], "exception_session")
        self.assertEqual(data["rejected_exceptions"], ["reject"])
        self.assertEqual(data["rejected_shared"], [])

    def test_exception_recheck_changes_readiness_only_on_rejection_or_connection(self):
        from nc.collector import ConnectFailure
        from tests.test_e2e_ssh import comware

        post = self.case.post
        token = post(self.case.prepare)[1]["receipt"]
        self.assertEqual(post(dict(self.case.prepare, action="apply", receipt=token,
                                   username="alternate", password="synthetic", storage="session"))[0], 200)
        previous = self.eng.store.get_run(self.case.run)

        def recheck():
            with patch.object(self.eng, "_arm_watchdog") as watchdog:
                self.assertTrue(self.eng.start_device_recheck("reject", authorized=lambda: True))
                self.assertTrue(watchdog.call_args.args[1].wait(10))
            self.assertEqual(self.eng.store.latest_fleet_run_id(), self.case.run)
            self.assertEqual(self.eng.store.get_run(self.case.run), previous)
            data = self.status()
            self.assertEqual(data["account_states"]["slow"], "common")
            self.assertIsNone(self.eng.current_common_refusal(self.case.run, "reject"))
            return data.get("rejected_exceptions", [])

        class Session:
            def run(self, command, timeout):
                return comware({})(command)

            def close(self):
                pass

        self.assertEqual(recheck(), ["reject"])
        with patch.object(self.case.driver, "open", side_effect=ConnectFailure("timeout", "fixture")):
            self.assertEqual(recheck(), ["reject"])
        with patch.object(self.case.driver, "open", return_value=Session()):
            self.assertEqual(recheck(), [])
        with patch.object(self.case.driver, "open", side_effect=ConnectFailure("timeout", "fixture")):
            self.assertEqual(recheck(), [])

    def test_pc_exception_status_tracks_the_actual_attachment(self):
        for fixture in self.case.pc_case():
            token = self.case.post(self.case.prepare)[1]["receipt"]
            request = dict(self.case.prepare, action="apply", receipt=token,
                           username="alternate", password="synthetic", storage="pc")
            self.assertEqual(self.case.post(request)[0], 200)
            data = self.status()
            self.assertEqual(data["account_states"]["reject"], "exception_pc")
            self.assertEqual(data["rejected_shared"], [])
            self.assertEqual(data["unverified_exceptions"], [])
            self.eng.run_blocking()
            data = self.status()
            self.assertEqual(data["account_states"]["reject"], "exception_pc")
            self.assertEqual(data["rejected_exceptions"], ["reject"])
            fixture.vault.records.clear()
            data = self.status()
            self.assertEqual(data["account_states"]["reject"], "needs_account")
            self.assertNotIn("rejected_exceptions", data)
            self.assertEqual(data["unverified_exceptions"], ["reject"])
            self.assertNotIn("unverified_exceptions", self.case.post({"action":"status"})[1])
