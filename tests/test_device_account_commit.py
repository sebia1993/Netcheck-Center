"""Explicit one-target account verification, with no network in the fixture."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nc.collector import ConnectFailure
from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.store import Store


class Driver:
    def open(self, device, account, ssh):
        raise ConnectFailure("auth" if device["id"] == "reject" else "timeout", "fixture")

    def verify_account_only(self, device, account, ssh):
        self.calls.append((device["id"], device["host"], account.username, account.secret))
        self.on_verify()
        return self.outcome


class AccountCommit(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        cfg = ConfigStore(root / "config.json")
        cfg.save({"devices": [{"id": "reject", "host": "192.0.2.1", "role": "BB"},
                              {"id": "slow", "host": "192.0.2.2", "role": "BB"}],
                  "ssh": {"retries": 0}})
        creds = CredentialStore(persistent=False)
        creds.set("shared", Credential("fixture", "original"), False)
        self.driver = driver = Driver()
        driver.calls, driver.on_verify, driver.outcome = [], lambda: None, "success"
        self.engine = Engine(cfg, Store(root / "obs.sqlite3"), creds, driver)
        self.addCleanup(self.engine.store._db.close)
        self.engine.demo_quiet = True
        with patch("nc.collector.time.sleep"):
            self.run = self.engine.run_blocking()

    def prepare(self, device="reject", owner="chooser"):
        return self.engine.prepare_exception_account(self.run, device, owner=owner,
                                                     authorized=lambda: True)

    def apply(self, receipt, *, owner="chooser", authorized=lambda: True,
              account=None):
        return self.engine.apply_exception_account(self.run, "reject", receipt,
            account or Credential("alternate", "synthetic-only", "not-for-this"),
            owner=owner, authorized=authorized)

    def test_replacing_shared_credentials_retires_previous_readiness_warning(self):
        self.assertEqual(self.engine.device_account_states()["reject"], "needs_account")
        self.engine.creds.set("shared", Credential("replacement", "synthetic"), False)
        self.assertEqual(self.engine.device_account_states()["reject"], "common")
        self.assertIsNone(self.engine.current_common_refusal(self.run, "reject"))
        self.assertFalse(self.driver.calls)

    def test_one_registered_target_only_and_retransmission_cannot_repeat(self):
        self.assertIsNone(self.prepare("slow"))
        token = self.prepare()
        self.assertIsInstance(token, str)
        self.assertNotEqual(self.apply(token, owner="other"), "applied")
        self.assertEqual(self.apply(token), "applied")
        self.assertNotEqual(self.apply(token), "applied")
        self.assertEqual(self.driver.calls, [("reject", "192.0.2.1", "alternate", "")])
        self.assertEqual(self.engine.creds.get("shared").username, "fixture")
        self.assertIsNone(self.prepare())

    def test_late_response_and_mutation_do_not_apply(self):
        token = self.prepare()
        alive = [True]

        def interrupt():
            self.assertFalse(self.engine.start_check())
            alive[0] = False

        self.driver.on_verify = interrupt
        self.assertEqual(self.apply(token, authorized=lambda: alive[0]), "stale")
        self.assertEqual(len(self.driver.calls), 1)
        self.assertEqual(self.engine._session_exceptions.resolve(self.engine.cfg.get()["devices"][0])[0], "shared")
        token = self.prepare()
        self.engine.cfg.save(self.engine.cfg.get())
        self.assertEqual(self.apply(token), "stale")
        self.assertEqual(len(self.driver.calls), 1)

    def test_failure_is_single_attempt_and_cannot_replay(self):
        self.driver.outcome = "rejected"
        token = self.prepare()
        self.assertEqual(self.apply(token), "rejected")
        self.assertNotEqual(self.apply(token), "rejected")
        self.assertEqual(len(self.driver.calls), 1)
        self.assertIsInstance(self.prepare(), str)  # a new explicit review can retry


if __name__ == "__main__":
    unittest.main()


class CollectionResolution(unittest.TestCase):
    def setUp(self):
        fixture = AccountCommit()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture, self.engine = fixture, fixture.engine
        self.devices = {d["id"]:d for d in self.engine.cfg.get()["devices"]}

    def test_durable_requirement_never_falls_back_to_shared_on_next_run(self):
        self.assertTrue(self.engine.store.require_session_device_account(self.devices["reject"],self.engine.cfg.account_target_revision(self.devices["reject"])))
        captured = []
        def open_session(device, credential, options):
            captured.append((device["id"],credential.username))
            raise ConnectFailure("timeout","synthetic")
        with patch.object(self.engine.driver,"open",side_effect=open_session):
            run = self.engine.run_blocking()
        self.assertEqual(captured, [("slow","fixture")])
        checks = self.engine.store.get_run(run)["devices"]["reject"]["checks"]
        self.assertIn("exception_required", [row.get("source") for row in checks])

    def test_exception_uses_only_selected_device_and_is_not_an_admin_grant(self):
        receipt = self.fixture.prepare()
        self.assertEqual(self.fixture.apply(receipt),"applied")
        self.assertTrue(self.engine.store.require_session_device_account(self.devices["reject"],self.engine.cfg.account_target_revision(self.devices["reject"])))
        target, other = self.devices["reject"], self.devices["slow"]
        mode, cred, rev = self.engine.resolve_device_account(target)
        self.assertEqual((mode,cred.username,rev), ("exception","alternate",None))
        self.assertEqual(self.engine.resolve_device_account(other)[0], "shared")
        self.assertIsNone(self.engine.resolve_device_account(target, readonly=False)[1])
        self.assertIsNone(self.engine.resolve_device_account(dict(target, port=2223))[1])
        self.assertIsNone(self.engine.resolve_device_account(dict(target, enabled=False))[1])

    def test_disabled_current_device_does_not_resolve_an_older_enabled_row(self):
        target,other=self.devices["reject"],self.devices["slow"]
        self.assertEqual(self.fixture.apply(self.fixture.prepare()),"applied")
        self.engine.cfg.save({"devices":[dict(target,enabled=False),other]})
        self.assertEqual(self.engine.resolve_device_account(target),("blocked",None,None))
        self.assertEqual(self.engine.resolve_device_account(other)[0],"shared")


    def test_saved_vault_reference_has_no_admin_or_unavailable_fallback(self):
        target,other=self.devices["reject"],self.devices["slow"]
        epoch=self.engine.cfg.account_target_revision(target)
        state=self.engine.store.device_account_attachment(target,epoch)
        reference="a"*32
        self.assertTrue(self.engine.store.replace_device_account_attachment(target,epoch,state,reference))
        with patch.object(self.engine.creds,"read_device_vault",return_value=None) as vault:
            self.assertEqual(self.engine.resolve_device_account(target),("exception_required",None,None))
            self.assertEqual(self.engine.resolve_device_account(target,readonly=False),("blocked",None,None))
            self.assertEqual(self.engine.resolve_device_account(other)[0],"shared")
            vault.assert_called_once_with(state.binding,reference)
        account=Credential("fixture-vault","fixture-password")
        with patch.object(self.engine.creds,"read_device_vault",return_value=account):
            self.assertEqual(self.engine.resolve_device_account(target),("exception",account,None))

    def test_late_read_does_not_use_an_already_detached_reference(self):
        target=self.devices["reject"]
        epoch=self.engine.cfg.account_target_revision(target)
        store=self.engine.store
        self.assertTrue(store.replace_device_account_attachment(target,epoch,
                        store.device_account_attachment(target,epoch),"a"*32))

        def read(_binding,_reference):
            self.assertTrue(store.replace_device_account_attachment(target,epoch,
                            store.device_account_attachment(target,epoch),None))
            return Credential("retired-fixture","fixture-only")

        with patch.object(self.engine.creds,"read_device_vault",side_effect=read):
            self.assertEqual(self.engine.resolve_device_account(target),("exception_required",None,None))


    def test_endpoint_change_then_revert_cannot_reactivate_an_old_session_or_marker(self):
        target, neighbor=self.devices["reject"],self.devices["slow"]
        self.assertEqual(self.fixture.apply(self.fixture.prepare()), "applied")
        original = self.engine.cfg.account_target_revision(target)
        self.engine.cfg.save({"devices":[dict(target,port=2223),neighbor]})
        self.engine.cfg.save({"devices":[target,neighbor]})
        reverted=self.engine.cfg.get()["devices"][0]
        self.assertNotEqual(self.engine.cfg.account_target_revision(reverted),original)
        self.assertEqual(self.engine.resolve_device_account(reverted),("blocked",None,None))
        self.assertEqual(self.engine.resolve_device_account(neighbor)[0],"shared")
        self.assertNotIn({"id":"reject","action":"restore"},self.engine.device_account_actions())
        self.assertEqual(len(self.fixture.driver.calls),1)


    def test_next_read_only_run_uses_selected_exception_only_and_keeps_old_refusal(self):
        before = self.engine.store.get_run(self.fixture.run)
        self.assertEqual(self.fixture.apply(self.fixture.prepare()), "applied")
        self.assertTrue(self.engine.store.require_session_device_account(self.devices["reject"],self.engine.cfg.account_target_revision(self.devices["reject"])))
        seen = []
        def open_session(device, credential, options):
            seen.append((device["id"],credential.username))
            raise ConnectFailure("auth" if device["id"] == "reject" else "timeout","synthetic")
        with patch.object(self.engine.driver,"open",side_effect=open_session):
            run = self.engine.run_blocking()
        self.assertCountEqual(seen, [("slow","fixture"),("reject","alternate")])
        self.assertEqual(self.engine.store.get_run(self.fixture.run), before)
        checks = self.engine.store.get_run(run)["devices"]["reject"]["checks"]
        self.assertIn("exception_auth", [c.get("source") for c in checks])
        self.assertIsNone(self.engine.current_common_refusal(run,"reject"))
