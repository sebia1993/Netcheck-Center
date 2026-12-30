"""T11: exact account bindings across saved normal and fixed devices."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from nc.collector import ConnectFailure
from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.store import Store


class FixtureDriver:
    def __init__(self):
        self.opened=[]
        self.verified=[]

    def open(self, device, account, ssh):
        self.opened.append((device["id"],device["host"],device["port"],device["protocol"],account.username))
        raise ConnectFailure("auth","synthetic authentication refusal")

    def verify_account_only(self,device,account,ssh):
        self.verified.append((device["id"],account.username))
        return "success"


class EndpointBindingIntegration(TestCase):
    def test_saved_exact_binding_not_reused_after_normal_or_fixed_endpoint_change(self):
        variants=(
            ("normal-address", None, {"host":"192.0.2.101"}),
            ("normal-role", None, {"role":"MM"}),
            ("normal-port", None, {"port":2222}),
            ("normal-protocol", None, {"protocol":"telnet"}),
            ("normal-delete-readd", None, None),
            ("fixed-address", "dev-bb1", {"host":"192.0.2.101"}),
            ("fixed-port", "dev-bb1", {"port":2222}),
            ("fixed-protocol", "dev-bb1", {"protocol":"telnet"}),
            ("fixed-delete-readd", "dev-bb1", None),
        )
        for label,slot,change in variants:
            with self.subTest(label=label), TemporaryDirectory(prefix="netcheck-t11-") as temp:
                self._variant(Path(temp),slot,change)

    def _variant(self,root,slot,change):
        cfg=ConfigStore(root/"config.json")
        target={"id":"target","name":"fixture-display","host":"192.0.2.11","role":"BB"}
        if slot:
            target["slot"]=slot
        cfg.save({"devices":[target,{"id":"other","host":"192.0.2.12","role":"BB"}],
                  "ssh":{"retries":0},"schedule":{"enabled":False}})
        target,other=cfg.get()["devices"]
        old_epoch=cfg.account_target_revision(target)
        other_epoch=cfg.account_target_revision(other)
        store=Store(root/"run.sqlite")
        creds=CredentialStore(persistent=False)
        creds.set("shared",Credential("fixture-common","test-only"),False)
        driver=FixtureDriver()
        engine=Engine(cfg,store,creds,driver)
        engine.demo_quiet=True
        try:
            with patch("nc.collector.time.sleep"):
                run=engine.run_blocking()
            before=store.get_run(run)
            owner="synthetic-local-review"
            token=engine.prepare_exception_account(run,"target",owner=owner,authorized=lambda:True)
            self.assertTrue(token)
            self.assertEqual(engine.apply_exception_account(run,"target",token,
                Credential("fixture-exception","test-only"),owner=owner,authorized=lambda:True),"applied")
            self.assertEqual(driver.verified,[("target","fixture-exception")])
            old_attachment=store.device_account_attachment(target,old_epoch)
            self.assertEqual(old_attachment.mode,"session")

            renamed=cfg.save({"devices":[dict(target,name="fixture-renamed"),other]})["devices"][0]
            self.assertEqual(cfg.account_target_revision(renamed),old_epoch)
            self.assertEqual(engine.resolve_device_account(renamed)[1].username,"fixture-exception")
            if slot:
                # A fixed slot's role is immutable. A conflicting requested
                # role cannot silently change the effective target/security ID.
                fixed=cfg.save({"devices":[dict(renamed,role="MM"),other]})["devices"][0]
                self.assertEqual((fixed["role"],fixed["slot"]),("BB",slot))
                self.assertEqual(cfg.account_target_revision(fixed),old_epoch)

            if change is None:
                cfg.save({"devices":[other]})
                self.assertIsNone(cfg.account_target_revision(renamed))
                cfg.save({"devices":[renamed,other]})
            else:
                cfg.save({"devices":[dict(renamed,**change),other]})
            live=cfg.get()["devices"][0]
            new_epoch=cfg.account_target_revision(live)
            self.assertTrue(new_epoch)
            self.assertNotEqual(new_epoch,old_epoch)
            self.assertEqual(cfg.account_target_revision(other),other_epoch)
            mode, resolved, _ = engine.resolve_device_account(live)
            if live["id"] == target["id"]:
                self.assertEqual((mode,resolved),("blocked",None))
                self.assertEqual(store.device_account_attachment(live,new_epoch).mode,"blocked")
            else:
                # Legacy host/role replacement gets a new device ID. Its
                # common lookup is allowed, never the old device exception.
                if change is None:
                    self.assertEqual((mode,resolved),("blocked",None))
                    self.assertFalse(live["enabled"])
                    self.assertEqual(live["registration_hold"],"account")
                else:
                    self.assertEqual(mode,"shared")
                    self.assertEqual(resolved.username,"fixture-common")
                # New local identity can never attach the retired reference.
                self.assertEqual(store.device_account_attachment({**live,"enabled":True},new_epoch).mode,"shared")

            # Reverting to the former endpoint does not resurrect old authority.
            cfg.save({"devices":[renamed,other]})
            live=cfg.get()["devices"][0]
            self.assertIsNone(engine.resolve_device_account(live)[1])
            if change is not None:
                self.assertNotIn(cfg.account_target_revision(live),(old_epoch,new_epoch))
            # A launched process resolves the same exact durable no-fallback
            # marker; verify this via a new engine, not just a generation read.
            disk=ConfigStore(cfg.path)
            restarted=Engine(disk,store,creds,driver)
            restarted.demo_quiet=True
            driver.opened.clear()
            with patch("nc.collector.time.sleep"):
                new_run=restarted.run_blocking("auto")
            self.assertEqual([(row[0],row[4]) for row in driver.opened],[("other","fixture-common")])
            # The retired original ID remains history only. A reused
            # tombstone receives a new, paused registration rather than
            # appearing as an enabled failed observation for the old ID.
            if disk.get()["devices"][0]["id"]!="target":
                self.assertNotIn("target",store.get_run(new_run)["devices"])
                self.assertFalse(disk.get()["devices"][0]["enabled"])
                self.assertEqual(disk.get()["devices"][0]["registration_hold"],"account")
            else:
                rejected=store.get_run(new_run)["devices"]["target"]
                self.assertFalse(rejected["connected"])
                self.assertIn("blocked",[check.get("source") for check in rejected["checks"]])
            self.assertEqual(store.get_run(run),before)
        finally:
            store._db.close()
