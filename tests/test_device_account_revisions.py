"""Capture mutable config/account generations without leaking credentials."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore


class Revisions(unittest.TestCase):
    def test_cfg_revision_changes_only_after_successful_save(self):
        with TemporaryDirectory() as d:
            store=ConfigStore(Path(d)/"config.json")
            first, rev=store.review_snapshot()
            first["site_name"]="private fixture"
            self.assertNotEqual(store.review_snapshot()[0]["site_name"],first["site_name"])
            store.save(first)
            self.assertEqual(store.review_snapshot()[1],rev+1)
            with patch.object(Path,"replace",side_effect=OSError("fixture write denied")), self.assertRaises(OSError):
                store.save(first)
            self.assertEqual(store.review_snapshot()[1],rev+1)

    def test_account_generation_is_paired_with_defensive_credentials(self):
        store=CredentialStore(persistent=False)
        empty, first=store.review_shared()
        self.assertIsNone(empty)
        store.set("aruba", Credential("op","synthetic","ignored"), False)
        pair, second=store.review_shared()
        self.assertEqual(second,first+1)
        pair.password="caller changed"
        self.assertEqual(store.review_shared()[0].password,"synthetic")
        self.assertEqual(store.get("backbone").secret,"")
        store.clear("backbone")
        self.assertEqual(store.review_shared(),(None,second+1))


class EngineProvenance(unittest.TestCase):
    def test_current_run_refusal_survives_only_unchanged_configuration_and_account(self):
        from nc.collector import ConnectFailure
        from nc.engine import Engine
        from nc.store import Store

        class Fixture:
            def open(self, device, account, _ssh):
                self.calls.append((device["id"], account.username))
                raise ConnectFailure("auth" if device["host"].endswith(".1") else "timeout","fixture")

        with TemporaryDirectory() as d:
            root=Path(d)
            cfg=ConfigStore(root/"config.json")
            cfg.save({"devices":[{"id":"denied","host":"192.0.2.1","role":"BB"},
                                 {"id":"slow","host":"192.0.2.2","role":"BB"}],
                      "ssh":{"retries":0}})
            account=CredentialStore(persistent=False)
            account.set("shared",Credential("fixture","fixture-only"),False)
            driver=Fixture();driver.calls=[]
            engine=Engine(cfg,Store(root/"data.sqlite3"),account,driver,demo=False)
            try:
                engine.demo_quiet=True
                with patch("nc.collector.time.sleep"):
                    run=engine.run_blocking()
                self.assertIsInstance(run,int)
                self.assertEqual(driver.calls.count(("denied","fixture")),1)
                self.assertIsNone(engine.current_common_refusal(run,"slow"))
                self.assertIsNone(engine.current_common_refusal(run+1,"denied"))
                self.assertIsNotNone(engine.current_common_refusal(run,"denied"))
                account.set("shared",Credential("fixture-two","fixture-only"),False)
                self.assertIsNone(engine.current_common_refusal(run,"denied"))
                with patch("nc.collector.time.sleep"):
                    next_run=engine.run_blocking()
                self.assertIsNotNone(engine.current_common_refusal(next_run,"denied"))
                cfg.save(cfg.get())
                self.assertIsNone(engine.current_common_refusal(next_run,"denied"))
            finally:
                engine.store._db.close()
