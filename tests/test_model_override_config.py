import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nc.config import ConfigStore, ConfigError
from nc.model_command_policy import ModelKey, VerifiedModel
from nc.model_command_review import ModelCommandReview


class ModelOverrideConfigTest(unittest.TestCase):
    def setUp(self):
        self.path=Path(self.enterContext(TemporaryDirectory()))/"config.json"
        self.store=ConfigStore(self.path)
        self.store.save({"devices":[{"id":i,"host":"192.0.2."+str(n),"role":"WLC"} for n,i in enumerate(("a","b","c"),1)]})
        cfg,self.rev=self.store.review_snapshot()
        self.roster=[VerifiedModel(d["id"],self.store.account_target_revision(d),
            ModelKey("WLC","aos8","7240XM"),"8.10") for d in cfg["devices"]]
        self.args=dict(owner="local",config_revision=self.rev,account_revision=4)
        self.review=ModelCommandReview()
        self.token=self.review.begin(self.roster[0],self.roster[:2],"cpu","show cpuload",**self.args)
        self.assertTrue(self.review.complete(self.token,self.roster[0],self.roster[:2],"cpu","show cpuload",parsed=True,**self.args))

    def apply(self):
        return self.store.apply_reviewed_model_command(self.review,self.token,self.roster[0],self.roster[:2],"cpu","show cpuload",**self.args)

    def test_apply_survives_normal_save_and_restart_private_field_never_exposed(self):
        self.assertTrue(self.apply())
        self.assertEqual(self.store.model_command_for(self.roster[1],"cpu"),"show cpuload")
        self.assertIsNone(self.store.model_command_for(self.roster[2],"cpu"))
        before=self.store.get()
        self.assertNotIn("_model_command_overrides",before)
        self.store.save({**before,"site_name":"test","_model_command_overrides":{"version":1,"entries":[]}})
        self.store=ConfigStore(self.path)
        self.assertEqual(self.store.model_command_for(self.roster[1],"cpu"),"show cpuload")
        _,rev=self.store.review_snapshot()
        self.assertTrue(self.store.restore_model_command(self.roster[0].key,"cpu",expected_revision=rev))
        self.assertIsNone(ConfigStore(self.path).model_command_for(self.roster[1],"cpu"))

    def test_replaced_device_and_stale_preview_never_authorize_new_scope(self):
        self.assertTrue(self.apply())
        cfg=self.store.get()
        cfg["devices"][1]["host"]="192.0.2.99"
        self.store.save(cfg)
        self.assertIsNone(self.store.model_command_for(self.roster[1],"cpu"))
        self.assertFalse(self.apply())

    def test_write_failure_keeps_previous_state_and_spends_receipt(self):
        before=self.path.read_bytes()
        with patch.object(self.store,"_replace_config",side_effect=OSError("fixture failure")):
            with self.assertRaises(OSError): self.apply()
        self.assertEqual(self.path.read_bytes(),before)
        self.assertIsNone(self.store.model_command_for(self.roster[0],"cpu"))
        self.assertFalse(self.apply())
