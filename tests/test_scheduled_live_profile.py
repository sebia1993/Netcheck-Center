"""Scheduled CLI admission while the live window owns the same local profile."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import json
import sys

import app
from nc.config import ConfigStore
from nc.instance import write_instance


class ScheduledLiveProfile(TestCase):
    def test_changed_layout_same_live_profile_defers_before_opening_db(self):
        with TemporaryDirectory() as td:
            root=Path(td)
            (root/"config").mkdir()
            (root/"data").mkdir()
            profile=root/"config/config.json"
            marker=root/"instance.json"
            profile.write_text(json.dumps({"devices":[{"id":"fixture","host":"192.0.2.1","role":"BB",
                                  "platform":"comware"}],"schedule":{"enabled":True}}),encoding="utf-8")
            cfg=ConfigStore(profile)
            with patch("app.base_dirs",return_value=(root,root)),patch.object(sys,"argv",["app.py","--auto-check"]), \
                 patch("nc.instance.instance_file",return_value=marker), \
                 patch("nc.instance._http",return_value={"app":"netcheck","demo":False,"version":"1.9.1"}), \
                 patch("nc.credentials.CredentialStore.load_saved"), \
                 patch("app.open_store",side_effect=AssertionError("scheduled process opened DB before GUI commit")) as db:
                # Recorded by the GUI before a topology-only save. Record
                # format may or may not contain the approved profile metadata.
                import inspect
                params={"config_path":profile} if "config_path" in inspect.signature(write_instance).parameters else {}
                write_instance(8765,"test-token","1.9.1",data_dir=root/"data",config=cfg.get(),**params)
                import copy
                before=cfg.get()["topology"]
                draft=copy.deepcopy(before)
                draft["positions"]={"seocho":{"fixture":[.25,.3]}}
                cfg.save_topology(draft,before)
                self.assertEqual(app.main(),0)
                db.assert_not_called()

    def test_live_health_mode_data_root_distinct_profile_and_legacy_remain_bound(self):
        from nc.instance import running_instance
        with TemporaryDirectory() as td:
            root=Path(td)
            marker=root/"instance.json"
            profile=root/"config.json"
            good={"app":"netcheck","demo":False,"version":"1.9.1"}
            with patch("nc.instance.instance_file",return_value=marker), \
                 patch("nc.instance._http",return_value=good) as health:
                anchors={"data_dir":root,"config":{"new":True},"config_path":profile}
                write_instance(8765,"fixture","1.9.1",data_dir=root,config={"old":True},config_path=profile)
                self.assertIsNotNone(running_instance(**anchors))
                self.assertIsNone(running_instance(**{**anchors,"config_path":root/"other.json"}))
                self.assertIsNone(running_instance(**{**anchors,"data_dir":root/"different"}))
                self.assertIsNone(running_instance(**anchors,demo=True))
                health.return_value=None
                self.assertIsNone(running_instance(**anchors))
                health.return_value=good
                write_instance(8765,"fixture","1.9.1",data_dir=root,config={"old":True})
                self.assertIsNone(running_instance(**anchors))
                self.assertIsNotNone(running_instance(**{**anchors,"config":{"old":True}}))
