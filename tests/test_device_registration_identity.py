"""Durable account binding without changing unrelated device/run identifiers."""
import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nc.config import ConfigStore


class RegistrationIdentity(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory()))/"config.json"
        self.cfg = ConfigStore(self.path)
        self.original = {"id":"wlc-a","name":"표시명","host":"192.0.2.1","role":"WLC"}
        self.other = {"id":"wlc-b","name":"다른 장비","host":"192.0.2.2","role":"WLC"}
        self.cfg.save({"devices":[self.original,self.other]})

    def current(self, store=None):
        return (store or self.cfg).get()["devices"][0]

    def test_persists_exact_binding_but_does_not_publish_or_back_up_internal_identity(self):
        first = self.current()
        epoch = self.cfg.account_target_revision(first)
        self.assertRegex(epoch,r"^[a-f0-9]{32}$")
        self.assertEqual(self.cfg.account_target_revision(dict(first,name="새 이름")),epoch)
        with patch.object(self.cfg,"_write_backup") as back:
            returned = self.cfg.save({"devices":[dict(first,name="새 이름"),self.other],
                                      "_device_registration": {"wlc-a": ["forced"]}})
        self.assertNotIn("_device_registration",returned)
        self.assertNotIn("_device_registration",back.call_args.args[0])
        self.assertNotIn(epoch,repr(self.cfg.get()))
        restored = ConfigStore(self.path)
        self.assertEqual(restored.account_target_revision(self.current(restored)), epoch)
        self.assertEqual(self.current(restored)["name"],"새 이름")

    def test_revert_and_remove_readd_do_not_reuse_previous_registration(self):
        first = self.current()
        old_epoch = self.cfg.account_target_revision(first)
        unrelated = self.cfg.account_target_revision(self.cfg.get()["devices"][1])
        changed = self.cfg.save({"devices":[dict(first,port=2222),self.other]})["devices"][0]
        self.assertEqual(changed["id"],first["id"])
        self.assertIsNone(self.cfg.account_target_revision(first))
        new = self.cfg.account_target_revision(changed)
        self.assertNotEqual(new,old_epoch)
        self.cfg.save({"devices":[first,self.other]})
        self.assertNotIn(self.cfg.account_target_revision(first),(new,old_epoch))
        self.cfg.save({"devices":[self.other]})
        self.assertIsNone(self.cfg.account_target_revision(first))
        self.cfg = ConfigStore(self.path)
        self.cfg.save({"devices":[first,self.other]})
        self.assertNotEqual(self.cfg.account_target_revision(first),old_epoch)
        self.assertEqual(self.cfg.account_target_revision(self.cfg.get()["devices"][1]),unrelated)

    def test_legacy_upgrade_and_manual_endpoint_edit_never_restore_a_mismatched_identity(self):
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        raw.pop("_device_registration",None)
        self.path.write_text(json.dumps(raw),encoding="utf-8")
        first_process = ConfigStore(self.path)
        old = first_process.account_target_revision(self.current(first_process))
        self.assertRegex(old,r"^[a-f0-9]{32}$")
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        copied = deepcopy(raw["_device_registration"]["wlc-a"])
        raw["devices"][0]["port"] = 2222
        raw["_device_registration"]["wlc-b"] = copied
        self.path.write_text(json.dumps(raw),encoding="utf-8")
        restarted = ConfigStore(self.path)
        self.assertNotEqual(restarted.account_target_revision(self.current(restarted)),old)
        self.assertNotEqual(restarted.account_target_revision(restarted.get()["devices"][1]),old)

    def test_config_write_failure_does_not_detach_the_previous_registration(self):
        previous = self.current()
        epoch = self.cfg.account_target_revision(previous)
        before = self.path.read_bytes()
        with patch.object(self.cfg,"_replace_config",side_effect=OSError("synthetic write failure")):
            with self.assertRaises(OSError):
                self.cfg.save({"devices":[dict(previous,port=2200),self.other]})
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.current(),previous)
        self.assertEqual(self.cfg.account_target_revision(previous),epoch)

    def test_reread_is_bound_to_one_revision_and_refreshes_only_verified_display_evidence(self):
        from nc.switch_identity import SwitchDisplay, SwitchIdentity
        from nc.switch_registration_review import checked_switch_endpoint
        from nc.config import ConfigError

        roster, rev = self.cfg.review_snapshot()
        endpoint = checked_switch_endpoint("192.0.2.70", None, roster["devices"])
        original = SwitchIdentity("aos-s","AUTO-OLD","Aruba 3810M JL075A","JL075A",None,"verified")
        target = self.cfg.add_reviewed_switch(endpoint, SwitchDisplay(original).edit(
            label="회의실 별칭", model_label="표시 전용"), expected_revision=rev)
        registration = self.cfg.account_target_revision(target)
        roster, rev = self.cfg.review_snapshot()
        changed = SwitchIdentity("aos-s","AUTO-NEW","Aruba 3810M JL075A","JL075A",None,"verified")
        update = self.cfg.refresh_reviewed_switch_display(target["id"], endpoint, changed, expected_revision=rev)
        self.assertEqual(update["detected_hostname"], "AUTO-NEW")
        self.assertEqual(update["detected_model_label"], original.model_name)
        self.assertEqual((update["name"], update["model_label"], update["platform"]),
                         ("회의실 별칭","표시 전용","aos-s"))
        self.assertEqual(self.cfg.account_target_revision(update),registration)
        self.assertEqual(self.cfg.get()["devices"][:-1], roster["devices"][:-1])
        restored = ConfigStore(self.path)
        self.assertEqual(restored.get()["devices"][-1], update)
        _, now = self.cfg.review_snapshot()
        before = self.path.read_bytes()
        for proof, revision, addr in (
            (changed,rev,endpoint),
            (changed,now,checked_switch_endpoint("192.0.2.71",None,())),
            (SwitchIdentity("aos-s","DIFFERENT","Aruba 3810M JL074A","JL074A",None,"verified"),now,endpoint),
            (SwitchIdentity("aos-s","PARTIAL",status="partial"),now,endpoint),
            (SwitchIdentity("comware","OTHER","Aruba 3810M JL075A",status="verified"),now,endpoint),
        ):
            with self.assertRaises(ConfigError):
                self.cfg.refresh_reviewed_switch_display(target["id"],addr,proof,expected_revision=revision)
            self.assertEqual(self.path.read_bytes(),before)
