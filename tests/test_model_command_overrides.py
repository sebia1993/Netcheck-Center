import unittest
from dataclasses import replace

from nc.model_command_overrides import ModelCommandOverrides
from nc.model_command_policy import ModelKey, VerifiedModel
from nc.model_command_review import ModelCommandReview
from nc.model_command_trial import finish_model_command_trial

KEY = ModelKey("WLC", "aos8", "7240XM")
A = VerifiedModel("a", "a"*32, KEY, "8.10.0.1")
B = VerifiedModel("b", "b"*32, KEY, "8.10.0.1")
C = VerifiedModel("c", "c"*32, KEY, "8.10.0.1")
ARGS = dict(owner="local",config_revision=4,account_revision=2)
TH = {"cpu_warn":75,"cpu_crit":90}


class ModelOverridesTest(unittest.TestCase):
    def setUp(self):
        self.review=ModelCommandReview()
        self.token=self.review.begin(A,(A,B),"cpu","show cpuload",**ARGS)
        self.assertTrue(finish_model_command_trial(
            self.review,self.token,A,(A,B),"cpu","show cpuload",
            observed_device=A,observed_command="show cpuload",output="user 2% system 3% idle 95%",
            complete=True,transport_status="success",thresholds=TH,**ARGS).ready)
        self.model=ModelCommandOverrides()

    def apply(self,peers=(A,B),**extra):
        return self.model.apply(self.review,self.token,A,peers,"cpu","show cpuload",**{**ARGS,**extra})

    def test_reviewed_scope_only_and_restore_does_not_edit_prior_snapshot(self):
        new=self.apply()
        self.assertIsNotNone(new)
        for row in (A,B):
            self.assertEqual(new.command_for(row,"cpu"),"show cpuload")
        for row in (C,replace(B,registration="c"*32),replace(B,firmware="8.10.0.2")):
            self.assertIsNone(new.command_for(row,"cpu"))
        self.assertIsNone(new.command_for(B,"memory"))
        self.assertIsNone(self.model.command_for(A,"cpu"))
        restored=new.restore(KEY,"cpu")
        self.assertIsNone(restored.command_for(A,"cpu"))
        self.assertEqual(new.command_for(A,"cpu"),"show cpuload")
        self.assertIsNone(self.apply())

    def test_new_scope_or_account_revision_consumes_pending_approval(self):
        self.assertIsNone(self.apply((A,B,C)))
        self.assertIsNone(self.apply())

    def test_account_revision_change_invalidates_review(self):
        self.assertIsNone(self.apply(account_revision=3))
        self.assertIsNone(self.apply())

    def test_wrong_owner_cannot_apply_or_spend_other_review(self):
        self.assertIsNone(self.apply(owner="elsewhere"))
        self.assertEqual(self.apply().command_for(A,"cpu"),"show cpuload")

class PrivateModelOverrideCodecTest(unittest.TestCase):
    setUp=ModelOverridesTest.setUp
    apply=ModelOverridesTest.apply
    def test_roundtrip_preserves_only_verified_scope_not_secrets(self):
        import json
        approved=self.apply()
        encoded=json.loads(json.dumps(approved.private_record(),ensure_ascii=True))
        self.assertNotIn(self.token,json.dumps(encoded))
        stored=ModelCommandOverrides.from_private_record(encoded)
        self.assertEqual(stored.command_for(B,"cpu"),"show cpuload")
        self.assertIsNone(stored.command_for(C,"cpu"))
        self.assertIsNone(stored.command_for(replace(B,registration="c"*32),"cpu"))

    def test_current_account_binding_survives_codec_and_old_record_cannot_execute(self):
        approved=self.apply(account_marks=(("a","a"*64),("b","b"*64)))
        record=approved.private_record()
        loaded=ModelCommandOverrides.from_private_record(record)
        self.assertEqual(loaded.command_for(B,"cpu",account_mark="b"*64,require_account=True),"show cpuload")
        for mark in (None,"a"*64,"c"*64):
            self.assertIsNone(loaded.command_for(B,"cpu",account_mark=mark,require_account=True))
        record["version"]=1
        for entry in record["entries"]:
            for peer in entry["peers"]:peer.pop("account_mark")
        old=ModelCommandOverrides.from_private_record(record)
        self.assertEqual(old.command_for(B,"cpu"),"show cpuload")
        self.assertIsNone(old.command_for(B,"cpu",account_mark="b"*64,require_account=True))

    def test_corrupt_private_record_is_not_authority(self):
        from copy import deepcopy
        original=self.apply().private_record()
        examples=[]
        for field, value in (("command","show cpu; reload"),("command","show  cpuload"),
                             ("model","Unknown"),("version",True)):
            row=deepcopy(original)
            if field=="version":
                row[field]=value
            else:
                row["entries"][0][field]=value
            examples.append(row)
        dupe=deepcopy(original)
        dupe["entries"].append(deepcopy(dupe["entries"][0]))
        examples.append(dupe)
        peer=deepcopy(original)
        peer["entries"][0]["peers"][0]["registration"]="b"*31
        examples.append(peer)
        for data in examples:
            with self.subTest(data=data):
                self.assertIsNone(ModelCommandOverrides.from_private_record(data).command_for(B,"cpu"))
