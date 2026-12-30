import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from nc.config import ConfigStore
from nc.credentials import CredentialStore,Credential
from nc.engine import Engine
from nc.store import Store
from nc.model_command_policy import ModelKey,VerifiedModel


class EngineModelReview(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(TemporaryDirectory()))
        cfg=ConfigStore(root/"config.json")
        cfg.save({"devices":[{"id":x,"host":"192.0.2."+str(n),"role":"BB","platform":"aos-s"}
            for n,x in enumerate(("a","b","c"),1)]})
        creds=CredentialStore(persistent=False)
        creds.set("shared",Credential("fixture","only-test"),False)
        self.engine=Engine(cfg,Store(root/"obs.db"),creds,object())
        self.addCleanup(self.engine.store._db.close)
        self.roster=[]
        import time
        _,account=creds.review_shared()
        for d in cfg.get()["devices"]:
            key=ModelKey("BB","aos-s","JL074A" if d["id"] in ("a","b") else "JL075A")
            proof=VerifiedModel(d["id"],cfg.account_target_revision(d),key,"16.11")
            self.roster.append(proof)
            self.engine._reviewed_models[d["id"]]=(proof,account,time.monotonic())

    def test_preview_only_exact_current_reviewed_model(self):
        e=self.engine
        self.assertIsNone(e.prepare_model_command_review("a","cpu","show cpu",owner="local",authorized=lambda:False))
        result=e.prepare_model_command_review("a","cpu","show cpu",owner="local",authorized=lambda:True)
        self.assertIsNotNone(result)
        token,peers=result
        self.assertEqual(peers,("a","b"))
        self.assertFalse(e.commit_model_command_review(token,"a","cpu","show cpu",owner="local",authorized=lambda:True))

    def test_stale_saved_roster_or_revision_cannot_commit(self):
        e=self.engine
        token,peers=e.prepare_model_command_review("a","cpu","show cpu",owner="local",authorized=lambda:True)
        _,rev=e.cfg.review_snapshot()
        _,account=e.creds.review_shared()
        self.assertTrue(e._model_command_review.complete(token,self.roster[0],self.roster[:2],"cpu","show cpu",
                        parsed=True,owner="local",config_revision=rev,account_revision=account))
        e.cfg.save(e.cfg.get())
        self.assertFalse(e.commit_model_command_review(token,"a","cpu","show cpu",owner="local",authorized=lambda:True))

    def test_explicit_confirm_persists_only_exact_roster(self):
        e=self.engine
        token,peers=e.prepare_model_command_review("a","cpu","show cpu",owner="local",authorized=lambda:True)
        _,rev=e.cfg.review_snapshot()
        _,account=e.creds.review_shared()
        # Stand-in for attested successful, complete trial; no transport.
        self.assertTrue(e._model_command_review.complete(token,self.roster[0],self.roster[:2],"cpu","show cpu",
                        parsed=True,owner="local",config_revision=rev,account_revision=account))
        self.assertTrue(e.commit_model_command_review(token,"a","cpu","show cpu",owner="local",authorized=lambda:True))
        self.assertEqual(e.cfg.model_command_for(self.roster[1],"cpu"),"show cpu")
        self.assertIsNone(e.cfg.model_command_for(self.roster[2],"cpu"))

    def test_trusted_single_device_trial_is_one_shot_and_no_raw_result(self):
        e=self.engine
        from nc import model_command_trial as trial
        token,_=e.prepare_model_command_review("a","cpu","show cpu",owner="local",authorized=lambda:True)
        calls=[]
        def inspect(proof,device,account,command,ssh):
            calls.append((proof.device_id,device["id"],command))
            return trial.TrialObservation(proof,command,"1 min ave: 0 percent\nfixture-private-raw",True,"success")
        args=dict(owner="local",authorized=lambda:True,inspect=inspect)
        self.assertIsNone(e.run_model_command_review(token,"b","cpu","show cpu",**args))
        self.assertEqual(calls,[])
        outcome=e.run_model_command_review(token,"a","cpu","show cpu",**args)
        self.assertTrue(outcome.ready)
        self.assertEqual(outcome.metric.value,0)
        self.assertNotIn("fixture-private-raw",repr(outcome))
        self.assertIsNone(e.run_model_command_review(token,"a","cpu","show cpu",**args))
        self.assertEqual(calls,[("a","a","show cpu")])
        self.assertTrue(e.commit_model_command_review(token,"a","cpu","show cpu",owner="local",authorized=lambda:True))

    def test_revoked_during_trial_never_authorizes_save_or_repeat(self):
        e=self.engine
        from nc import model_command_trial as trial
        allowed=[True]
        token,_=e.prepare_model_command_review("a","cpu","show cpu",owner="local",authorized=lambda:True)
        def inspect(proof,device,account,command,ssh):
            allowed[0]=False
            return trial.TrialObservation(proof,command,"1 min ave: 0 percent",True,"success")
        args=dict(owner="local",authorized=lambda:allowed[0],inspect=inspect)
        self.assertIsNone(e.run_model_command_review(token,"a","cpu","show cpu",**args))
        allowed[0]=True
        self.assertIsNone(e.run_model_command_review(token,"a","cpu","show cpu",**args))
        self.assertFalse(e.commit_model_command_review(token,"a","cpu","show cpu",owner="local",authorized=lambda:True))
