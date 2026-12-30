"""M08: exact selected device's saved exception never falls back or survives expiry."""
import time
from unittest import TestCase
from unittest.mock import Mock

from nc.credentials import Credential, _DEVICE_SERVICE
from nc.model_command_policy import ModelKey, VerifiedModel
from nc.model_command_review import ModelCommandReview
from nc.model_command_trial import TrialObservation
from tests import test_device_account_http


class ModelExceptionAuthorization(TestCase):
    def test_saved_exception_exact_trial_commit_and_unavailable_or_expired_denial(self):
        enrolled=test_device_account_http.AccountHttp()
        self.addCleanup(enrolled.doCleanups)
        enrolled.setUp()
        e=enrolled.eng
        command="display cpu-usage summary"
        with self.subTest(storage="simulated-user-vault"):
            for vault in enrolled.pc_case():
                _,review = enrolled.post(enrolled.prepare)
                account=Credential("fixture-exclusive","fixture-only-secret")
                self.assertEqual(enrolled.post(dict(enrolled.prepare,action="apply",receipt=review["receipt"],
                    username=account.username,password=account.password,storage="pc")),
                    (200,{"status":"applied"}))
                target=e.cfg.get()["devices"][0]
                registration=e.cfg.account_target_revision(target)
                attachment=e.store.device_account_attachment(target,registration)
                self.assertEqual(attachment.mode,"vault")
                e.creds.clear("shared")
                mode,bound,stamp=e._model_account(target)
                self.assertEqual((mode,bound),("exception",account))
                proof=VerifiedModel(target["id"],registration,ModelKey("BB","comware","5940"),"7.1")
                e._reviewed_models[target["id"]]=(proof,stamp,time.monotonic(),e._gen)

                choices=e.model_command_choices(authorized=lambda:True,owner="window")
                self.assertEqual([d["id"] for d in choices[0]["devices"]],["reject"])
                for private in (account.username,account.password,attachment.reference):
                    self.assertNotIn(private,repr(choices))
                now=[0]
                e._model_command_review=ModelCommandReview(clock=lambda:now[0],ttl=3)
                args={"owner":"window","authorized":lambda:True}
                token,_=e.prepare_model_command_review("reject","cpu",command,
                    presented_scope=choices[0]["presented_scope"],**args)
                inspect=Mock(return_value=TrialObservation(proof,command,
                        "10% in last 5 seconds\n20% in last 1 minute\n30% in last 5 minutes",True,"success"))
                now[0]=4
                self.assertIsNone(e.run_model_command_review(token,"reject","cpu",command,inspect=inspect,**args))
                inspect.assert_not_called()

                token,_=e.prepare_model_command_review("reject","cpu",command,**args)
                result=e.run_model_command_review(token,"reject","cpu",command,inspect=inspect,**args)
                self.assertTrue(result.ready)
                inspect.assert_called_once()
                self.assertEqual(inspect.call_args.args[2],account)
                self.assertTrue(e.commit_model_command_review(token,"reject","cpu",command,**args))

                token,_=e.prepare_model_command_review("reject","cpu",command,**args)
                vault.vault.records.pop((_DEVICE_SERVICE,attachment.reference))
                inspect.reset_mock()
                self.assertIsNone(e.run_model_command_review(token,"reject","cpu",command,inspect=inspect,**args))
                self.assertFalse(e.commit_model_command_review(token,"reject","cpu",command,**args))
                inspect.assert_not_called()
