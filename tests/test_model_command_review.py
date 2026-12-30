from dataclasses import replace
import unittest

from nc.model_command_policy import ModelKey, VerifiedModel
from nc.model_command_review import ModelCommandReview


MODEL=ModelKey("WLC","aos8","7240XM")
TEST=VerifiedModel("test","a"*32,MODEL,"8.10.0")
PEER=VerifiedModel("peer","b"*32,MODEL,"8.10.1")


class ModelCommandReviewTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.review=ModelCommandReview(clock=lambda:self.now)
        self.scope=(TEST,PEER)
        self.versions=dict(owner="fixture",config_revision=1,account_revision=2)

    def begin(self, item="cpu", command="SHOW CPULOAD"):
        return self.review.begin(TEST,self.scope,item,command,**self.versions)

    def complete(self, token, *, valid=True):
        return self.review.complete(token,TEST,self.scope,"cpu","show cpuload",parsed=valid,**self.versions)

    def claim(self, token, scope=None, **versions):
        return self.review.claim(token,TEST,self.scope if scope is None else scope,"cpu","show cpuload",
                                 **{**self.versions,**versions})

    def test_single_normalized_test_and_one_applicable_receipt(self):
        token=self.begin()
        with self.assertRaises(ValueError):
            self.begin()
        self.assertTrue(self.complete(token))
        self.assertFalse(self.complete(token))
        self.assertIsNone(self.claim(token,owner="other"))
        self.assertEqual(self.claim(token,tuple(reversed(self.scope))),"show cpuload")
        self.assertIsNone(self.claim(token))

    def test_incomplete_failed_cancelled_or_expired_test_cannot_apply(self):
        token=self.begin()
        self.assertFalse(self.complete(token,valid=False))
        self.assertIsNone(self.claim(token))
        token=self.begin()
        self.assertFalse(self.review.cancel(token,owner="other"))
        self.assertTrue(self.review.cancel(token,owner="fixture"))
        self.assertFalse(self.complete(token))
        token=self.begin()
        self.assertTrue(self.complete(token))
        self.now+=120
        self.assertIsNone(self.claim(token))

    def test_changed_model_version_membership_registration_or_account_requires_new_test(self):
        for scope, versions in (
                ((TEST,),{}),
                ((TEST,replace(PEER,firmware="8.20.0")),{}),
                ((TEST,replace(PEER,registration="c"*32)),{}),
                (self.scope,{"config_revision":3}),
                (self.scope,{"account_revision":3})):
            token=self.begin()
            self.assertTrue(self.complete(token))
            self.assertIsNone(self.claim(token,scope,**versions))
            self.assertIsNone(self.claim(token))

    def test_nonapproved_and_inconsistent_scope_never_admitted(self):
        with self.assertRaises(ValueError):
            self.begin(command="show cpu | include other")
        for scope in ((PEER,),(TEST,TEST), (TEST,replace(PEER,key=ModelKey("WLC","aos8","7210")))):
            with self.assertRaises(ValueError):
                self.review.begin(TEST,scope,"cpu","show cpu",**self.versions)
