"""Only a trusted pre-existing session may return the exact reviewed read."""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock
import unittest
from nc.model_command_policy import ModelKey,VerifiedModel
from nc.switch_registration_review import checked_switch_endpoint
from nc import model_command_trial as trial


class ModelCommandSession(unittest.TestCase):
    def setUp(self):
        self.endpoint=checked_switch_endpoint('192.0.2.77',22,())
        self.proof=VerifiedModel('a','a'*64,ModelKey('BB','aos-s','JL074A'),'16.11')
        self.allowed=Mock(return_value=True)
        self.session=SimpleNamespace(endpoint=self.endpoint,verified_model=self.proof,account_revision=7,
            trusted=True,authenticated=True,read_complete=Mock(return_value=('1 min ave: 0 percent',True)))

    def read(self,command='show cpu',account=7):
        return trial.read_reviewed_model_command(self.session,self.endpoint,self.proof,'cpu',command,
                    account_revision=account,authorized=self.allowed)

    def test_valid_read_only_command_once_exact_scope(self):
        result=self.read('SHOW   CPU')
        self.assertEqual((result.device,result.command,result.complete,result.status),(self.proof,'show cpu',True,'success'))
        self.session.read_complete.assert_called_once_with('show cpu',max_bytes=65536)
        self.assertNotIn('1 min ave',repr(result))

    def test_untrusted_model_account_or_non_allowlisted_command_never_reads(self):
        self.assertIsNone(self.read('show tech'))
        self.assertIsNone(self.read(account=8))
        self.session.verified_model=replace(self.proof,registration='b'*64)
        self.assertIsNone(self.read())
        self.session.verified_model=self.proof;self.session.trusted=False
        self.assertIsNone(self.read());self.session.read_complete.assert_not_called()

    def test_revoked_or_unbounded_response_not_usable(self):
        self.allowed.side_effect=[True,False]
        self.assertIsNone(self.read());self.session.read_complete.assert_called_once()
        self.allowed.side_effect=None;self.allowed.return_value=True
        self.session.read_complete.return_value=('x'*65537,True)
        self.assertIsNone(self.read())
        self.session.read_complete.return_value=('1 min ave: 0 percent',False)
        result=self.read();self.assertFalse(result.complete)
        self.session.read_complete.side_effect=TimeoutError()
        result=self.read();self.assertEqual((result.status,result.complete,result.output),('timeout',False,''))
