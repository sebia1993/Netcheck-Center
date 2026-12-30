"""No device access: isolate a session credential after one confirmed login."""
from unittest import TestCase
from unittest.mock import Mock

from nc.credentials import Credential
from nc.device_account_scope import review_common_refusal
from nc.device_account_session import SessionExceptions
from tests.test_device_account_scope import DEVICE, RESULT


class SessionExceptionsTest(TestCase):
    def setUp(self):
        self.store = SessionExceptions()
        self.versions = dict(run_id=42, config_revision=3, account_revision=7)
        self.review = review_common_refusal(DEVICE, RESULT, used_shared=True, **self.versions)
        self.secret = Credential("fixture-other","fixture-secret","not-retained")
        self.allowed = Mock(return_value=True)

    def apply(self, verify, *, current=None, secret=None):
        return self.store.verify_and_apply(self.review, DEVICE, secret or self.secret,
                   verify=verify, authorized=self.allowed, current=current or (lambda: (DEVICE,self.versions)))

    def test_success_one_request_and_no_transfer_to_second_target(self):
        verify = Mock(return_value="success")
        self.assertEqual(self.apply(verify),"applied")
        verify.assert_called_once()
        self.assertEqual(verify.call_args.args[0]["id"], DEVICE["id"])
        self.assertEqual(verify.call_args.args[1].secret, "")
        state, account = self.store.resolve(dict(DEVICE,name="renamed"))
        self.assertEqual((state, account.username, account.password, account.secret),
                         ("exception","fixture-other","fixture-secret",""))
        self.assertEqual(self.store.resolve(dict(DEVICE,id="other")),("shared",None))
        self.assertEqual(self.store.resolve(dict(DEVICE,port=2222)),("blocked",None))
        account.password = "caller mutated"
        self.assertEqual(self.store.resolve(DEVICE)[1].password,"fixture-secret")

    def test_failed_or_stale_review_keeps_previous_exception(self):
        self.assertEqual(self.apply(Mock(return_value="success")),"applied")
        newer = Credential("new-name","new-password")
        for failure in ("rejected","timeout","unverified","cancelled"):
            self.assertEqual(self.apply(Mock(return_value=failure), secret=newer),failure)
            self.assertEqual(self.store.resolve(DEVICE)[1].password,"fixture-secret")
        cur = Mock(side_effect=[(DEVICE,self.versions), (DEVICE,{**self.versions,"account_revision":8})])
        self.assertEqual(self.apply(Mock(return_value="success"),current=cur,secret=newer),"stale")
        self.assertEqual(self.store.resolve(DEVICE)[1].password,"fixture-secret")

    def test_denied_calls_and_concurrent_attempt_do_not_trigger_another_login(self):
        nested = Mock(return_value="success")
        def verification(*_):
            self.assertEqual(self.apply(nested),"busy")
            return "success"
        self.assertEqual(self.apply(verification),"applied")
        nested.assert_not_called()
        self.allowed.return_value = False
        self.assertEqual(self.apply(nested),"stale")
        nested.assert_not_called()
