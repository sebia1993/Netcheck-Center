import unittest

from nc.model_command_policy import ModelKey, VerifiedModel
from nc.model_command_review import ModelCommandReview
from nc.model_command_trial import finish_model_command_trial

KEY = ModelKey("WLC", "aos8", "7240XM")
TESTED = VerifiedModel("test-device", "b"*32, KEY, "8.10.0.1")
ARGS = dict(owner="local", config_revision=4, account_revision=2)
THRESHOLDS = {"cpu_warn": 75, "cpu_crit": 90}


class ModelCommandTrialTest(unittest.TestCase):
    def setUp(self):
        self.review = ModelCommandReview()
        self.token = self.review.begin(TESTED, (TESTED,), "cpu", "show cpu", **ARGS)

    def finish(self, target=TESTED, output="user 0% system 0% idle 100%"):
        return finish_model_command_trial(
            self.review, self.token, TESTED, (TESTED,), "cpu", "show cpu",
            observed_device=target, observed_command="show cpu", output=output,
            complete=True, transport_status="success", thresholds=THRESHOLDS, **ARGS,
        )

    def test_complete_response_from_exact_target_can_be_applied_once(self):
        result = self.finish()
        self.assertEqual((result.ready, result.metric.value), (True, 0))
        claim = lambda: self.review.claim(
            self.token, TESTED, (TESTED,), "cpu", "show cpu", **ARGS
        )
        self.assertEqual(claim(), "show cpu")
        self.assertIsNone(claim())

    def test_different_registration_never_issues_receipt(self):
        stale = VerifiedModel(TESTED.device_id, "c"*32, KEY, TESTED.firmware)
        result = self.finish(stale)
        self.assertEqual((result.ready, result.metric.reason), (False, "response_scope_unverified"))
        self.assertFalse(self.finish().ready)

    def test_valid_scope_with_incomplete_metric_cannot_be_replayed(self):
        self.assertFalse(self.finish(output="user 0% system 0%").ready)
        self.assertFalse(self.finish().ready)
