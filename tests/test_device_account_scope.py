"""With mock records, tie account repair to the reviewed registered device."""
from copy import deepcopy
import unittest

from nc.device_account_scope import review_common_refusal


DEVICE = dict(id="fixture-1", host="192.0.2.1", port=22, protocol="ssh",
              role="WLC", platform="", device_type="aruba_os", enabled=True,
              name="old name", credential="shared")
RESULT = {**DEVICE, "connected": False,
          "checks": [{"key": "ssh", "source": "auth", "level": "unknown"}]}


class DeviceAccountScope(unittest.TestCase):
    def review(self, device=None, result=None, used_shared=True):
        return review_common_refusal(
            deepcopy(DEVICE if device is None else device),
            deepcopy(RESULT if result is None else result), run_id=42, config_revision=3, account_revision=7, used_shared=used_shared)

    def test_exact_registered_target_and_reviewed_account_are_required(self):
        captured = self.review()
        self.assertIsNotNone(captured)
        self.assertTrue(captured.matches(dict(DEVICE, name="new display name"),
                                         run_id=42, config_revision=3, account_revision=7))
        for delta in ({"id":"fixture-2"}, {"host":"192.0.2.2"}, {"port":2222},
                      {"protocol":"telnet"}, {"role":"BB"}, {"platform":"aos-s"},
                      {"device_type":"other"}, {"enabled":False}, {"credential":"other"}):
            self.assertFalse(captured.matches({**DEVICE,**delta},run_id=42,
                                              config_revision=3,account_revision=7), delta)
        self.assertFalse(captured.matches(DEVICE,run_id=41,config_revision=3,account_revision=7))
        self.assertFalse(captured.matches(DEVICE,run_id=42,config_revision=4,account_revision=7))
        self.assertFalse(captured.matches(DEVICE,run_id=42,config_revision=3,account_revision=8))

    def test_only_single_structured_login_denial_counts(self):
        for source in ("timeout", "connection", "credential", "command_denied", ""):
            result = {**RESULT, "checks":[{"key":"ssh","source":source,"level":"unknown",
                                            "summary":"fixture authentication failure"}]}
            self.assertIsNone(self.review(result=result))
        self.assertIsNone(self.review(result={**RESULT,"connected":True}))
        self.assertIsNone(self.review(result={**RESULT,"checks":[*RESULT["checks"],*RESULT["checks"]]}))
        self.assertIsNone(self.review(result={**RESULT,"id":"fixture-2"}))
        self.assertIsNone(self.review(result={**RESULT,"host":"192.0.2.2"}))
        self.assertIsNone(self.review(device={**DEVICE,"enabled":False}))
        self.assertIsNone(self.review(used_shared=False))
        self.assertIsNone(self.review(used_shared=None))
        self.assertIsNone(self.review(used_shared=1))
