"""Focused tests with an in-memory adapter. No sockets or equipment."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from nc.switch_identity_session import read_switch_identity
from nc.switch_registration_review import checked_switch_endpoint


class SwitchIdentitySessionTests(unittest.TestCase):
    def setUp(self):
        self.endpoint = checked_switch_endpoint("192.0.2.77",2222,[])
        self.session = SimpleNamespace(
            endpoint=self.endpoint,trusted=True,authenticated=True,platform="aos-s",
            read=Mock(side_effect=[
                "RAM and Flash - System Memory Information\nSystem Name : LAB\nProduct SKU : JL075A\n",
                "Software revision : KB.16.11.0023",
            ]))
        self.allowed = Mock(return_value=True)

    def read(self, endpoint=None):
        return read_switch_identity(self.session,endpoint or self.endpoint,authorized=self.allowed)

    def test_exact_session_reads_fixed_model_commands_and_parses_without_returning_raw(self):
        found = self.read()
        self.assertEqual((found.platform,found.hostname,found.model_name,found.version),
                         ("aos-s","LAB","Aruba 3810M JL075A","KB.16.11.0023"))
        self.assertEqual([c.args[0] for c in self.session.read.call_args_list],
                         ["show system memory","show system information"])
        self.assertTrue(all(c.kwargs["max_bytes"]==65536 for c in self.session.read.call_args_list))

    def test_comware_uses_only_the_fixed_filtered_requests(self):
        from tests.test_switch_identity import COMWARE

        self.session.platform = "comware"
        self.session.read.side_effect = [COMWARE, "sysname LAB-CW-01"]
        found = self.read()
        self.assertEqual((found.platform,found.hostname,found.version),("comware","LAB-CW-01","7.1.070 R2702P01"))
        self.assertEqual([c.args[0] for c in self.session.read.call_args_list],
                         ["display version","display current-configuration | include sysname"])

    def test_wrong_endpoint_untrusted_or_unsupported_never_reads(self):
        self.assertEqual(self.read(checked_switch_endpoint("192.0.2.77",22,[])),"unverified")
        self.session.trusted = False
        self.assertEqual(self.read(),"trust_required")
        self.session.trusted = True
        self.session.authenticated = False
        self.assertEqual(self.read(),"unverified")
        self.session.authenticated = True
        self.session.platform = "unknown"
        self.assertEqual(self.read(),"unverified")
        self.session.read.assert_not_called()

    def test_revocation_before_second_read_stops_without_identity(self):
        self.allowed.side_effect = [True,True,False]
        self.assertEqual(self.read(),"unverified")
        self.session.read.assert_called_once()

    def test_timeout_denied_truncated_and_large_output_are_not_used_as_evidence(self):
        for failure, expected in ((PermissionError(), "permission_denied"),
                                  (TimeoutError(), "timeout"),
                                  ("Permission denied", "permission_denied"),
                                  ("Unknown command", "unverified"),
                                  ("x"*65537, "unverified"),
                                  ("RAM and Flash - System Memory Information\n---- MORE ----", "unverified")):
            with self.subTest(expected=expected):
                self.session.read.reset_mock()
                self.session.read.side_effect = [failure]
                self.assertEqual(self.read(),expected)
                self.session.read.assert_called_once()
