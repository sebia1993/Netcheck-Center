"""Bounded trusted SSH inspection with fake socket/transport; never connects."""
import unittest
from unittest.mock import Mock
from collections import deque
from nc.switch_registration_review import SwitchEndpoint
from nc.credentials import Credential

class InspectorTests(unittest.TestCase):
    def setUp(self):
        self.endpoint=SwitchEndpoint("192.0.2.77",22)
        self.wire=Mock()
        self.wire.getpeername.return_value=(self.endpoint.host,22)
        self.transport=Mock()
        self.transport.is_authenticated.return_value=True
        self.transport.is_active.return_value=True
        self.channel=Mock()
        self.channel.recv.side_effect=deque([
            b"<fixture>", b"display version\r\nHPE Comware Software, Version 7.1.070, Release 1234\r\nHPE FF 5940 Switch uptime is 3 days\r\n<fixture>",
            b"display current-configuration | include sysname\r\nsysname fixture\r\n<fixture>"])
        self.transport.open_session.return_value=self.channel
        self.connect=Mock(return_value=self.wire)
        self.factory=Mock(return_value=self.transport)
        self.check=Mock(return_value=True)
        self.allowed=Mock(return_value=True)
    def inspect(self):
        from nc.switch_inspector import TrustedSwitchInspector
        return TrustedSwitchInspector(connect=self.connect,transport_factory=self.factory,check_host_key=self.check)(
            self.endpoint,Credential("fixture","fixture-only"),{"connect_timeout":10},authorized=self.allowed)
    def test_one_known_host_auth_then_two_scoped_reads(self):
        result=self.inspect()
        self.assertEqual((result.status,result.hostname,result.model_name),("verified","fixture","HPE FF 5940"))
        self.assertEqual([x.args[0] for x in self.channel.sendall.call_args_list],
             [b"display version\n",b"display current-configuration | include sysname\n"])
        self.transport.auth_password.assert_called_once_with("fixture","fixture-only",fallback=False)
        self.transport.close.assert_called_once()
        self.wire.close.assert_called_once()
    def test_aos_switch_discovery_has_exact_three_reads_one_login(self):
        from tests.test_switch_identity import AOS
        self.channel.recv.side_effect=deque([
            b"fixture#",
            b"show version\r\nImage stamp: KB.16.10.0027\r\nfixture#",
            ("show system memory\r\n"+AOS+"\r\nfixture#").encode(),
            b"show system information\r\nSoftware revision : KB.16.10.0027\r\nfixture#"])
        result=self.inspect()
        self.assertEqual((result.role,result.platform,result.status,result.product_code),
                         ("BB","aos-s","verified","JL075A"))
        self.assertEqual([x.args[0] for x in self.channel.sendall.call_args_list],
                         [b"show version\n",b"show system memory\n",b"show system information\n"])
        self.transport.auth_password.assert_called_once_with("fixture","fixture-only",fallback=False)
        self.transport.close.assert_called_once()
        self.wire.close.assert_called_once()

    def test_untrusted_never_authenticates_or_reads(self):
        self.check.return_value=False
        self.assertEqual(self.inspect(),"trust_required")
        self.transport.auth_password.assert_not_called()
        self.channel.sendall.assert_not_called()
    def test_pager_is_not_complete_and_no_followup(self):
        self.channel.recv.side_effect=deque([b"<fixture>",b"display version\r\n--More--"])
        self.assertEqual(self.inspect(),"unverified")
        self.channel.sendall.assert_called_once()
    def test_wrong_peer_never_authenticates(self):
        self.wire.getpeername.return_value=("192.0.2.99",22)
        self.assertEqual(self.inspect(),"unverified")
        self.transport.auth_password.assert_not_called()

    def test_exact_model_trial_three_reads_and_wrong_model_never_third(self):
        from nc.switch_inspector import TrustedSwitchInspector
        from nc.model_command_policy import VerifiedModel,ModelKey
        inspector=TrustedSwitchInspector(connect=self.connect,transport_factory=self.factory,check_host_key=self.check)
        self.channel.recv.side_effect=deque([
            b"<fixture>", b"display version\r\nHPE Comware Software, Version 7.1.070, Release 1234\r\nHPE FF 5940 Switch uptime is 3 days\r\n<fixture>",
            b"display current-configuration | include sysname\r\nsysname fixture\r\n<fixture>",
            b"display cpu-usage summary\r\n20% in last 1 minute\r\n<fixture>"])
        proof=VerifiedModel("d","a"*64,ModelKey("BB","comware","5940"),"7.1.070 R1234")
        device={"id":"d","host":self.endpoint.host,"port":self.endpoint.port,"role":"BB","platform":"comware","protocol":"ssh"}
        result=inspector.trial(proof,device,Credential("fixture","fixture-only"),"display cpu-usage summary",{"connect_timeout":10},item="cpu",authorized=self.allowed)
        self.assertEqual((result.device,result.command,result.complete),(proof,"display cpu-usage summary",True))
        self.assertEqual(self.channel.sendall.call_count,3)
        self.channel.sendall.reset_mock()
        self.channel.recv.side_effect=deque([
            b"<fixture>", b"display version\r\nHPE Comware Software, Version 7.1.070, Release 1234\r\nHPE FF 5940 Switch uptime is 3 days\r\n<fixture>",
            b"display current-configuration | include sysname\r\nsysname fixture\r\n<fixture>"])
        from dataclasses import replace
        self.assertIsNone(inspector.trial(replace(proof,firmware="7.2"),device,Credential("fixture","fixture-only"),"display cpu-usage summary",{"connect_timeout":10},item="cpu",authorized=self.allowed))
        self.assertEqual(self.channel.sendall.call_count,2)

    def test_controller_trial_reads_one_exact_version_then_approved_command(self):
        from nc.switch_inspector import TrustedSwitchInspector
        from nc.model_command_policy import VerifiedModel,ModelKey
        inspector=TrustedSwitchInspector(connect=self.connect,transport_factory=self.factory,check_host_key=self.check)
        for role,model in (("WLC","7240XM"),("WLC","7210"),("WLC","7220"),("MM","MM-VA")):
            with self.subTest(role=role,model=model):
                proof=VerifiedModel("d","a"*64,ModelKey(role,"aos8",model),"8.10.0.7")
                device={"id":"d","host":self.endpoint.host,"port":self.endpoint.port,"role":role,"platform":"","protocol":"ssh"}
                version=f"show version\r\nAruba Operating System Software.\r\nArubaOS (MODEL: {model}), Version 8.10.0.7\r\nfixture#".encode()
                self.channel.recv.side_effect=deque([b"fixture#",version,b"show cpu\r\nCPU usage: 20%\r\nfixture#"])
                self.channel.sendall.reset_mock()
                result=inspector.trial(proof,device,Credential("fixture","fixture-only"),"show cpu",{"connect_timeout":10},item="cpu",authorized=self.allowed)
                self.assertIsNotNone(result)
                self.assertEqual(result.device,proof)
                self.assertEqual([c.args[0] for c in self.channel.sendall.call_args_list],[b"show version\n",b"show cpu\n"])
                self.channel.recv.side_effect=deque([b"fixture#",version.replace(b"8.10.0.7",b"8.11.0.1")])
                self.channel.sendall.reset_mock()
                self.assertIsNone(inspector.trial(proof,device,Credential("fixture","fixture-only"),"show cpu",{"connect_timeout":10},item="cpu",authorized=self.allowed))
                self.assertEqual([c.args[0] for c in self.channel.sendall.call_args_list],[b"show version\n"])

    def test_controller_discovery_uses_exact_version_and_explicit_hostname(self):
        for role,model in (("WLC","7240XM"),("MM","MM-VA")):
            with self.subTest(role=role):
                self.channel.sendall.reset_mock()
                self.channel.recv.side_effect=deque([b"fixture#",
                    f"show version\r\nAruba Operating System Software.\r\nArubaOS (MODEL: {model}), Version 8.10.0.7\r\nHostname: LAB-CTRL\r\nfixture#".encode()])
                result=self.inspect()
                self.assertEqual((result.platform,result.role,result.model_name,result.hostname,result.status),
                    ("aos8",role,model,"LAB-CTRL","verified"))
                self.assertEqual([c.args[0] for c in self.channel.sendall.call_args_list],[b"show version\n"])
