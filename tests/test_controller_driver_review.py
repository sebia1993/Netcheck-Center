"""Exact AOS8 controller candidate verification and Telnet fail-closed."""
import unittest
from unittest.mock import Mock,patch
from nc.collector import NetmikoDriver,NetmikoSession
from nc.config import normalize_device
from nc.credentials import Credential
from nc.driver_review import DriverReview,resolve_driver
from nc.switch_identity import SwitchIdentity

CRED=Credential("synthetic","synthetic")
SCOPE=dict(owner="local",config_revision=1,registration="r1",account_epoch="a1")
def device(role):
    return normalize_device(dict(id="target",role=role,host="192.0.2.1",device_type="aruba_os"),0)

class ControllerReview(unittest.TestCase):
    def test_actual_role_controller_read_one_version_and_save(self):
        for role,model in (("WLC","7240XM"),("MM","MM-VA")):
            with self.subTest(role=role):
                current=device(role);candidate=dict(current,device_type="aruba_os")
                conn=Mock();tr=conn.remote_conn.get_transport.return_value
                tr.is_active.return_value=tr.is_authenticated.return_value=True
                tr.getpeername.return_value=("192.0.2.1",22)
                conn.check_enable_mode.return_value=False;conn.secret=""
                # Capture real class before mocking its factory.
                from nc.collector import _aruba_class
                real_cls=_aruba_class()
                conn._try_session_preparation.side_effect=lambda:real_cls.session_preparation(conn)
                version=f"Aruba Operating System Software.\nArubaOS (MODEL: {model}), Version 8.10.0.10\nHostname: LAB\n"
                factory=Mock(return_value=conn)
                with patch("nc.collector._aruba_class",return_value=factory),patch.object(NetmikoSession,"run",return_value=version) as run,patch("nc.device_account_transport._known_key",return_value=True):
                    result=NetmikoDriver().test_candidate(candidate,CRED,{"connect_timeout":2},authorized=lambda:True)
                self.assertEqual(result.status,"success")
                self.assertEqual((result.identity.role,result.identity.model_name),(role,model))
                self.assertEqual(run.call_count,1);self.assertEqual(run.call_args.args[0],"show version")
                conn.enable.assert_not_called()
                self.assertTrue(factory.call_args.kwargs["ssh_strict"])
                self.assertNotIn("secret",factory.call_args.kwargs)
                review=DriverReview();token=review.begin(current,candidate,**SCOPE)
                self.assertTrue(review.complete(token,result,current,candidate,**SCOPE))
                self.assertEqual(review.consume(token,current,candidate,**SCOPE),{"platform":"","device_type":"aruba_os"})

    def test_telnet_candidate_refused_before_transport_and_controller_role_mismatch(self):
        telnet=normalize_device(dict(id="t",role="BB",protocol="telnet",host="192.0.2.2"),0)
        with patch("netmiko.ConnectHandler") as factory:
            self.assertEqual(NetmikoDriver().test_candidate(telnet,CRED,{"connect_timeout":2},authorized=lambda:True).status,"unsupported")
            factory.assert_not_called()
        current=device("MM");candidate=dict(current,platform="comware")
        with self.assertRaises(ValueError):resolve_driver(candidate)
        conn=Mock();tr=conn.remote_conn.get_transport.return_value
        tr.is_active.return_value=tr.is_authenticated.return_value=True;tr.getpeername.return_value=("192.0.2.1",22)
        version="Aruba Operating System Software.\nArubaOS (MODEL: 7240XM), Version 8.10.0.10\nHostname: LAB\n"
        with patch("nc.collector._aruba_class",return_value=Mock(return_value=conn)),patch.object(NetmikoSession,"run",return_value=version),patch("nc.device_account_transport._known_key",return_value=True):
            result=NetmikoDriver().test_candidate(current,CRED,{"connect_timeout":2},authorized=lambda:True)
        self.assertEqual(result.status,"identity_unverified")

    def test_unknown_hostname_or_auth_refusal_no_controller_receipt(self):
        from netmiko.exceptions import NetmikoAuthenticationException
        current=device("WLC")
        conn=Mock();tr=conn.remote_conn.get_transport.return_value
        tr.is_active.return_value=tr.is_authenticated.return_value=True
        tr.getpeername.return_value=("192.0.2.1",22)
        version="Aruba Operating System Software.\nArubaOS (MODEL: 7240XM), Version 8.10.0.10\n"
        with patch("nc.collector._aruba_class",return_value=Mock(return_value=conn)),patch.object(NetmikoSession,"run",return_value=version),patch("nc.device_account_transport._known_key",return_value=True):
            result=NetmikoDriver().test_candidate(current,CRED,{"connect_timeout":2},authorized=lambda:True)
        self.assertEqual(result.status,"identity_unverified")
        review=DriverReview();token=review.begin(current,current,**SCOPE)
        self.assertFalse(review.complete(token,result,current,current,**SCOPE))
        self.assertIsNone(review.consume(token,current,current,**SCOPE))
        conn=Mock();conn.establish_connection.side_effect=NetmikoAuthenticationException("Authentication failed")
        factory=Mock(return_value=conn)
        with patch("nc.collector._aruba_class",return_value=factory),patch.object(NetmikoSession,"run") as command:
            denied=NetmikoDriver().test_candidate(current,CRED,{"connect_timeout":2},authorized=lambda:True)
        self.assertEqual(denied.status,"auth_rejected")
        self.assertEqual(dict(denied.steps)["initialization"],"not_run")
        factory.assert_called_once();command.assert_not_called()

if __name__=="__main__":unittest.main()
