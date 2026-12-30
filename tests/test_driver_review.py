import unittest
from unittest.mock import patch,Mock
from nc.collector import NetmikoDriver,ConnectFailure
from nc.config import normalize_device
from nc.credentials import Credential
from nc.switch_identity import SwitchIdentity

DEV=normalize_device(dict(id='test',role='BB',host='192.0.2.1',platform='comware',device_type='aruba_os'),0)
CRED=Credential('synthetic','synthetic')
SSH={'connect_timeout':2}
IDENT=SwitchIdentity('comware','LAB','HPE FF 5945 4-slot',version='7.1.070 R2702P01',status='verified')

class DriverReviewTests(unittest.TestCase):
    def test_wrong_explicit_driver_stops_before_connection(self):
        with patch('netmiko.ConnectHandler') as connect,patch('nc.collector.probe_connection') as probe:
            with self.assertRaises(ConnectFailure) as raised:
                NetmikoDriver().open(DEV,CRED,SSH)
            self.assertEqual(raised.exception.kind,'driver_mismatch')
            connect.assert_not_called();probe.assert_not_called()

    def test_driver_selection_and_identity(self):
        from nc.driver_review import resolve_driver,recommended_driver
        self.assertEqual(resolve_driver(dict(DEV,device_type='')).device_type,'hp_comware')
        self.assertEqual(resolve_driver(dict(DEV,platform='aos-s',device_type='')).device_type,'aruba_procurve')
        self.assertEqual(recommended_driver(IDENT),'hp_comware')
        self.assertEqual(recommended_driver(SwitchIdentity('comware','LAB','HPE FF 5945 48SFP28 8QSFP28',version='7.1.070',status='verified')),'hp_comware')
        self.assertIsNone(recommended_driver(SwitchIdentity('comware','LAB','HPE FF 5945 4-slot',status='partial')))
        self.assertIsNone(recommended_driver(SwitchIdentity('comware','LAB','unknown',version='7.1',status='verified')))

    def test_receipt_only_same_scope_then_consumed(self):
        from nc.driver_review import DriverReview,DriverTestResult,resolve_driver,review_target
        review=DriverReview()
        candidate=dict(DEV,device_type='hp_comware')
        scope=dict(owner='local',config_revision=1,registration='r1',account_epoch='a1')
        proof=DriverTestResult('success',IDENT,tuple((k,'success') for k in ('tcp','ssh','login','initialization','identity')),resolve_driver(candidate),review_target(candidate))
        token=review.begin(DEV,candidate,**scope)
        self.assertTrue(review.complete(token,proof,DEV,candidate,**scope))
        self.assertIsNone(review.consume(token,DEV,candidate,**dict(scope,account_epoch='a2')))
        token=review.begin(DEV,candidate,**scope)
        self.assertTrue(review.complete(token,proof,DEV,candidate,**scope))
        self.assertEqual(review.consume(token,DEV,candidate,**scope),{'platform':'comware','device_type':'hp_comware'})
        self.assertIsNone(review.consume(token,DEV,candidate,**scope))

    def test_candidate_real_driver_stages_and_no_probe(self):
        from netmiko.exceptions import NetmikoAuthenticationException
        from nc.collector import NetmikoSession
        candidate=dict(DEV,device_type="hp_comware")
        conn=Mock()
        transport=conn.remote_conn.get_transport.return_value
        transport.is_active.return_value=True;transport.is_authenticated.return_value=True
        transport.getpeername.return_value=("192.0.2.1",22)
        version="HPE Comware Software, Version 7.1.070, Release 2702P01\nHPE FF 5945 4-slot Switch uptime is 0 weeks"
        with patch("netmiko.ConnectHandler",return_value=conn) as factory, patch.object(NetmikoSession,"run",side_effect=[version,"sysname LAB"]) as commands, patch("nc.device_account_transport._known_key",return_value=True), patch("nc.collector.probe_connection") as probe:
            result=NetmikoDriver().test_candidate(candidate,CRED,SSH,authorized=lambda:True)
            self.assertEqual(result.status,"success")
            self.assertEqual(result.identity.model_name,IDENT.model_name)
            self.assertTrue(factory.call_args.kwargs["ssh_strict"])
            self.assertFalse(factory.call_args.kwargs["auto_connect"])
            self.assertEqual([c.args[0] for c in commands.call_args_list],["display version","display current-configuration | include sysname"])
            conn.establish_connection.assert_called_once();conn._try_session_preparation.assert_called_once()
            probe.assert_not_called()
        conn=Mock()
        conn.establish_connection.side_effect=NetmikoAuthenticationException("Authentication failed")
        with patch("netmiko.ConnectHandler",return_value=conn) as factory,patch.object(NetmikoSession,"run") as commands:
            result=NetmikoDriver().test_candidate(candidate,CRED,SSH,authorized=lambda:True)
            self.assertEqual(result.status,"auth_rejected")
            self.assertEqual(dict(result.steps)["login"],"failed")
            self.assertEqual(dict(result.steps)["initialization"],"not_run")
            conn._try_session_preparation.assert_not_called();commands.assert_not_called()
            self.assertEqual(factory.call_count,1)

    def test_3810m_actual_show_system_shape_and_preserved_driver(self):
        from pathlib import Path
        from nc.collector import NetmikoSession
        candidate=dict(DEV,platform="aos-s",device_type="aruba_procurve")
        conn=Mock();transport=conn.remote_conn.get_transport.return_value
        transport.is_active.return_value=True;transport.is_authenticated.return_value=True
        transport.getpeername.return_value=("192.0.2.1",22)
        system=(Path(__file__).parent/"fixtures"/"aoss_show_system.txt").read_text(encoding="utf-8")
        memory="RAM and Flash - System Memory Information\nSystem Name : SNU-BB-01\nProduct SKU : JL075A"
        with patch("netmiko.ConnectHandler",return_value=conn) as factory,patch.object(NetmikoSession,"run",side_effect=[system,memory]) as commands,patch("nc.device_account_transport._known_key",return_value=True):
            result=NetmikoDriver().test_candidate(candidate,CRED,SSH,authorized=lambda:True)
            self.assertEqual(result.status,"success")
            self.assertEqual(result.identity.model_name,"Aruba 3810M JL075A")
            self.assertEqual(factory.call_args.kwargs["device_type"],"aruba_procurve")
            self.assertEqual([c.args[0] for c in commands.call_args_list],["show system","show system memory"])

    def test_receipt_cancel_expiry_different_model_and_incomplete_steps(self):
        from nc.driver_review import DriverReview,DriverTestResult,resolve_driver,review_target
        now=[0];review=DriverReview(clock=lambda:now[0],ttl=10)
        candidate=dict(DEV,device_type="hp_comware")
        scope=dict(owner="local",config_revision=1,registration="r1",account_epoch="a1")
        proof=DriverTestResult("success",IDENT,tuple((k,"success") for k in ("tcp","ssh","login","initialization","identity")),resolve_driver(candidate),review_target(candidate))
        for mode in ("cancel","expiry","revision","target"):
            token=review.begin(DEV,candidate,**scope)
            self.assertTrue(review.complete(token,proof,DEV,candidate,**scope))
            if mode=="cancel":review.cancel("local")
            if mode=="expiry":now[0]+=10
            if mode=="revision":self.assertIsNone(review.consume(token,DEV,candidate,**dict(scope,config_revision=2)));continue
            if mode=="target":self.assertIsNone(review.consume(token,dict(DEV,id="other"),dict(candidate,id="other"),**scope));continue
            self.assertIsNone(review.consume(token,DEV,candidate,**scope))
        token=review.begin(DEV,candidate,**scope,expected=SwitchIdentity("comware","LAB","HPE FF 5945 48SFP28 8QSFP28",version=IDENT.version,status="verified"))
        self.assertFalse(review.complete(token,proof,DEV,candidate,**scope))
        token=review.begin(DEV,candidate,**scope)
        self.assertFalse(review.complete(token,DriverTestResult("success",IDENT),DEV,candidate,**scope))
    def test_actual_netmiko_comware_preparation_no_enable_both_models(self):
        from netmiko import ssh_dispatcher
        from nc.collector import NetmikoSession
        cls=ssh_dispatcher("hp_comware")
        for model in ("HPE FF 5945 4-slot","HPE FF 5945 48SFP28 8QSFP28"):
            with self.subTest(model=model):
                conn=Mock()
                transport=conn.remote_conn.get_transport.return_value
                transport.is_active.return_value=True;transport.is_authenticated.return_value=True
                transport.getpeername.return_value=("192.0.2.1",22)
                conn._test_channel_read.return_value="<LAB>"
                conn._try_session_preparation.side_effect=lambda:cls.session_preparation(conn)
                candidate=dict(DEV,device_type="hp_comware")
                version=f"HPE Comware Software, Version 7.1.070, Release R6616\n{model} Switch uptime is 0 weeks"
                # Versions from real example use the numeric release without
                # the presentation's prefixed R.
                version=version.replace("Release R","Release ")
                with patch("netmiko.ConnectHandler",return_value=conn),patch.object(NetmikoSession,"run",side_effect=[version,"sysname LAB"]),patch("nc.device_account_transport._known_key",return_value=True):
                    proof=NetmikoDriver().test_candidate(candidate,CRED,SSH,authorized=lambda:True)
                self.assertEqual(proof.status,"success")
                self.assertEqual(proof.identity.model_name,model)
                conn.disable_paging.assert_called_once_with(command="screen-length disable")
                conn.enable.assert_not_called()
                conn.config_mode.assert_not_called()
                conn.disconnect.assert_called_once()

if __name__=='__main__': unittest.main()
