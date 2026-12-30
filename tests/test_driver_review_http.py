"""Actual local HTTP and atomic on-disk driver review; no real device transport."""
import http.client
import time
import json
from pathlib import Path
from threading import Thread
from unittest import TestCase
from unittest.mock import Mock,patch
from nc.collector import NetmikoDriver,NetmikoSession
from nc.credentials import Credential
from nc.server import App,serve
from tests import test_engine_model_command_review
from tests.test_e2e_ssh import comware
from tests.test_aoss import aoss_responder

class DriverReviewHttp(TestCase):
    def setUp(self):
        fixture=test_engine_model_command_review.EngineModelReview()
        fixture.setUp();self.addCleanup(fixture.doCleanups);self.engine=fixture.engine
        self.engine.driver=NetmikoDriver()
        self.app=App(self.engine,Path("web"));self.server=serve(self.app,"127.0.0.1",0)
        self.addCleanup(self.server.server_close)
        Thread(target=self.server.serve_forever,kwargs={"poll_interval":.02},daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.port=self.server.server_port
        self.base={"window":"a"*32,"device_id":"a","platform":"comware","device_type":"hp_comware"}
        self.calls=[]
        self.model="HPE FF 5945 4-slot"

    def post(self,body,*,origin=None,token=None):
        h={"Origin":origin or f"http://127.0.0.1:{self.port}",
           "X-NC-Token":self.app.token if token is None else token,"Content-Type":"application/json"}
        conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=5)
        try:
            conn.request("POST","/api/driver-review",json.dumps(body),h)
            reply=conn.getresponse();self.assertEqual(reply.getheader("Cache-Control"),"no-store")
            return reply.status,json.loads(reply.read())
        finally:conn.close()

    def synthetic_factory(self,**kwargs):
        from netmiko import ssh_dispatcher
        self.calls.append((kwargs["device_type"],kwargs["host"]))
        self.assertTrue(kwargs["ssh_strict"]);self.assertFalse(kwargs["auto_connect"])
        conn=Mock();transport=conn.remote_conn.get_transport.return_value
        transport.is_active.return_value=transport.is_authenticated.return_value=True
        transport.getpeername.return_value=(kwargs["host"],kwargs["port"])
        conn._test_channel_read.return_value="<LAB>"
        conn._try_session_preparation.side_effect=lambda:ssh_dispatcher(kwargs["device_type"]).session_preparation(conn)
        self.connection=conn
        return conn

    def synthetic_output(self,_,command,timeout):
        if command=="display version":
            return f"HPE Comware Software, Version 7.1.070, Release 6616\n{self.model} Switch uptime is 1 day"
        self.assertEqual(command,"display current-configuration | include sysname")
        return "sysname LAB"

    def test_actual_http_exact_one_target_atomic_save_cancel_and_auth_revision(self):
        before=self.engine.cfg.get()
        req=dict(self.base,action="test")
        self.assertEqual(self.post(req,origin="https://example.invalid")[0],403)
        self.assertEqual(self.post(req,token="wrong")[0],403)
        self.assertEqual(self.post(dict(req,credential="fake"))[0],400)
        self.assertEqual(self.calls,[])
        with patch("netmiko.ConnectHandler",side_effect=self.synthetic_factory),patch.object(NetmikoSession,"run",autospec=True,side_effect=self.synthetic_output),patch("nc.device_account_transport._known_key",return_value=True):
            code,ready=self.post(req);self.assertEqual((code,ready["status"]),(200,"ready"))
            self.assertEqual(ready["identity"]["model_name"],self.model)
            self.connection.enable.assert_not_called()
            self.assertEqual(self.engine.cfg.get(),before)
            save=dict(self.base,action="save",receipt=ready["receipt"])
            self.assertEqual(self.post(dict(save,window="b"*32))[0],409)
            self.assertEqual(self.post(dict(action="cancel",window=self.base["window"]))[0],200)
            self.assertEqual(self.post(save)[0],409)
            self.assertEqual(self.engine.cfg.get(),before)
            code,ready=self.post(req);self.assertEqual(code,200)
            save["receipt"]=ready["receipt"]
            self.engine.creds.set("shared",Credential("changed","synthetic"),False)
            self.assertEqual(self.post(save)[0],409)
            self.assertEqual(self.engine.cfg.get(),before)
            # Actual read-only proof with second verified hardware variant.
            self.model="HPE FF 5945 48SFP28 8QSFP28"
            code,ready=self.post(req);self.assertEqual(code,200)
            self.assertEqual(ready["identity"]["model_name"],self.model)
            save["receipt"]=ready["receipt"]
            code,saved=self.post(save);self.assertEqual((code,saved["status"]),(200,"saved"))
            self.assertEqual(saved["device"]["id"],"a")
            self.assertEqual(saved["device"]["device_type"],"hp_comware")
            self.assertEqual(self.post(save)[0],409)
            after=self.engine.cfg.get()
            self.assertEqual(after["devices"][1:],before["devices"][1:])
            self.assertEqual(after["devices"][0]["platform"],"comware")
            from nc.config import ConfigStore
            from nc.driver_review import resolve_driver
            reopened=ConfigStore(self.engine.cfg.path).get()
            self.assertEqual(reopened["devices"],after["devices"])
            self.assertEqual(resolve_driver(reopened["devices"][0]).device_type,"hp_comware")
            self.assertEqual(resolve_driver(reopened["devices"][1]).device_type,"aruba_procurve")
            self.assertEqual(self.calls,[("hp_comware","192.0.2.1")]*3)

    def test_failed_login_initialization_and_unknown_model_never_save(self):
        from netmiko.exceptions import NetmikoAuthenticationException
        before=self.engine.cfg.get()
        req=dict(self.base,action="test")
        conn=Mock();conn.establish_connection.side_effect=NetmikoAuthenticationException("Authentication failed")
        with patch("netmiko.ConnectHandler",return_value=conn) as factory,patch.object(NetmikoSession,"run") as commands,patch("nc.collector.probe_connection") as probe:
            status,body=self.post(req)
            self.assertEqual((status,body["status"]),(409,"auth_rejected"))
            self.assertEqual(body["steps"]["login"],"failed")
            self.assertEqual(body["steps"]["initialization"],"not_run")
            self.assertEqual(body["steps"]["identity"],"not_run")
            factory.assert_called_once();commands.assert_not_called();probe.assert_not_called()
            conn._try_session_preparation.assert_not_called()
            self.assertNotIn("receipt",body)
        self.model="HPE Unknown"
        with patch("netmiko.ConnectHandler",side_effect=self.synthetic_factory),patch.object(NetmikoSession,"run",autospec=True,side_effect=self.synthetic_output),patch("nc.device_account_transport._known_key",return_value=True):
            status,body=self.post(req)
            self.assertEqual((status,body["status"]),(409,"identity_unverified"))
            self.assertEqual(body["steps"]["identity"],"failed")
            self.assertNotIn("receipt",body)
        self.assertEqual(self.post(dict(self.base,action="save",receipt="a"*48))[0],409)
        self.assertEqual(self.engine.cfg.get(),before)

    def test_saved_both_ff_variants_manual_and_actual_scheduler(self):
        before=self.engine.cfg.get()
        cfg=self.engine.cfg.get()
        cfg["ssh"].update(batch=False,parallel=1,retries=2)
        cfg["schedule"].update(enabled=True)
        self.engine.cfg.save(cfg)
        with patch("netmiko.ConnectHandler",side_effect=self.synthetic_factory),patch.object(NetmikoSession,"run",autospec=True,side_effect=self.synthetic_output),patch("nc.device_account_transport._known_key",return_value=True):
            for ident,model in (("a","HPE FF 5945 4-slot"),("c","HPE FF 5945 48SFP28 8QSFP28")):
                self.model=model
                request=dict(self.base,device_id=ident,action="test")
                status,ready=self.post(request)
                self.assertEqual((status,ready["status"]),(200,"ready"))
                self.assertEqual(ready["identity"]["model_name"],model)
                self.assertEqual(self.post(dict(request,action="save",receipt=ready["receipt"]))[0],200)
        self.assertEqual(self.engine.cfg.get()["devices"][1],before["devices"][1])
        calls=[];commands=[]
        def factory(**kwargs):
            calls.append((kwargs["host"],kwargs["device_type"],kwargs["username"]))
            conn=Mock();conn.host=kwargs["host"];conn.device_type=kwargs["device_type"]
            return conn
        def read(session,command,timeout):
            host=session.conn.host;commands.append((host,command))
            if host=="192.0.2.2":return aoss_responder({})(command)
            if command=="display version":
                model="HPE FF 5945 4-slot" if host.endswith(".1") else "HPE FF 5945 48SFP28 8QSFP28"
                return f"HPE Comware Software, Version 7.1.070, Release 6616\n{model} Switch uptime is 1 day"
            return comware({})(command)
        expected=[("192.0.2.1","hp_comware","fixture"),("192.0.2.2","aruba_procurve","fixture"),("192.0.2.3","hp_comware","fixture")]
        with patch("netmiko.ConnectHandler",side_effect=factory),patch.object(NetmikoSession,"run",autospec=True,side_effect=read),patch("nc.collector.probe_connection") as probe:
            for trigger in ("manual","auto"):
                calls.clear();commands.clear()
                if trigger=="manual":
                    rid=self.engine.run_blocking("manual")
                else:
                    self.engine.next_run=time.time()-1;self.engine._wake.clear()
                    self.engine._scheduler_step()
                    until=time.monotonic()+5
                    while self.engine.running and time.monotonic()<until:time.sleep(.02)
                    self.assertFalse(self.engine.running)
                    rid=self.engine.store.list_runs(1)[0]["id"]
                self.assertIsNotNone(rid)
                run=self.engine.store.get_run(rid)
                self.assertEqual(run["trigger"],trigger)
                self.assertEqual(sorted(calls),expected)
                for ident,host,first in (("a","192.0.2.1","display version"),("b","192.0.2.2","show system"),("c","192.0.2.3","display version")):
                    self.assertTrue(run["devices"][ident]["connected"])
                    self.assertEqual(next(cmd for h,cmd in commands if h==host),first)
                self.assertFalse(any(h=="192.0.2.2" and c.startswith("display") for h,c in commands))
                self.assertFalse(any(c in ("enable","system-view") for _,c in commands))
            probe.assert_not_called()

    def test_exception_denied_then_driver_review_requires_account_reentry(self):
        from netmiko.exceptions import NetmikoAuthenticationException
        dev=self.engine.cfg.get()["devices"][0]
        registration=self.engine.cfg.account_target_revision(dev)
        store=self.engine.store
        self.assertTrue(store.replace_device_account_attachment(dev,registration,
            store.device_account_attachment(dev,registration),"a"*32))
        exception=Credential("fixture-exception","synthetic")
        attempts=[]
        def denied(**kwargs):
            attempts.append((kwargs["host"],kwargs["username"]))
            if kwargs["host"]==dev["host"]:raise NetmikoAuthenticationException("Authentication failed")
            conn=Mock();conn.host=kwargs["host"];return conn
        with patch.object(self.engine.creds,"read_device_vault",return_value=exception):
            with patch("netmiko.ConnectHandler",side_effect=denied),patch.object(NetmikoSession,"run",return_value="% Unknown command"),patch.object(NetmikoSession,"run_batch",return_value={}),patch("nc.collector.probe_connection") as probe:
                rid=self.engine.run_blocking("manual")
                self.assertIsNotNone(rid)
                target=self.engine.store.get_run(rid)["devices"]["a"]
                self.assertFalse(target["connected"])
                self.assertIn("exception_auth",[c.get("source") for c in target["checks"]])
                self.assertEqual([x for x in attempts if x[0]==dev["host"]],[(dev["host"],"fixture-exception")])
                probe.assert_not_called()
            with patch("netmiko.ConnectHandler",side_effect=self.synthetic_factory) as factory,patch.object(NetmikoSession,"run",autospec=True,side_effect=self.synthetic_output),patch("nc.device_account_transport._known_key",return_value=True):
                request=dict(self.base,action="test")
                status,ready=self.post(request)
                self.assertEqual(status,200)
                self.assertEqual(factory.call_args.kwargs["username"],"fixture-exception")
                status,saved=self.post(dict(request,action="save",receipt=ready["receipt"]))
                self.assertEqual(status,200)
                self.assertFalse(saved["device"]["enabled"])
                self.assertEqual(saved["device"]["registration_hold"],"account")
            attempts.clear()
            with patch("netmiko.ConnectHandler",side_effect=denied),patch.object(NetmikoSession,"run",return_value="% Unknown command"),patch.object(NetmikoSession,"run_batch",return_value={}):
                rid=self.engine.run_blocking("auto")
                self.assertIsNotNone(rid)
                self.assertNotIn(dev["host"],[host for host,_ in attempts])

if __name__=="__main__":
    import unittest
    unittest.main()
