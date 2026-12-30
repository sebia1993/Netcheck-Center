"""Configured command selection on the exact current authenticated session."""
import unittest
from unittest.mock import Mock
from nc.commands import commands_for
from nc.model_command_policy import ModelKey, VerifiedModel
from nc.collector import collect_device
from nc.credentials import Credential
from nc.model_command_overrides import ModelCommandOverrides

class CollectionSelection(unittest.TestCase):
    def test_changes_only_one_reviewed_spec_before_batch(self):
        device={"id":"a","name":"fixture","host":"192.0.2.1","port":22,"role":"BB","platform":"comware","protocol":"ssh"}
        session=Mock()
        session.run_batch=Mock(side_effect=lambda commands,timeout:{c:"15% free" for c in commands})
        session.run.return_value="15% free"
        session.run_verified_model_command.return_value="10% in last 5 seconds\n20% in last 1 minute\n30% in last 5 minutes"
        driver=Mock();driver.open.return_value=session
        default=commands_for("BB",None,"comware")
        seen=[]
        from nc.model_command_policy import with_model_override
        key=ModelKey("BB","comware","5940")
        def select(s, specs):
            seen.append(s)
            return with_model_override(specs,key,key,"cpu","display cpu-usage summary",
                authorized=lambda:True,thresholds={"cpu_warn":50,"cpu_crit":70})
        outcome=collect_device(driver,device,default,Credential("test","fixture"),{},model_selector=select)
        self.assertTrue(outcome.connected)
        self.assertEqual(seen,[session])
        session.run_batch.assert_not_called()
        self.assertEqual(session.run_verified_model_command.call_args.args[:3],
                         (key,"cpu","display cpu-usage summary"))
        commands=[call.args[0] for call in session.run.call_args_list]
        self.assertNotIn("show cpu summary",commands)
        self.assertIn("show memory summary",commands)
        self.assertEqual(default[1].commands[0],"show cpu summary")
        session.close.assert_called_once()

    def test_actual_session_only_reads_known_endpoint_and_checks_model(self):
        from nc.collector import NetmikoSession
        from unittest.mock import patch
        from nc.switch_registration_review import SwitchEndpoint
        device={"id":"a","host":"192.0.2.1","port":22,"role":"BB","platform":"comware","protocol":"ssh"}
        conn=Mock()
        transport=conn.remote_conn.get_transport.return_value
        transport.getpeername.return_value=("192.0.2.1",22)
        transport.is_active.return_value=True
        transport.is_authenticated.return_value=True
        conn.send_command.side_effect=["HPE Comware Software, Version 7.1.070, Release 1234\nHPE FF 5940 Switch uptime is 3 days",
                                       "sysname fixture"]
        with patch("nc.device_account_transport._known_key",return_value=False):
            self.assertIsNone(NetmikoSession(conn).verify_collection_model(device,"a"*32,authorized=lambda:True))
            conn.send_command.assert_not_called()
        with patch("nc.device_account_transport._known_key",return_value=True):
            proof=NetmikoSession(conn).verify_collection_model(device,"a"*32,authorized=lambda:True)
            self.assertEqual(proof.key,ModelKey("BB","comware","5940"))
            self.assertEqual(proof.firmware,"7.1.070 R1234")
            self.assertEqual([c.args[0] for c in conn.send_command.call_args_list],
                             ["display version","display current-configuration | include sysname"])
            transport.getpeername.return_value=("192.0.2.9",22)
            conn.send_command.reset_mock()
            self.assertIsNone(NetmikoSession(conn).verify_collection_model(device,"a"*32,authorized=lambda:True))
            conn.send_command.assert_not_called()

    def test_engine_applies_only_current_approved_registration(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from nc.config import ConfigStore
        from nc.credentials import CredentialStore
        from nc.engine import Engine
        from nc.store import Store
        from nc.model_command_review import ModelCommandReview
        import time
        root=Path(self.enterContext(TemporaryDirectory()))
        cfg=ConfigStore(root/"config.json")
        cfg.save({"devices":[{"id":"a","host":"192.0.2.1","role":"BB","platform":"comware"},
                             {"id":"b","host":"192.0.2.2","role":"BB","platform":"comware"}]})
        creds=CredentialStore(persistent=False);creds.set("shared",Credential("fixture","only-test"),False)
        e=Engine(cfg,Store(root/"obs.db"),creds,object())
        self.addCleanup(e.store._db.close)
        a,b=cfg.get()["devices"]
        _,account=creds.review_shared()
        _,rev=cfg.review_snapshot()
        key=ModelKey("BB","comware","5940")
        proof=VerifiedModel(a["id"],cfg.account_target_revision(a),key,"7.1")
        e._reviewed_models[a["id"]]=(proof,account,time.monotonic())
        review=e._model_command_review
        token,_=e.prepare_model_command_review(a["id"],"cpu","display cpu-usage summary",owner="local",authorized=lambda:True)
        self.assertTrue(review.complete(token,proof,(proof,),"cpu","display cpu-usage summary",
                        parsed=True,owner="local",config_revision=rev,account_revision=account))
        self.assertTrue(e.commit_model_command_review(token,a["id"],"cpu","display cpu-usage summary",owner="local",authorized=lambda:True))
        _,rev=cfg.review_snapshot()
        session=Mock();session.verify_collection_model.return_value=proof
        defaults=commands_for("BB",None,"comware")
        selected=e._collection_model_specs(session,defaults,a,account,rev,e._gen)
        self.assertEqual(selected[1].commands,("display cpu-usage summary",))
        # A live fresh model observation is not authority to reuse approval
        # after replacing the shared credentials, even for the same endpoint.
        creds.set("shared",Credential("fixture-new","other-test"),False)
        _,new_account=creds.review_shared()
        self.assertNotEqual(account,new_account)
        self.assertEqual(e._collection_model_specs(session,defaults,a,new_account,rev,e._gen),defaults)
        self.assertFalse(selected[1].authorized())

        session.verify_collection_model.return_value=VerifiedModel(proof.device_id,proof.registration,key,"7.2")
        self.assertEqual(e._collection_model_specs(session,defaults,a,account,rev,e._gen),defaults)
        self.assertEqual(e._collection_model_specs(session,defaults,b,account,rev,e._gen),defaults)
        self.assertEqual(e._collection_model_specs(session,defaults,a,account,rev-1,e._gen),defaults)

    def test_overrides_use_strict_session_method_and_fail_unknown_on_incomplete(self):
        from nc.collector import run_spec
        from nc.commands import commands_for
        from nc.model_command_policy import with_model_override
        key=ModelKey("BB","comware","5940")
        session=Mock()
        defaults=commands_for("BB",None,"comware")
        spec=with_model_override(defaults,key,key,"cpu","display cpu-usage summary",
                  authorized=lambda:True,thresholds={"cpu_warn":50,"cpu_crit":70})[1]
        session.run_verified_model_command.return_value="10% in last 5 seconds\n20% in last 1 minute\n30% in last 5 minutes"
        from nc.model_command_metrics import assess_model_command
        result=run_spec(session,spec,{},{"display cpu-usage summary":"100% in last 1 minute"})
        metric=assess_model_command(key,"cpu","display cpu-usage summary",session.run_verified_model_command.return_value,
              {"cpu_warn":50,"cpu_crit":70},complete=True,transport_status="success")
        self.assertTrue(metric.parsed)
        self.assertTrue(result.ok)
        session.run.assert_not_called()
        session.run_verified_model_command.return_value="20% in last 1 minute\n--More--"
        self.assertFalse(run_spec(session,spec,{}).ok)
        session.run_verified_model_command.assert_called()
        stale=with_model_override(defaults,key,key,"cpu","display cpu-usage summary",
                  authorized=lambda:False,thresholds={"cpu_warn":50,"cpu_crit":70})[1]
        session.reset_mock()
        self.assertFalse(run_spec(session,stale,{}).ok)
        session.run_verified_model_command.assert_not_called()

    def test_verified_transport_checks_exact_prompt_and_revocation_at_write(self):
        from nc.collector import NetmikoSession,IncompleteOutput
        from unittest.mock import patch
        conn=Mock()
        conn.base_prompt="fixture"
        wire=conn.write_channel
        transport=conn.remote_conn.get_transport.return_value
        transport.getpeername.return_value=("192.0.2.1",22)
        transport.is_active.return_value=True
        transport.is_authenticated.return_value=True
        device={"id":"a","host":"192.0.2.1","port":22,"role":"BB","platform":"comware","protocol":"ssh"}
        session=NetmikoSession(conn,timing=True)
        allowed=True
        def current():return allowed
        def strict(cmd,**kw):
            self.assertRegex("<fixture>",kw["expect_string"])
            self.assertNotRegex("<another>",kw["expect_string"])
            conn.write_channel(cmd+"\n")
            return "10% in last 5 seconds\n20% in last 1 minute\n30% in last 5 minutes"
        with patch("nc.device_account_transport._known_key",return_value=True):
            conn.send_command.side_effect=["HPE Comware Software, Version 7.1.070, Release 1234\nHPE FF 5940 Switch uptime is 3 days","sysname fixture"]
            proof=session.verify_collection_model(device,"a"*32,authorized=current)
            conn.send_command.side_effect=strict
            raw=session.run_verified_model_command(proof.key,"cpu","display cpu-usage summary",10,authorized=current)
            self.assertIn("20%",raw)
            wire.assert_called_once_with("display cpu-usage summary\n")
            def revoke(cmd,**kw):
                nonlocal allowed
                allowed=False
                return strict(cmd,**kw)
            conn.send_command.side_effect=revoke
            wire.reset_mock()
            with self.assertRaises(IncompleteOutput):
                session.run_verified_model_command(proof.key,"cpu","display cpu-usage summary",10,authorized=current)
            wire.assert_not_called()


class ControllerExactIdentity(unittest.TestCase):
    def test_stock_controller_passively_uses_only_trusted_existing_version(self):
        from nc.collector import NetmikoSession
        from nc.config import validate
        from unittest.mock import patch

        roster = validate({"devices":[
            {"id":"controller","host":"192.0.2.1","role":"WLC","model_label":"7220"},
            {"id":"other","host":"192.0.2.2","role":"BB","platform":"aos-s"},
        ]})["devices"]
        device, other = roster
        self.assertEqual(device["platform"], "")
        conn=Mock()
        conn.base_prompt="LAB-WLC"
        conn.remote_conn.get_transport.return_value.getpeername.return_value=("192.0.2.1",22)
        conn.remote_conn.get_transport.return_value.is_active.return_value=True
        conn.remote_conn.get_transport.return_value.is_authenticated.return_value=True
        genuine="Aruba Operating System Software.\nArubaOS (MODEL: Aruba7240XM), Version 8.10.0.7"
        session=NetmikoSession(conn)
        seen=[]
        session.observe_collection_model(other,"b"*32,authorized=lambda:True,observed=seen.append)
        self.assertIsNone(session._passive_version)
        with patch("nc.device_account_transport._known_key",return_value=True):
            session.observe_collection_model(device,"a"*32,authorized=lambda:True,observed=seen.append)
            self.assertEqual(session._passive_version[0],"show version")
            conn.send_command.assert_not_called()
            for bad in (genuine+"\nArubaOS (MODEL: 7220), Version 8.10.0.7",genuine+"\n--MORE--"):
                session._observe_version("LAB-WLC# show version\n"+bad+"\nLAB-WLC#",["show version"])
            self.assertEqual(seen,[])
            session._observe_version("LAB-WLC# show version\n"+genuine+"\nLAB-WLC#",["show version"])
            self.assertEqual(session.passive_collection_model(device,"a"*32,authorized=lambda:True),seen[0])
            self.assertIsNone(session.passive_collection_model(device,"a"*32,authorized=lambda:False))
            self.assertIsNone(session.passive_collection_model(device,"b"*32,authorized=lambda:True))
            self.assertIsNone(session.passive_collection_model(dict(device,port=2222),"a"*32,authorized=lambda:True))
            session._observe_version("LAB-WLC# show version\n"+genuine+"\n--More--\nLAB-WLC#",["show version"])
            self.assertIsNone(session.passive_collection_model(device,"a"*32,authorized=lambda:True))
        self.assertEqual([(proof.key.model,proof.firmware) for proof in seen],[("7240XM","8.10.0.7")])
        with patch("nc.device_account_transport._known_key",return_value=False):
            session.observe_collection_model(device,"a"*32,authorized=lambda:True,observed=seen.append)
            session._observe_version("LAB-WLC# show version\n"+genuine+"\nLAB-WLC#",["show version"])
        self.assertEqual(len(seen),1)
        conn.send_command.assert_not_called()

    def test_existing_authenticated_controller_session_exact_model_only(self):
        from nc.collector import NetmikoSession
        from unittest.mock import patch
        for role,model in (("WLC","7240XM"),("WLC","7210"),("WLC","7220"),("MM","MM-VA")):
            with self.subTest(role=role,model=model):
                device={"id":"controller","host":"192.0.2.1","port":22,"role":role,
                        "platform":"","protocol":"ssh"}
                conn=Mock()
                transport=conn.remote_conn.get_transport.return_value
                transport.getpeername.return_value=("192.0.2.1",22)
                transport.is_active.return_value=True
                transport.is_authenticated.return_value=True
                evidence=f"Aruba Operating System Software.\nArubaOS (MODEL: {model}), Version 8.10.0.7\nSwitch uptime is 10 days"
                conn.send_command.return_value=evidence
                with patch("nc.device_account_transport._known_key",return_value=True):
                    session=NetmikoSession(conn)
                    proof=session.verify_collection_model(device,"a"*32,authorized=lambda:True)
                    self.assertIsNotNone(proof)
                    self.assertEqual(proof.key,ModelKey(role,"aos8",model))
                    self.assertEqual(proof.firmware,"8.10.0.7")
                    conn.send_command.assert_called_once()
                    self.assertEqual(conn.send_command.call_args.args[0],"show version")
                    for wrong in ("MODEL: "+model, evidence+"\n--MORE--",
                                  evidence+"\nArubaOS (MODEL: 9004), Version 8.10.0.7",
                                  evidence.replace(model,"9004"), evidence.replace("8.10.0.7","6.4.1.1"),
                                  evidence.replace(model,"MM-VA" if role=="WLC" else "7210")):
                        conn.send_command.return_value=wrong
                        self.assertIsNone(session.verify_collection_model(device,"a"*32,authorized=lambda:True))
                    conn.send_command.reset_mock()
                    self.assertIsNone(session.verify_collection_model(device,"a"*32,authorized=lambda:False))
                    conn.send_command.assert_not_called()
