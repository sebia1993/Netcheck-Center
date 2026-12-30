from types import SimpleNamespace
from unittest import TestCase
from nc.collector import NetmikoSession


class PassiveModelWire(TestCase):
    def test_only_exact_complete_transcript_supplies_version(self):
        s=NetmikoSession(SimpleNamespace(base_prompt="BB"),timing=True)
        s._passive_version=("display version",lambda body: seen.append(body))
        seen=[]
        s._observe_version("<BB>display version\r\nversion payload\r\n<BB>",["display version"])
        self.assertEqual(seen,["version payload"])
        for invalid in ("display version\nversion payload", "display version\nversion payload\n<OTHER>",
                        "<BB>display version\nversion payload\n<OTHER>",
                        "<BB>display version\n---- More ----\n<BB>"):
            s._observe_version(invalid,["display version"])
        self.assertEqual(seen,["version payload"])
        s._observe_version("<BB>display version\nversion payload\n<BB>display cpu\nother\n<BB>",
                           ["display version","display cpu"])
        self.assertEqual(seen,["version payload","version payload"])

    def test_real_mock_wire_for_aos8_and_comware_leaves_existing_calls(self):
        from unittest.mock import Mock, patch
        cases=[
            ("WLC","aos8","show version","fixture#","Aruba Operating System Software.\nArubaOS (MODEL: 7240XM), Version 8.10.0.7"),
            ("BB","comware","display version","<fixture>","HPE Comware Software, Version 7.1.070, Release 1234\nHPE FF 5940 Switch uptime is 3 days"),
        ]
        for role,platform,command,prompt,body in cases:
            with self.subTest(platform=platform):
                conn=Mock(base_prompt="fixture")
                transport=conn.remote_conn.get_transport.return_value
                transport.is_authenticated.return_value=transport.is_active.return_value=True
                transport.getpeername.return_value=("192.0.2.1",22)
                s=NetmikoSession(conn,timing=platform=="comware")
                found=[]
                d=dict(id="fixture",host="192.0.2.1",port=22,role=role,platform=platform,protocol="ssh")
                raw=command+"\n"+body+"\n"+prompt
                conn.send_command_timing.return_value=raw
                conn.read_channel.return_value=raw
                def send(*a,**kw):
                    conn.read_channel()
                    return "original stripped result"
                conn.send_command.side_effect=send
                with patch("nc.device_account_transport._known_key",return_value=True):
                    s.observe_collection_model(d,"a"*32,authorized=lambda:True,observed=found.append)
                    result=s.run(command,2)
                self.assertEqual(len(found),1)
                self.assertEqual(found[0].key.platform,platform)
                self.assertEqual(conn.send_command.call_count+conn.send_command_timing.call_count,1)
                self.assertEqual(result,body if s.timing else "original stripped result")

    def test_aoss_one_normal_system_and_one_identity_only_read(self):
        from unittest.mock import Mock,patch
        conn=Mock(base_prompt="fixture")
        transport=conn.remote_conn.get_transport.return_value
        transport.is_authenticated.return_value=transport.is_active.return_value=True
        transport.getpeername.return_value=("192.0.2.1",22)
        session=NetmikoSession(conn,timing=False)
        d=dict(id="fixture",host="192.0.2.1",port=22,role="BB",platform="aos-s",protocol="ssh")
        outputs={"show system":"Status and Counters - General System Information\nSoftware revision : KB.16.01.0009",
                 "show system memory":"RAM and Flash - System Memory Information\nSystem Name : LAB\nProduct SKU : JL075A"}
        found=[]
        active=[None]
        conn.read_channel.side_effect=lambda:active[0]+"\n"+outputs[active[0]]+"\nfixture#"
        def send(command,**kw):
            active[0]=command
            conn.read_channel()
            return outputs[command]
        conn.send_command.side_effect=send
        with patch("nc.device_account_transport._known_key",return_value=True):
            session.observe_collection_model(d,"a"*32,authorized=lambda:True,observed=found.append)
            session.run("show system",2)
            session.complete_model_observation()
            session.complete_model_observation()
        self.assertEqual([call.args[0] for call in conn.send_command.call_args_list],["show system","show system memory"])
        self.assertEqual(len(found),1)
        self.assertEqual(found[0].key.model,"JL075A")
        self.assertEqual(found[0].firmware,"KB.16.01.0009")

    def test_engine_drops_passive_receipt_on_generation_and_registration_changes(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import Mock
        from nc.commands import commands_for
        from nc.config import ConfigStore
        from nc.credentials import Credential, CredentialStore
        from nc.engine import Engine
        from nc.model_command_policy import ModelKey, VerifiedModel
        from nc.store import Store
        root=Path(self.enterContext(TemporaryDirectory()))
        cfg=ConfigStore(root/"config.json")
        cfg.save({"devices":[{"id":"a","host":"192.0.2.1","role":"BB","platform":"comware"}]})
        creds=CredentialStore(persistent=False)
        creds.set("shared",Credential("fixture","only-test"),False)
        engine=Engine(cfg,Store(root/"obs.db"),creds,object())
        self.addCleanup(engine.store._db.close)
        d=cfg.get()["devices"][0]
        _,account=creds.review_shared()
        _,revision=cfg.review_snapshot()
        session=Mock()
        defaults=commands_for("BB",None,"comware")
        self.assertIs(engine._collection_model_specs(session,defaults,d,account,revision,engine._gen),defaults)
        publish=session.observe_collection_model.call_args.kwargs["observed"]
        proof=VerifiedModel(d["id"],cfg.account_target_revision(d),ModelKey("BB","comware","5940"),"7.1")
        publish(proof)
        self.assertEqual(engine.reviewed_command_model(d["id"]),proof)
        engine._gen+=1
        self.assertIsNone(engine.reviewed_command_model(d["id"]))
        publish(proof)
        self.assertIsNone(engine.reviewed_command_model(d["id"]))
        engine._collection_model_specs(session,defaults,d,account,revision,engine._gen)
        publish=session.observe_collection_model.call_args.kwargs["observed"]
        cfg.save({"devices":[{**d,"host":"192.0.2.3"}]})
        publish(proof)
        self.assertIsNone(engine.reviewed_command_model(d["id"]))

    def test_batch_captures_only_when_actual_channel_has_matching_end(self):
        from unittest.mock import Mock
        commands=["display version","display cpu"]
        for tail in ("<fixture>",""):
            conn=Mock(base_prompt="fixture")
            raw="<fixture>display version\nversion body\n<fixture>display cpu\ncpu body\n"+tail
            conn.read_channel.side_effect=["",raw]+[""]*80
            s=NetmikoSession(conn,timing=True)
            s.BATCH_QUIET_END=0.01
            seen=[]
            s._passive_version=("display version",seen.append)
            self.assertEqual(s.run_batch(commands,2),{commands[0]:"version body",commands[1]:"cpu body"})
            self.assertEqual(seen,["version body"] if tail else [])
            conn.write_channel.assert_called_once_with("display version\ndisplay cpu\n")
