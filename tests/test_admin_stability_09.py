"""09: synthetic administrator transport only; no real counter/device calls."""
from threading import Thread,Event
from concurrent.futures import ThreadPoolExecutor
from unittest import TestCase
from unittest.mock import patch
from tests import test_admin_review as fixtures

class AdminStability09(TestCase):
    def test_same_approval_duplicate_and_response_loss_not_replayed(self):
        for bulk in (False,True):
            with self.subTest(bulk=bulk):
                fixture=fixtures.AdminReviewTests()
                app,store,session=fixture.make_app()
                path,base=fixture.request_for(bulk)
                code,preview=app.handle_post(path,dict(base,preview=True))
                self.assertEqual(code,200)
                approval=dict(base,review=preview["review"])
                first=app.handle_post(path,approval)
                # Simulate a lost first response: the exact approval is redelivered.
                second=app.handle_post(path,approval)
                self.assertEqual(first[0],200)
                self.assertEqual(second[0],409)
                self.assertEqual(len(session.commands),1,(bulk,first,second,session.commands))
                self.assertEqual(len(store.events),1)
                code,new=app.handle_post(path,dict(base,preview=True))
                if not bulk:
                    self.assertEqual(code,409)
                    self.assertTrue(new["conflict"])
                    self.assertEqual(len(session.commands),1)
                    continue
                self.assertEqual(code,200)
                self.assertEqual(app.handle_post(path,dict(base,review=new["review"]))[0],200)
                self.assertEqual(len(session.commands),2)

    def test_nonreturn_does_not_hold_admin_forever(self):
        fixture=fixtures.AdminReviewTests()
        app,store,session=fixture.make_app()
        path,base=fixture.request_for(True)
        _,preview=app.handle_post(path,dict(base,preview=True))
        entered=Event();release=Event();finished=Event();answers=[]
        original=session.run
        def held(command,timeout):
            entered.set();release.wait(3)
            return original(command,timeout)
        session.run=held
        def execute():
            try:answers.append(app.handle_post(path,dict(base,review=preview["review"],recheck=True)))
            finally:finished.set()
        # Same actual operation; use a scaled synthetic device budget to
        # exercise the configured deadline without waiting five minutes.
        with patch("nc.engine.device_time_limit",return_value=.05):
            thread=Thread(target=execute,daemon=True);thread.start()
            try:
                self.assertTrue(entered.wait(1))
                self.assertTrue(finished.wait(.5),"admin request did not finish after device budget")
                self.assertFalse(app.engine._admin_busy)
                self.assertTrue(answers[0][1]["uncertain"])
                self.assertEqual(store.baseline["bb"]["crc_ack"][fixtures.FIRST],10)
                app.engine.start_check.assert_called_once_with("manual")
            finally:
                release.set();thread.join(3)

    def test_concurrent_same_approval_one_wire_and_lost_partial_result_not_replayed(self):
        from tests import test_stability_followup_admin as f
        from nc.engine import Engine
        from nc.server import App
        from pathlib import Path
        from unittest.mock import Mock
        cfg=f.Config()
        cfg.data["devices"].append(dict(id="wlc",name="Controller",role="WLC",platform="",credential="shared",
                     host="192.0.2.2",port=22,protocol="ssh",enabled=True,device_type=""))
        cfg.data["admin_clear"].update(radius="clear aaa authentication-server radius statistics",port="clear port link-event")
        store=f.Store();store.run["devices"]["bb"]["connected"]=True
        store.run["devices"]["wlc"]={"name":"Controller","connected":True,"metrics":{"port_events":{"p":[3,4]}}}
        bb=f.Session({"reset counters interface":""})
        wlc=f.Session({"clear aaa authentication-server radius statistics":"","clear port link-event":TimeoutError()})
        entered=Event();release=Event()
        original=bb.run
        def held(command,timeout):
            entered.set();release.wait(2)
            return original(command,timeout)
        bb.run=held
        eng=Engine(cfg,store,f.Credentials(),Mock())
        eng.driver.open.side_effect=lambda dev,*_:bb if dev["id"]=="bb" else wlc
        app=App(eng,Path("web"))
        path="/api/admin/clear_all";base={"run_id":7}
        _,preview=app.handle_post(path,dict(base,preview=True))
        approval=dict(base,review=preview["review"])
        with ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(app.handle_post,path,approval)
            self.assertTrue(entered.wait(1))
            duplicate=pool.submit(app.handle_post,path,approval)
            release.set()
            code,partial=first.result(timeout=3)
            self.assertEqual(duplicate.result(timeout=3)[0],409)
        self.assertEqual(code,200);self.assertTrue(partial["uncertain"])
        self.assertEqual(bb.commands,["reset counters interface"])
        self.assertEqual(wlc.commands,["clear aaa authentication-server radius statistics","clear port link-event"])
        self.assertEqual({(p["device"],tuple(p["keys"])) for p in partial["cleared"]},{("bb",("crc",)),("wlc",("radius",))})
        self.assertEqual(store.baseline["bb"]["crc_ack"],{f.FIRST:0,f.SECOND:0})
        self.assertEqual(len(store.events),2)

    def test_late_open_no_dispatch_and_close_nonreturn_preserves_success(self):
        for stage in ("open","close"):
            with self.subTest(stage=stage):
                fixture=fixtures.AdminReviewTests();app,store,session=fixture.make_app()
                path,base=fixture.request_for(False)
                _,preview=app.handle_post(path,dict(base,preview=True))
                entered=Event();release=Event();closed=Event()
                original=session.close
                def held_close():
                    entered.set();release.wait(2);original();closed.set()
                if stage=="open":
                    def held_open(*args):
                        entered.set();release.wait(2);return session
                    app.engine.driver.open.side_effect=held_open
                    def close_late():original();closed.set()
                    session.close=close_late
                else:session.close=held_close
                try:
                    with patch("nc.engine.device_time_limit",return_value=.08):
                        code,result=app.handle_post(path,dict(base,review=preview["review"]))
                    self.assertTrue(entered.is_set());self.assertFalse(app.engine._admin_busy)
                    if stage=="open":
                        self.assertEqual(session.commands,[])
                        self.assertEqual(store.baseline["bb"]["crc_ack"][fixtures.FIRST],10)
                    else:
                        self.assertEqual(len(session.commands),1)
                        self.assertEqual(store.baseline["bb"]["crc_ack"][fixtures.FIRST],0)
                        self.assertIn("세션 종료",result["error"])
                    release.set();self.assertTrue(closed.wait(1))
                    self.assertEqual(len(session.commands),0 if stage=="open" else 1)
                finally:release.set()

    def test_nonreturn_next_real_collection_commits_and_no_late_ack(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        import time
        from nc.config import ConfigStore
        from nc.credentials import CredentialStore,Credential
        from nc.engine import Engine,_AdminTransport
        from nc.store import Store
        from nc.server import App
        from tests.test_e2e_ssh import comware
        with TemporaryDirectory() as temp:
            root=Path(temp)
            config=ConfigStore(root/"config.json")
            config.save({"devices":[{"id":"bb","role":"BB","host":"192.0.2.1","platform":"comware"}],
                         "ssh":{"batch":False,"retries":0}})
            store=Store(root/"db.sqlite")
            creds=CredentialStore(persistent=False);creds.set("shared",Credential("fixture","only-test"),False)
            entered=Event();release=Event();late=Event();sent=[]
            class Session:
                def run(self,command,timeout):
                    sent.append(command)
                    if command=="reset counters interface":
                        entered.set();release.wait(3);late.set();return ""
                    return comware({})(command)
                def close(self):pass
                def abort(self):pass
            class Driver:
                def open(self,*args):return Session()
            engine=Engine(config,store,creds,Driver());engine.demo_quiet=True
            first=engine.run_blocking("manual")
            self.assertIsNotNone(first)
            app=App(engine,Path("web"))
            path="/api/admin/clear_all";base={"run_id":first}
            code,preview=app.handle_post(path,dict(base,preview=True));self.assertEqual(code,200)
            store.save_baselines({"bb":{"crc_ack":{fixtures.FIRST:10}}})
            initial=store.baselines()
            before=time.monotonic()
            def short_budget(transport,dev,ssh):
                transport.deadline=time.monotonic()+.05
                transport.session=None;transport.abandoned=False
            try:
                with patch.object(_AdminTransport,"__init__",short_budget):
                    code,res=app.handle_post(path,dict(base,review=preview["review"],recheck=True))
                self.assertTrue(entered.is_set());self.assertTrue(res["uncertain"])
                self.assertFalse(res["ok"]);self.assertEqual(res["commands"],0)
                self.assertTrue(res["recheck"])
                until=time.monotonic()+3
                while engine.running and time.monotonic()<until:time.sleep(.01)
                self.assertFalse(engine.running)
                latest=store.get_run()
                self.assertGreater(latest["id"],first)
                self.assertEqual(latest["trigger"],"manual")
                self.assertTrue(latest["devices"]["bb"]["connected"])
                after=store.baselines()
                self.assertEqual(after["bb"]["crc_ack"][fixtures.FIRST],10)
                release.set();self.assertTrue(late.wait(1))
                self.assertEqual(store.baselines(),after)
                self.assertEqual(sent.count("reset counters interface"),1)
                print("09 next-run synthetic",{"first":first,"next":latest["id"],"elapsed":round(time.monotonic()-before,3),
                      "before_crc":initial.get("bb",{}).get("crc_ack"),"after_crc":after.get("bb",{}).get("crc_ack")})
            finally:
                release.set()
                store._db.close()
