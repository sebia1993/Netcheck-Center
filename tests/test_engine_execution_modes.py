"""Actual engine, collector, evaluation and SQLite; synthetic transport only."""
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from nc.config import ConfigStore
from nc.credentials import Credential,CredentialStore
from nc.engine import Engine
from nc.model_command_policy import ModelKey,VerifiedModel
from nc.store import Store

class EngineExecutionModeTests(TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(TemporaryDirectory()))
        cfg=ConfigStore(self.root/"config.json")
        cfg.save({"devices":[dict(id=id_,host=f"192.0.2.{i}",role="BB",platform="comware",
                                  skip=["ospf"] if id_=="b" else []) for i,id_ in enumerate("abc",1)],
                  "ssh":{"parallel":1,"batch":False},"notify":{"enabled":False}})
        # Production preserves per-device skip from a signed fixed roster,
        # not arbitrary editable input. Set its equivalent in this fixture only.
        with cfg._lock:
            next(d for d in cfg._cfg["devices"] if d["id"]=="b")["skip"]=["ospf"]
        creds=CredentialStore(persistent=False);creds.set("shared",Credential("fixture","only-test"),False)
        self.calls=[]
        self.ifnet_output={}
        self.firmwares={}
        self.typed_outputs={}
        self.pending_version=None
        test=self
        class Session:
            def __init__(self,d):
                self.d=d
                self.proof=VerifiedModel(d["id"],cfg.account_target_revision(d),ModelKey("BB","comware","5940" if d["id"]!="c" else "7506"),test.firmwares.get(d["id"],"7.1"))
                self.watch=None
            def observe_collection_model(self,device,registration,*,authorized,observed):
                self.watch=(authorized,observed)
            def passive_collection_model(self,device,registration,*,authorized):
                return self.proof if authorized() and self.watch and self.watch[0]() else None
            def run(self,cmd,timeout):
                test.calls.append((self.d["id"],cmd))
                if cmd in test.typed_outputs:return test.typed_outputs[cmd]
                if cmd=="display version":
                    if self.d["id"]=="a" and test.pending_version:
                        test.pending_version()
                    if self.watch and self.watch[0]():self.watch[1](self.proof)
                    return "HPE Comware Software, Version 7.1.070, Release 1234\nHPE FF 5940 Switch uptime is 3 days"
                if cmd=="show logbuffer reverse | inc IFNET":return test.ifnet_output.get(self.d["id"],"")
                if cmd=="display interface brief":return "Ten-GigabitEthernet1/0/2 UP"
                if cmd=="display clock":return "2026-12-23 12:01:00"
                if "cpu" in cmd:return "CPU usage 5%"
                if "memory" in cmd:return "64% free"
                return "fixture response"
            def run_verified_model_command(self,key,item,command,timeout,*,authorized):
                if key!=self.proof.key or not authorized():raise ValueError("scope")
                return self.run(command,timeout)
            def close(self):pass
        class Driver:
            def open(self,d,cred,ssh):return Session(d)
        self.engine=Engine(cfg,Store(self.root/"obs.db"),creds,Driver())
        self.addCleanup(self.engine.store._db.close)
        _,account=creds.review_shared()
        for d in cfg.get()["devices"]:
            p=Session(d).proof
            self.assertTrue(cfg.remember_model(p))
            self.engine._reviewed_models[d["id"]]=(p,account,time.monotonic())
        self.key=("HPE","5940","BB","comware")
        cfg.save_model_execution_mode(self.key,"ospf","once")
        cfg.save_model_execution_mode(self.key,"crc","unused")

    def run_count(self,trigger,selection=None):
        self.calls.clear()
        run=self.engine.run_blocking(trigger,now=time.time(),selections=selection)
        self.assertIsNotNone(run,self.engine.last_error)
        return run,list(self.calls)

    def test_single_recheck_keeps_previous_fleet_result_and_contacts_one_device(self):
        from nc.server import App
        fleet,_=self.run_count("manual")
        previous=self.engine.store.get_run(fleet)
        self.calls.clear()
        app=App(self.engine,self.root)
        status,body=app.handle_device_account({"action":"recheck","device_id":"a"},
            owner="fixture",authorized=lambda:True)
        self.assertEqual((status,body),(202,{"status":"started"}))
        deadline=time.monotonic()+10
        while self.engine.running and time.monotonic()<deadline:time.sleep(.01)
        self.assertFalse(self.engine.running)
        self.assertEqual({d for d,_ in self.calls},{"a"})
        partial=self.engine.store.list_runs(1)[0]
        self.assertEqual(partial["trigger"],"device-recheck")
        self.assertEqual(set(self.engine.store.get_run(partial["id"])["devices"]),{"a"})
        self.assertEqual(self.engine.store.get_run(),previous)
        self.assertEqual(self.engine.store.latest_fleet_run_id(),fleet)
        state = app.state()
        self.assertEqual(state["latest_run_id"], fleet)
        self.assertEqual(state["latest_fleet_summary"], {"id":fleet, "started":previous["started"],
                                                       "overall":previous["summary"]["overall"]})
        self.assertEqual(state["latest_history"]["id"], partial["id"])
        self.assertEqual(state["account_rechecks"], {})  # no preceding authentication correction

    def test_two_manual_then_auto_exact_per_device_and_excluded_not_failed(self):
        for bad in ({"b":["ospf"]},{"c":["ospf"]},{"a":["crc"]},{"a":["version"]}):
            with self.assertRaises(ValueError):self.engine.run_blocking("manual",selections=bad)
        with self.assertRaises(ValueError):self.engine.run_blocking("auto",selections={"a":["ospf"]})
        first,calls=self.run_count("manual",{"a":["ospf"]})
        self.assertIn(("a","display ospf peer"),calls)
        self.assertNotIn(("b","display ospf peer"),calls)
        self.assertNotIn(("a","display interface"),calls)
        self.assertNotIn(("b","display interface"),calls)
        self.assertIn(("c","display ospf peer"),calls)
        self.assertIn(("c","display interface"),calls)
        for trigger in ("manual","auto"):
            run,calls=self.run_count(trigger)
            self.assertNotIn(("a","display ospf peer"),calls)
            self.assertNotIn(("b","display ospf peer"),calls)
            self.assertIn(("c","display ospf peer"),calls)
            self.assertFalse(self.engine._run_mode_selection)
            data=self.engine.store.get_run(run)
            row=data["devices"]["a"]
            checks={c["key"]:c for c in row["checks"]}
            self.assertTrue(checks["ospf"]["excluded"])
            self.assertTrue(checks["crc"]["excluded"])
            self.assertIn("미사용",checks["crc"]["summary"])
            self.assertIn("미선택",checks["ospf"]["summary"])
            self.assertNotIn("crc",row["metrics"])

    def test_topology_position_does_not_cancel_pending_once_command(self):
        import copy
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        baseline,_=self.run_count("manual",{"a":["ospf"]})
        expected=list(self.calls)
        arrived,resume=Event(),Event()
        def pause():
            arrived.set()
            self.assertTrue(resume.wait(5))
        self.pending_version=pause
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending=worker.submit(self.run_count,"manual",{"a":["ospf"]})
            try:
                self.assertTrue(arrived.wait(5))
                cfg=self.engine.cfg
                before=cfg.get()["topology"]
                draft=copy.deepcopy(before)
                draft["positions"]={"seocho":{"a":[.2,.3]}}
                self.assertEqual(cfg.save_topology(draft,before)["topology"]["positions"],draft["positions"])
            finally:
                resume.set()
            _,actual=pending.result(5)
        self.assertEqual(actual,expected)
        self.pending_version=None
        _,later=self.run_count("manual")
        self.assertNotIn(("a","display ospf peer"),later)

    def test_ifnet_disable_does_not_advance_identity_bound_state_and_reenable(self):
        from tests.test_ifnet_history import event,stream
        from nc.ifnet_history import pending
        cfg=self.engine.cfg;store=self.engine.store
        device=next(d for d in cfg.get()["devices"] if d["id"]=="a")
        rev=cfg.account_target_revision(device)
        self.run_count("manual")
        prior=store.ifnet_state(device,rev)
        self.assertIsNotNone(prior)
        self.ifnet_output["a"]=stream(event(100,"PHY","DOWN"),event(109,"LINK","DOWN"))
        cfg.save_model_execution_mode(self.key,"ifnet","unused")
        run,calls=self.run_count("manual")
        self.assertNotIn(("a","show logbuffer reverse | inc IFNET"),calls)
        self.assertEqual(store.ifnet_state(device,rev),prior)
        self.assertTrue(next(c for c in store.get_run(run)["devices"]["a"]["checks"] if c["key"]=="ifnet")["excluded"])
        cfg.save_model_execution_mode(self.key,"ifnet","required")
        run,calls=self.run_count("manual")
        self.assertIn(("a","show logbuffer reverse | inc IFNET"),calls)
        row=pending(store.ifnet_state(device,rev))[0]
        self.assertEqual((row["phy"],row["link"]),(1,1))
        self.assertEqual(row["down"],1)
        store.reset_baseline("a")
        self.assertEqual(pending(store.ifnet_state(device,rev))[0],row)

    def test_saved_draft_exact_trial_approval_then_once_and_restore(self):
        from nc.model_command_policy import extra_command_item
        from nc.model_command_trial import TrialObservation
        cfg=self.engine.cfg
        saved=cfg.save_model_draft(self.key,None,None,"시간 원본","display clock","once")
        item=extra_command_item(saved["id"],saved["revision"],saved["mode"])
        # Draft is inert; even explicit one-shot selection is rejected before approval.
        with self.assertRaises(ValueError):self.engine.run_blocking("manual",selections={"a":[item]})
        self.assertIsNone(self.engine.prepare_model_command_review("a",item,"display lldp neighbor-information",owner="fixture",authorized=lambda:True))
        receipt,ids=self.engine.prepare_model_command_review("a",item,"display clock",owner="fixture",authorized=lambda:True)
        self.assertEqual(set(ids),{"a","b"})
        observed=[]
        def inspect(tested,device,cred,command,ssh):
            observed.append((tested.device_id,command))
            return TrialObservation(tested,command,"2026-12-23 12:01:00",True,"success")
        trial=self.engine.run_model_command_review(receipt,"a",item,"display clock",owner="fixture",authorized=lambda:True,inspect=inspect)
        self.assertTrue(trial.ready);self.assertEqual(trial.metric.level,"info")
        self.assertEqual(observed,[("a","display clock")])
        self.assertTrue(self.engine.commit_model_command_review(receipt,"a",item,"display clock",owner="fixture",authorized=lambda:True))
        self.assertFalse(self.engine.commit_model_command_review(receipt,"a",item,"display clock",owner="fixture",authorized=lambda:True))
        run,calls=self.run_count("manual",{"a":[item]})
        self.assertIn(("a","display clock"),calls)
        self.assertNotIn(("b","display clock"),calls)
        self.assertNotIn(("c","display clock"),calls)
        result=self.engine.store.get_run(run)["devices"]["a"]
        match=next(c for c in result["checks"] if c["key"]==item)
        self.assertEqual(match["level"],"info")
        self.assertNotIn(("a","display clock"),self.run_count("auto")[1])
        # Edits do not silently replace approved values.
        updated=cfg.save_model_draft(self.key,saved["id"],saved["revision"],"시간 새 초안","display clock","required")
        self.assertNotIn(("a","display clock"),self.run_count("auto")[1])
        self.assertNotEqual(updated["revision"],saved["revision"])
        # New shared credential generation, same model and peer identities:
        # fresh model observations must not reactivate old approval.
        self.engine.creds.set("shared",Credential("fixture-new","other-fixture"),False)
        run,calls=self.run_count("auto")
        self.assertFalse(any(cmd=="display clock" for _,cmd in calls))
        with self.assertRaises(ValueError):self.engine.run_blocking("manual",selections={"a":[item]})
        row=self.engine.store.get_run(run)["devices"]["a"]
        excluded=next(c for c in row["checks"] if c["key"]==item)
        self.assertTrue(excluded["excluded"])
        self.assertIn("승인 재확인",excluded["summary"])

        with self.assertRaises(ValueError):cfg.delete_model_draft(self.key,updated["id"],updated["revision"])
        token,affected=self.engine.prepare_model_restore("a",item,owner="fixture",authorized=lambda:True)
        self.assertEqual(set(affected),{"a","b"})
        self.assertTrue(self.engine.confirm_model_restore(token,"a",item,owner="fixture",authorized=lambda:True))
        self.assertTrue(cfg.delete_model_draft(self.key,updated["id"],updated["revision"]))

    def test_stale_extra_firmware_does_not_block_verified_builtin_once(self):
        from nc.model_command_policy import extra_command_item
        from nc.model_command_trial import TrialObservation
        cfg=self.engine.cfg
        saved=cfg.save_model_draft(self.key,None,None,"시간 조회","display clock","required")
        item=extra_command_item(saved["id"],saved["revision"],saved["mode"])
        scope=dict(owner="fixture",authorized=lambda:True)
        receipt,_=self.engine.prepare_model_command_review("a",item,"display clock",**scope)
        trial=self.engine.run_model_command_review(receipt,"a",item,"display clock",**scope,
            inspect=lambda p,d,c,cmd,ssh:TrialObservation(p,cmd,"2026-12-23 12:01:00",True,"success"))
        self.assertTrue(trial.ready)
        self.assertTrue(self.engine.commit_model_command_review(receipt,"a",item,"display clock",**scope))
        self.firmwares["a"]="7.2"
        run,calls=self.run_count("auto")
        self.assertNotIn(("a","display clock"),calls)
        self.assertIn(("b","display clock"),calls)
        self.assertNotIn(("a","display ospf peer"),calls)
        self.assertEqual(self.engine.reviewed_command_model("a").firmware,"7.2")
        run,calls=self.run_count("manual",{"a":["ospf"]})
        self.assertIn(("a","display ospf peer"),calls)
        self.assertNotIn(("a","display clock"),calls)
        self.assertNotIn(("b","display ospf peer"),calls)
        excluded=next(c for c in self.engine.store.get_run(run)["devices"]["a"]["checks"] if c["key"]==item)
        self.assertTrue(excluded["excluded"])
        self.assertIn("재확인",excluded["summary"])
        _,calls=self.run_count("auto")
        self.assertNotIn(("a","display ospf peer"),calls)

    def test_toolbar_hint_filters_disabled_skipped_and_expired_observations_without_vault_access(self):
        from unittest.mock import patch
        from nc.engine import MODEL_REVIEW_TTL
        devices = self.engine.cfg.get()["devices"]
        with patch.object(self.engine, "_model_account", side_effect=AssertionError("poll read credentials")):
            self.assertTrue(self.engine.has_once_candidates(devices))
            # Device b has the same model but skips its only one-time item.
            self.assertFalse(self.engine.has_once_candidates(devices[1:]))
            devices[0]["enabled"] = False
            self.assertFalse(self.engine.has_once_candidates(devices))
            devices[0]["enabled"] = True
            proof, revision, acquired = self.engine._reviewed_models["a"]
            self.engine._reviewed_models["a"] = (proof, revision, acquired - MODEL_REVIEW_TTL - 1)
            self.assertFalse(self.engine.has_once_candidates(devices))
        self.assertFalse(self.calls)

    def test_actual_browser_draft_trial_and_apply_extra_command(self):
        from tests.product_browser import BROWSER_SELECTED, launch_options, open_advanced
        if not BROWSER_SELECTED:self.skipTest("select actual browser")
        from playwright.sync_api import sync_playwright,expect
        from nc.server import App,serve
        from nc.model_command_trial import TrialObservation
        from threading import Thread
        app=App(self.engine,Path(__file__).resolve().parents[1]/"web")
        self.engine.cfg.save_model_execution_mode(self.key,"ospf","unused")
        trials=[]
        def inspect(tested,device,cred,command,ssh):
            trials.append((device["id"],command))
            return TrialObservation(tested,command,"2026-12-23 12:01:00",True,"success")
        app.switch_inspector=inspect
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        Thread(target=server.serve_forever,daemon=True).start()
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page()
            model_posts=[]
            page.on("request", lambda r: model_posts.append(r.post_data_json["action"])
                    if r.url.endswith("/api/model-command") and r.method=="POST" else None)
            page.goto(f"http://127.0.0.1:{server.server_port}")
            expect(page.locator("#runBtn")).to_be_enabled()
            expect(page.locator("#extraCheckBtn")).to_be_hidden()
            self.assertFalse(model_posts)
            page.get_by_role("tab",name="설정").click()
            open_advanced(page)
            page.get_by_role("button",name="모델별 점검 명령어 열기").click()
            dialog=page.get_by_role("dialog",name="모델별 점검 명령어")
            expect(dialog).to_be_visible()
            page.locator("#modelCatalogPanel summary").click()
            page.locator("#modelDraftModel").select_option(label="HPE 5940 · BB")
            page.locator("#modelDraftTitle").fill("시간 원본")
            page.locator("#modelDraftCommand").fill("display clock")
            page.locator("#modelDraftMode").select_option("once")
            page.locator("#modelDraftSave").click()
            expect(page.locator("#modelDraftStatus")).to_contain_text("초안을 저장했습니다")
            expect(page.locator("#extraCheckBtn")).to_be_hidden()
            expect(page.locator("#modelCommandItem option").filter(has_text="시간 원본 · 추가 조회")).to_have_count(1)
            page.locator("#modelCommandItem").select_option(label="시간 원본 · 추가 조회")
            page.locator("#modelCommandDevice").select_option("a")
            page.locator("#modelCommandPrepare").click()
            expect(page.locator("#modelCommandTargets")).to_contain_text("적용 대상 2대")
            expect(page.locator("#modelCommandApply")).to_be_disabled()
            page.locator("#modelCommandTrial").click()
            expect(page.locator("#modelCommandStatus")).to_contain_text("조회 시험 성공")
            self.assertEqual(trials,[("a","display clock")])
            page.locator("#modelCommandApply").click()
            expect(page.locator("#modelCommandStatus")).to_contain_text("적용했습니다")
            page.locator("#modelCommandClose").click()
            expect(page.locator("#extraCheckBtn")).to_be_visible()
            page.locator("#extraCheckBtn").click()
            choices=page.get_by_role("dialog",name="이번 점검에만 추가")
            expect(choices).to_be_visible()
            extra=choices.get_by_role("checkbox",name="display clock").first
            extra.check()
            with page.expect_response(lambda r:r.url.endswith("/api/check")) as result:
                choices.get_by_role("button",name="점검 시작").click()
            self.assertEqual(result.value.status,202)
            deadline=time.monotonic()+15
            while self.engine.status()["running"] and time.monotonic()<deadline:page.wait_for_timeout(50)
            self.assertFalse(self.engine.status()["running"])
            self.assertIn(("a","display clock"),self.calls)
            self.assertNotIn(("b","display clock"),self.calls)
            self.assertNotIn(("c","display clock"),self.calls)

    def test_typed_metric_actual_browser_trial_and_two_device_runtime(self):
        from tests.product_browser import BROWSER_SELECTED, launch_options, open_advanced
        if not BROWSER_SELECTED:self.skipTest("actual browser required")
        from playwright.sync_api import sync_playwright,expect
        from nc.server import App,serve
        from nc.model_command_trial import TrialObservation
        from threading import Thread
        command="display lldp neighbor-information"
        self.typed_outputs[command]="Neighbor count: 9 대"
        app=App(self.engine,Path(__file__).resolve().parents[1]/"web")
        app.switch_inspector=lambda tested,device,cred,cmd,ssh:TrialObservation(
            tested,cmd,"Neighbor count: 9 대",True,"success")
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        Thread(target=server.serve_forever,daemon=True).start()
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page()
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            open_advanced(page)
            page.get_by_role("button",name="모델별 점검 명령어 열기").click()
            page.locator("#modelCatalogPanel summary").click()
            page.locator("#modelDraftModel").select_option(label="HPE 5940 · BB")
            page.locator("#modelDraftTitle").fill("이웃 수")
            page.locator("#modelDraftCommand").fill(command)
            page.locator("#modelDraftMode").select_option("required")
            page.locator("#modelMetricEnabled").check()
            page.locator("#modelMetricLabel").fill("Neighbor count")
            page.locator("#modelMetricUnit").fill("대")
            page.locator("#modelMetricWarning").fill("5")
            page.locator("#modelMetricCritical").fill("10")
            page.locator("#modelDraftSave").click()
            expect(page.locator("#modelDraftStatus")).to_contain_text("초안을 저장했습니다")
            page.locator("#modelCommandItem").select_option(label="이웃 수 · 추가 조회")
            page.locator("#modelCommandDevice").select_option("a")
            page.locator("#modelCommandPrepare").click()
            page.locator("#modelCommandTrial").click()
            expect(page.locator("#modelCommandStatus")).to_contain_text("주의")
            from tests.product_browser import acceptance_screen
            acceptance_screen(page,"01-model-metric-trial.png")
            page.locator("#modelCommandApply").click()
            expect(page.locator("#modelCommandStatus")).to_contain_text("적용했습니다")
        run,calls=self.run_count("manual")
        self.assertEqual([(d,c) for d,c in calls if c==command],[("a",command),("b",command)])
        entry=self.engine.store.get_run(run)
        for device in ("a","b"):
            check=next(c for c in entry["devices"][device]["checks"] if c.get("command")==command)
            self.assertEqual(check["level"],"warn")
            self.assertIn("9 대",check["summary"])
        from nc.report import render
        self.assertIn("9 대",render(entry,"합성 시험"))
        self.typed_outputs[command]="Neighbor count: 9 ms"
        run,_=self.run_count("auto")
        check=next(c for c in self.engine.store.get_run(run)["devices"]["a"]["checks"] if c.get("command")==command)
        self.assertEqual(check["level"],"unknown")

    def test_actual_browser_mode_save_manual_modal_cancel_and_one_shot(self):
        from tests.product_browser import BROWSER_SELECTED, launch_options, open_advanced
        if not BROWSER_SELECTED:self.skipTest("select actual browser")
        from playwright.sync_api import sync_playwright,expect
        from nc.server import App,serve
        from threading import Thread
        app=App(self.engine,Path(__file__).resolve().parents[1]/"web")
        app.switch_inspector=lambda *args:self.fail("Mode settings must never trial or inspect a device")
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page()
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            open_advanced(page)
            opener=page.get_by_role("button",name="모델별 점검 명령어 열기")
            expect(opener).to_be_visible()
            opener.click()
            modal=page.get_by_role("dialog",name="모델별 점검 명령어")
            try:expect(modal).to_be_visible(timeout=3000)
            except AssertionError:
                self.fail(page.locator("#modelCommandOpenStatus").inner_text())
            page.locator("#modelCatalogPanel summary").click()
            page.locator("#modelDraftModel").select_option(label="HPE 5940 · BB")
            page.locator("#modelExecutionItem").select_option("ospf")
            expect(page.locator("#modelExecutionMode")).to_have_value("once")
            page.locator("#modelExecutionMode").select_option("unused")
            page.locator("#modelExecutionSave").click()
            expect(page.locator("#modelExecutionStatus")).to_contain_text("저장했습니다")
            expect(page.locator("#extraCheckBtn")).to_be_hidden()
            page.locator("#modelExecutionMode").select_option("once")
            page.locator("#modelExecutionSave").click()
            expect(page.locator("#modelExecutionStatus")).to_contain_text("저장했습니다")
            expect(page.locator("#extraCheckBtn")).to_be_visible()
            page.locator("#modelCommandClose").click()
            self.calls.clear()
            page.locator("#extraCheckBtn").click()
            dialog=page.get_by_role("dialog",name="이번 점검에만 추가")
            expect(dialog).to_be_visible()
            expect(dialog.locator("fieldset")).to_have_count(1)
            expect(dialog.get_by_role("checkbox")).to_have_count(1)
            dialog.get_by_role("checkbox").check()
            dialog.get_by_role("button",name="취소").click()
            expect(dialog).to_have_count(0)
            self.assertFalse(self.calls)
            page.locator("#extraCheckBtn").click()
            expect(dialog.get_by_role("checkbox")).not_to_be_checked()
            dialog.get_by_role("checkbox").check()
            with page.expect_response(lambda r:r.url.endswith("/api/check")) as result:
                dialog.get_by_role("button",name="점검 시작").click()
            self.assertEqual(result.value.status,202)
            deadline=time.monotonic()+15
            while self.engine.status()["running"] and time.monotonic()<deadline:
                page.wait_for_timeout(50)
            self.assertFalse(self.engine.status()["running"])
            expect(page.locator("#runBtn")).to_be_enabled(timeout=15000)
            self.assertIn(("a","display ospf peer"),self.calls)
            page.locator("#extraCheckBtn").click()
            expect(dialog.get_by_role("checkbox")).not_to_be_checked()
            dialog.get_by_role("button",name="취소").click()
            self.calls.clear()
            with page.expect_response(lambda r:r.url.endswith("/api/check")) as result:
                page.locator("#runBtn").click()
            self.assertEqual(result.value.status,202)
            expect(dialog).to_have_count(0)
            self.assertFalse(result.value.request.post_data_json.get("selections"))
            deadline=time.monotonic()+15
            while self.engine.status()["running"] and time.monotonic()<deadline:
                page.wait_for_timeout(50)
            self.assertFalse(self.engine.status()["running"])
            expect(page.locator("#runBtn")).to_be_enabled(timeout=15000)
            self.assertNotIn(("a","display ospf peer"),self.calls)
            self.assertEqual({device for device,_ in self.calls},{"a","b","c"})
