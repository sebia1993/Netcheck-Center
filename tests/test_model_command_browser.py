"""Real local model command screen with a trusted synthetic single-read adapter."""
from dataclasses import replace
from tests.product_browser import BROWSER_SELECTED, launch_options, open_advanced
from pathlib import Path
from threading import Thread
import unittest

from nc.server import App,serve
from nc.model_command_trial import TrialObservation
from tests import test_engine_model_command_review


@unittest.skipUnless(BROWSER_SELECTED,"Select Edge or a Chromium executable for browser verification")
class ModelCommandBrowser(unittest.TestCase):
    def test_builtin_nonresource_trial_displays_parsed_success_without_percentage(self):
        from playwright.sync_api import sync_playwright,expect
        case=test_engine_model_command_review.EngineModelReview()
        self.addCleanup(case.doCleanups);case.setUp()
        app=App(case.engine,Path(__file__).resolve().parents[1]/"web")
        calls=[]
        def inspect(proof,device,account,command,ssh):
            calls.append((proof.device_id,command))
            output=(Path(__file__).parent/"fixtures/aoss_interfaces_brief.txt").read_text(encoding="utf-8")
            return TrialObservation(proof,command,output,True,"success")
        app.switch_inspector=inspect
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page();page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            open_advanced(page)
            page.get_by_role("button",name="모델별 점검 명령어 열기").click()
            dialog=page.get_by_role("dialog",name="모델별 점검 명령어")
            page.locator("#modelCommandItem").select_option("interface")
            dialog.get_by_role("button",name="시험 대상 확인").click()
            dialog.get_by_role("button",name="1대 시험 점검").click()
            expect(dialog.get_by_role("status")).to_contain_text("해석 성공",timeout=3000)
            self.assertNotIn("%",dialog.get_by_role("status").inner_text())
            self.assertNotIn("자동 판정 제외",dialog.get_by_role("status").inner_text())
            self.assertEqual(calls,[("a","show interfaces brief")])
            dialog.get_by_role("button",name="모델 전체 적용").click()
            expect(dialog.get_by_role("status")).to_contain_text("적용했습니다")
            self.assertEqual(case.engine.cfg.model_command_for(case.roster[1],"interface"),"show interfaces brief")
            self.assertIsNone(case.engine.cfg.model_command_for(case.roster[2],"interface"))

    def test_conflicting_model_resolution_requires_explicit_confirm_and_no_ssh(self):
        from playwright.sync_api import sync_playwright,expect
        case=test_engine_model_command_review.EngineModelReview()
        self.addCleanup(case.doCleanups);case.setUp()
        e=case.engine
        e.cfg.register_model("ARUBA","JL075A","BB","aos-s",device_id="a")
        self.assertFalse(e.cfg.remember_model(case.roster[0]))
        app=App(e,Path(__file__).resolve().parents[1]/"web")
        calls=[]
        app.switch_inspector=lambda *args: calls.append(args)
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page()
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            open_advanced(page)
            page.get_by_role("button",name="모델별 점검 명령어 열기").click()
            page.locator("#modelCatalogPanel summary").click()
            detail=page.locator("#modelCatalogRows")
            expect(detail).to_contain_text("관측값 불일치")
            expect(detail).to_contain_text("현재 관측 JL074A")
            button=detail.get_by_role("button",name="관측 모델로 재확인")
            page.once("dialog",lambda dialog:dialog.dismiss())
            button.click()
            self.assertFalse(e.cfg.model_catalog_compatible(case.roster[0]))
            page.once("dialog",lambda dialog:dialog.accept())
            button.click()
            expect(page.locator("#modelCatalogStatus")).to_contain_text("이 장비만 관측 모델로 재확인")
            self.assertTrue(e.cfg.model_catalog_compatible(case.roster[0]))
            self.assertEqual(calls,[])
            expect(detail.get_by_role("button",name="관측 모델로 재확인")).to_have_count(0)

    def test_trial_apply_restore_stay_in_existing_settings_and_no_implicit_execution(self):
        from playwright.sync_api import sync_playwright,expect
        case=test_engine_model_command_review.EngineModelReview()
        self.addCleanup(case.doCleanups);case.setUp()
        app=App(case.engine,Path(__file__).resolve().parents[1]/"web")
        calls=[]; outcome=["success"]
        def inspect(proof,device,account,command,ssh):
            calls.append((proof.device_id,command))
            return TrialObservation(proof,command,"1 min ave: 0 percent" if outcome[0]=="success" else "",
                                    outcome[0]=="success",outcome[0])
        app.switch_inspector=inspect
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(**launch_options())
            try:
                page=browser.new_page()
                page.goto(f"http://127.0.0.1:{server.server_port}")
                expect(page.locator('[role=tab][data-tab]')).to_have_count(5)
                page.get_by_role("tab",name="설정").click()
                open_advanced(page)
                opener=page.get_by_role("button",name="모델별 점검 명령어 열기")
                expect(opener).to_be_visible()
                # Legacy role-wide raw extra cards are no longer editable or runnable.
                expect(page.get_by_role("heading",name="원본 확인용 추가 명령")).to_have_count(0)
                expect(page.locator("#modelCommandCard")).to_have_count(1)
                opener.click()
                dialog=page.get_by_role("dialog",name="모델별 점검 명령어")
                expect(dialog.get_by_label("검증된 모델")).to_contain_text("JL074A")
                expect(dialog.get_by_label("시험 장비")).to_have_value("a")
                expect(dialog.get_by_label("조회 명령")).to_have_value("show cpu")
                with case.engine._lock:
                    peer=case.engine._reviewed_models["b"]
                    changed=replace(peer[0],firmware="16.12")
                    case.engine._reviewed_models["b"]=(changed,*peer[1:])
                dialog.get_by_role("button",name="시험 대상 확인").click()
                expect(dialog.get_by_role("status")).to_contain_text("시험 대상을 다시 확인하세요")
                expect(dialog.get_by_role("button",name="1대 시험 점검")).to_be_disabled()
                self.assertEqual(calls,[])
                self.assertIsNone(case.engine.cfg.model_command_for(case.roster[0],"cpu"))
                dialog.get_by_role("button",name="시험 대상 확인").click()
                expect(dialog.get_by_text("적용 대상 2대",exact=False)).to_be_visible()
                expect(dialog.get_by_text("펌웨어가 다릅니다.",exact=False)).to_be_visible()
                expect(dialog.locator("#modelCommandTargets")).to_contain_text("16.12")
                self.assertEqual(calls,[])
                dialog.get_by_role("button",name="입력 취소",exact=True).click()
                expect(dialog.get_by_role("button",name="시험 대상 확인")).to_be_enabled()
                self.assertEqual(calls,[])
                dialog.get_by_role("button",name="시험 대상 확인").click()
                expect(dialog.get_by_role("button",name="1대 시험 점검")).to_be_enabled()
                dialog.get_by_role("button",name="1대 시험 점검").click()
                expect(dialog.get_by_role("status")).to_contain_text("0% · 정상")
                self.assertEqual(calls,[("a","show cpu")])
                self.assertIsNone(case.engine.cfg.model_command_for(changed,"cpu"))
                dialog.get_by_role("button",name="모델 전체 적용").click()
                expect(dialog.get_by_role("status")).to_contain_text("적용했습니다")
                self.assertEqual(case.engine.cfg.model_command_for(changed,"cpu"),"show cpu")
                self.assertIsNone(case.engine.cfg.model_command_for(case.roster[2],"cpu"))
                dialog.get_by_role("button",name="기본값 복원 확인").click()
                expect(dialog.get_by_role("button",name="기본값 복원 확정")).to_be_enabled()
                self.assertEqual(case.engine.cfg.model_command_for(changed,"cpu"),"show cpu")
                dialog.get_by_role("button",name="기본값 복원 확정").click()
                expect(dialog.get_by_role("status")).to_contain_text("복원했습니다")
                self.assertIsNone(case.engine.cfg.model_command_for(changed,"cpu"))
                self.assertEqual(calls,[("a","show cpu")])
                # A valid single-device trial cannot authorize a changed peer roster.
                config_before=case.engine.cfg.path.read_bytes()
                dialog.get_by_role("button",name="시험 대상 확인").click()
                dialog.get_by_role("button",name="1대 시험 점검").click()
                expect(dialog.get_by_role("status")).to_contain_text("0% · 정상")
                with case.engine._lock:
                    updated=replace(changed,firmware="16.13")
                    case.engine._reviewed_models["b"]=(updated,*peer[1:])
                with page.expect_response(lambda r:r.url.endswith("/api/model-command")) as rejected:
                    dialog.get_by_role("button",name="모델 전체 적용").click()
                self.assertEqual(rejected.value.status,409)
                expect(dialog.get_by_role("status")).to_contain_text("모델 정보를 다시 확인하세요")
                self.assertEqual(case.engine.cfg.path.read_bytes(),config_before)
                self.assertEqual(calls,[("a","show cpu")]*2)
                dialog.get_by_role("button",name="입력 취소",exact=True).click()
                dialog.get_by_role("button",name="시험 대상 확인").click()
                expect(dialog.get_by_role("status")).to_contain_text("시험 대상을 다시 확인하세요")
                expect(dialog.get_by_role("button",name="1대 시험 점검")).to_be_disabled()
                dialog.get_by_role("button",name="시험 대상 확인").click()
                expect(dialog.locator("#modelCommandTargets")).to_contain_text("16.13")
                dialog.get_by_role("button",name="입력 취소",exact=True).click()
                self.assertEqual(case.engine.cfg.path.read_bytes(),config_before)
                self.assertEqual(calls,[("a","show cpu")]*2)
                outcome[0]="timeout"
                dialog.get_by_role("button",name="시험 대상 확인").click()
                dialog.get_by_role("button",name="1대 시험 점검").click()
                expect(dialog.get_by_role("status")).to_contain_text("응답 시간 초과")
                expect(dialog.get_by_role("button",name="모델 전체 적용")).to_be_disabled()
                expect(dialog.get_by_role("button",name="1대 시험 점검")).to_be_disabled()
                self.assertEqual(calls,[("a","show cpu")]*3)
                self.assertIsNone(case.engine.cfg.model_command_for(changed,"cpu"))
                dialog.get_by_role("button",name="닫기").click()
                expect(opener).to_be_focused()
                expect(page.locator('[role=tab][data-tab]')).to_have_count(5)
            finally:browser.close()
