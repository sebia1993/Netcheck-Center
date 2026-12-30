"""Reproduce model command opener no-response with a real synthetic Settings page."""
import unittest
from pathlib import Path
from threading import Thread
from tests.product_browser import BROWSER_SELECTED, launch_options, open_advanced
from tests import test_engine_model_command_review
from nc.server import App, serve


@unittest.skipUnless(BROWSER_SELECTED, "Select Edge or Chromium for the actual browser test")
class ModelCommandOpenBrowser(unittest.TestCase):
    def test_blank_registration_row_explains_why_model_window_cannot_open(self):
        from playwright.sync_api import sync_playwright, expect
        fixture=test_engine_model_command_review.EngineModelReview()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        app=App(fixture.engine, Path(__file__).resolve().parents[1] / "web")
        requests=[]
        app.switch_inspector=lambda *args: self.fail("Opening a settings window must never inspect a device")
        server=serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(**launch_options())
            try:
                page=browser.new_page()
                page.on("request", lambda req: requests.append(req.url) if "/api/model-command" in req.url else None)
                page.goto(f"http://127.0.0.1:{server.server_port}")
                page.get_by_role("tab", name="설정").click()
                open_advanced(page)
                opener=page.get_by_role("button", name="모델별 점검 명령어 열기")
                expect(opener).to_be_visible()
                page.locator("#addDev").click()
                chooser=page.locator("dialog#addDeviceDialog")
                expect(chooser).to_be_visible()
                chooser.get_by_role("button",name="직접 입력",exact=True).click()
                expect(chooser).to_be_hidden()
                blank=page.locator('#devBody tr:not(.fixed-row) [data-f=host]').last
                expect(blank).to_have_value("")
                opener.click()
                expect(page.get_by_role("dialog", name="모델별 점검 명령어")).not_to_be_visible()
                self.assertEqual(requests, [])
                expect(page.locator("#modelCommandOpenStatus")).to_contain_text("빈 행")
                expect(page.get_by_role("button", name="빈 행 확인", exact=True)).to_be_visible()
                expect(blank).to_have_value("")
                page.get_by_role("button",name="빈 행 확인",exact=True).click()
                expect(blank).to_be_focused()
                expect(page.locator("#devBody tr:not(.fixed-row) [data-f=host]").last).to_have_value("")
                page.locator("#deleteDevices").click()
                blank.locator("xpath=ancestor::tr[1]").locator("[data-select-delete]").check()
                page.once("dialog", lambda d:d.accept())
                page.locator("#bulkDelete").click()
                expect(page.locator("#bulkDelete")).to_be_hidden()
                expect(page.locator('#devBody tr[data-id=""]:not(.fixed-row)')).to_have_count(0)
                expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
                # Removing the selected draft unblocks the model dialog.
                # Opening it still performs only the read-only status call.
                opener.click()
                dialog=page.get_by_role("dialog",name="모델별 점검 명령어")
                expect(dialog).to_be_visible()
                expect(dialog.get_by_role("status")).not_to_contain_text("확인 중")
                dialog.get_by_role("button",name="닫기",exact=True).click()
                expect(opener).to_be_focused()
            finally:
                browser.close()

    def test_busy_empty_api_error_recovery_and_abandoned_load(self):
        from playwright.sync_api import sync_playwright, expect
        fixture=test_engine_model_command_review.EngineModelReview()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        app=App(fixture.engine, Path(__file__).resolve().parents[1] / "web")
        requests=[]
        app.switch_inspector=lambda *args: self.fail("Status or retry must never inspect a device")
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(**launch_options())
            try:
                page=browser.new_page()
                page.on("request",lambda req: requests.append(req.post_data_json) if "/api/model-command" in req.url else None)
                checks=[]
                page.on("request",lambda req: checks.append(req.url) if "/api/check" in req.url else None)
                page.goto(f"http://127.0.0.1:{server.server_port}")
                page.get_by_role("tab",name="설정").click()
                open_advanced(page)
                opener=page.get_by_role("button",name="모델별 점검 명령어 열기")
                dialog=page.get_by_role("dialog",name="모델별 점검 명령어")
                status=dialog.get_by_role("status")
                with fixture.engine._lock:
                    fixture.engine._admin_busy=True
                opener.press("Enter")
                expect(status).to_contain_text("다른 점검")
                expect(page.locator("#modelCommandTrial")).to_be_hidden()
                expect(page.locator("#modelCommandTrial")).to_be_disabled()
                with fixture.engine._lock:
                    fixture.engine._admin_busy=False
                    original=dict(fixture.engine._reviewed_models)
                    fixture.engine._reviewed_models.clear()
                dialog.get_by_role("button",name="다시 조회",exact=True).click()
                expect(status).to_contain_text("아직 검증된 모델이 없습니다")
                expect(page.locator("#modelCommandApply")).to_be_disabled()
                for control in ("Group","Item","Device","Text","Prepare","Trial","Apply","Restore","Cancel"):
                    expect(page.locator("#modelCommand"+control)).to_be_hidden()
                expect(dialog.get_by_role("button",name="다시 조회",exact=True)).to_be_enabled()
                expect(page.locator("#modelCatalogPanel summary")).to_be_visible()
                inspect=dialog.get_by_role("button",name="지금 점검으로 이동")
                expect(inspect).to_be_focused()
                inspect.click()
                expect(dialog).to_be_hidden()
                expect(page.locator("#runBtn")).to_be_focused()
                with fixture.engine._lock:
                    fixture.engine._reviewed_models.update(original)
                held=[]
                def delay(route):
                    if len(held)==0:
                        held.append(route)
                    else:
                        route.continue_()
                page.route("**/api/model-command",delay)
                opener.click()
                expect(status).to_contain_text("확인 중")
                expect(dialog.get_by_role("button",name="닫기",exact=True)).to_be_enabled()
                page.keyboard.press("Escape")
                expect(dialog).not_to_be_visible()
                expect(opener).to_be_focused()
                self.assertEqual(len(held),1)
                opener.click()
                expect(status).to_contain_text("시험할 장비와 명령을")
                expect(dialog.get_by_label("검증된 모델")).to_contain_text("JL074A")
                held[0].fulfill(status=503,content_type="application/json",body='{"status":"unavailable"}')
                # Await a genuine response after the abandoned request; it
                # must not alter the newer dialog or accepted input.
                expect(status).to_contain_text("시험할 장비와 명령을")
                page.unroute("**/api/model-command",delay)
                dialog.get_by_role("button",name="닫기",exact=True).click()
                page.route("**/api/model-command",lambda route:route.fulfill(status=503,content_type="application/json",body='{"status":"unavailable"}'))
                opener.click()
                expect(status).to_contain_text("모델 정보를 확인하지 못했습니다")
                expect(page.locator("#modelCommandOpenStatus")).to_contain_text("기존 설정은 유지")
                page.unroute("**/api/model-command")
                dialog.get_by_role("button",name="다시 조회",exact=True).click()
                expect(status).to_contain_text("시험할 장비와 명령을")
                expect(dialog.get_by_label("검증된 모델")).to_contain_text("JL074A")
                dialog.get_by_role("button",name="닫기",exact=True).click()
                expect(opener).to_be_focused()
                # Initialization failure is handled outside the dialog,
                # even when showModal itself throws.
                page.locator("#modelCommandDialog").evaluate("""node=>{
                    const original=node.showModal.bind(node);
                    node.showModal=()=>{node.showModal=original;throw new Error("synthetic window init");};
                }""")
                opener.click()
                expect(dialog).to_be_hidden()
                expect(page.locator("#modelCommandOpenStatus")).to_contain_text("창을 열지 못했습니다")
                page.locator("#modelCommandOpenAction").click()
                expect(dialog).to_be_visible()
                expect(status).to_contain_text("시험할 장비와 명령을")
                dialog.get_by_role("button",name="닫기",exact=True).click()
                expect(opener).to_be_focused()
                self.assertTrue(requests)
                self.assertTrue(all(r["action"]=="status" for r in requests),requests)
                self.assertEqual(checks,[])
            finally:
                browser.close()

    def test_missing_setup_guides_to_device_or_account_without_starting_a_check(self):
        from playwright.sync_api import sync_playwright, expect
        fixture=test_engine_model_command_review.EngineModelReview()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.engine._reviewed_models.clear()
        fixture.engine.creds.clear("shared")
        app=App(fixture.engine,Path(__file__).resolve().parents[1]/"web")
        app.switch_inspector=lambda *args:self.fail("Setup guidance must never inspect a device")
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(**launch_options())
            try:
                page=browser.new_page()
                checks=[]
                page.on("request",lambda req: checks.append(req.url) if "/api/check" in req.url else None)
                for label,target in (("계정 입력으로 이동","#runBtn"),("장비 목록으로 이동","#addDev")):
                    if target=="#addDev":
                        fixture.engine.cfg.save({"devices":[]})
                    page.goto(f"http://127.0.0.1:{server.server_port}")
                    page.get_by_role("tab",name="설정").click()
                    open_advanced(page)
                    page.locator("#modelCommandOpen").click()
                    page.get_by_role("button",name=label,exact=True).click(timeout=5000)
                    expect(page.locator(target)).to_be_focused()
                    expect(page.locator("dialog[open]")).to_have_count(0)
                self.assertEqual(checks,[])
            finally:
                browser.close()

    def test_historical_and_failed_save_show_local_recovery_without_mutating_history(self):
        from playwright.sync_api import sync_playwright, expect
        from unittest.mock import patch
        from tests.test_device_account_commit import AccountCommit
        import time
        fixture=AccountCommit()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        before=fixture.engine.store.get_run(fixture.run)
        with patch("nc.collector.time.sleep"):
            latest=fixture.engine.run_blocking(now=time.time()+120)
        current=fixture.engine.store.get_run(latest)
        app=App(fixture.engine,Path(__file__).resolve().parents[1]/"web")
        app.switch_inspector=lambda *args:self.fail("Opening the model window must not inspect a device")
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(**launch_options())
            try:
                page=browser.new_page()
                page.goto(f"http://127.0.0.1:{server.server_port}")
                page.get_by_role("tab",name="이력·보고서",exact=True).click()
                page.locator(f'.cell[data-run="{fixture.run}"]').first.click()
                expect(page.locator("#historyBanner")).to_be_visible()
                page.get_by_role("tab",name="설정",exact=True).click()
                open_advanced(page)
                opener=page.get_by_role("button",name="모델별 점검 명령어 열기")
                dialog=page.get_by_role("dialog",name="모델별 점검 명령어")
                opener.click()
                expect(page.locator("#modelCommandOpenStatus")).to_contain_text("과거 점검")
                expect(dialog).to_be_hidden()
                page.locator("#modelCommandCard").get_by_role("button",name="최신 결과로 돌아가기").click()
                expect(page.locator("#historyBanner")).to_be_hidden()
                expect(dialog).to_be_visible()
                expect(dialog.get_by_role("status")).not_to_contain_text("확인 중")
                dialog.get_by_role("button",name="닫기",exact=True).click()
                expect(opener).to_be_focused()
                page.route("**/api/config",lambda route:route.fulfill(status=409,content_type="application/json",body='{"error":"fixture save rejected"}'))
                field=page.locator('#devBody tr[data-id="reject"] [data-f=name]')
                expect(field).to_be_visible()
                field.fill("fixture-draft-name")
                opener.click()
                expect(page.locator("#modelCommandOpenStatus")).to_contain_text("저장하지 않은")
                expect(dialog).to_be_hidden()
                expect(page.locator("#devAutoNote")).to_contain_text("자동 저장 안 됨")
                opener.click()
                expect(page.locator("#modelCommandOpenStatus")).to_contain_text("저장 실패")
                expect(field).to_have_value("fixture-draft-name")
                page.locator("#modelCommandOpenAction").click()
                expect(field).to_have_value("fixture-draft-name")
                page.unroute("**/api/config")
                expect(page.locator("#saveCfg")).to_be_disabled()
                retry=page.locator("#retryDeviceSave")
                expect(retry).to_have_text("장비 저장 다시 시도")
                with page.expect_response(lambda r:r.url.endswith("/api/config") and r.request.method=="POST") as response:
                    retry.click()
                self.assertEqual(response.value.status,200)
                self.assertEqual(set(response.value.request.post_data_json["after"]),{"devices"})
                expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
                expect(page.locator("#saveErr")).to_have_text("")
                expect(page.locator("#devBody tr[data-id=reject] [data-f=name]")).to_have_value("fixture-draft-name")
                saved=next(d for d in fixture.engine.cfg.get()["devices"] if d["id"]=="reject")
                self.assertEqual(saved["name"],"fixture-draft-name")
                opener.click()
                expect(dialog).to_be_visible()
                expect(dialog.get_by_role("status")).not_to_contain_text("확인 중")
                dialog.get_by_role("button",name="닫기",exact=True).click()
                self.assertEqual(fixture.engine.store.get_run(fixture.run),before)
                self.assertEqual(fixture.engine.store.get_run(latest),current)
            finally:
                browser.close()

    def test_manual_catalog_standalone_reopen_and_unknown_assignment_without_inspection(self):
        from playwright.sync_api import sync_playwright, expect
        from nc.config import ConfigStore
        fixture=test_engine_model_command_review.EngineModelReview()
        self.addCleanup(fixture.doCleanups);fixture.setUp()
        fixture.engine._reviewed_models.clear()
        app=App(fixture.engine,Path(__file__).resolve().parents[1]/"web")
        app.switch_inspector=lambda *args:self.fail("Manual inventory must not inspect a device")
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(**launch_options())
            try:
                page=browser.new_page()
                page.goto(f"http://127.0.0.1:{server.server_port}")
                page.get_by_role("tab",name="설정").click()
                open_advanced(page)
                opener=page.get_by_role("button",name="모델별 점검 명령어 열기")
                opener.click()
                expect(page.locator("#modelCommandStatus")).to_contain_text("아직 검증된 모델이 없습니다")
                page.locator("#modelCatalogPanel summary").click()
                expect(page.locator("#modelDraftCommand")).to_be_hidden()
                page.locator("#modelCatalogMaker").fill("Aruba")
                page.locator("#modelCatalogName").fill("JL074A")
                page.locator("#modelCatalogDevice").select_option("a")
                expect(page.locator("#modelCatalogRole")).to_have_value("BB")
                expect(page.locator("#modelCatalogPlatform")).to_have_value("aos-s")
                page.locator("#modelCatalogRegister").click()
                expect(page.locator("#modelCatalogRows")).to_contain_text("JL074A")
                expect(page.locator("#modelCatalogRows")).to_contain_text("수동 지정 · 미확인")
                expect(page.locator("#modelDraftCommand")).to_be_visible()
                expect(page.locator("#modelCommandApply")).to_be_disabled()
                page.locator("#modelCatalogName").fill("Standalone")
                page.locator("#modelCatalogDevice").select_option("")
                page.locator("#modelCatalogRegister").click()
                expect(page.locator("#modelCatalogRows")).to_contain_text("STANDALONE")
                page.locator("#modelDraftModel").select_option(label="ARUBA STANDALONE · BB")
                page.locator("#modelDraftTitle").fill("버전 확인")
                page.locator("#modelDraftCommand").fill("show version")
                page.locator("#modelDraftMode").select_option("once")
                page.locator("#modelDraftSave").click()
                expect(page.locator("#modelDraftStatus")).to_contain_text("실제 명령은 아직 적용하지 않았습니다")
                expect(page.locator("#modelDraftItem").locator("option").nth(1)).to_contain_text("버전 확인 · 미적용")
                expect(page.locator("#modelDraftCommand")).to_have_value("show version")
                page.once("dialog",lambda dialog:dialog.dismiss())
                page.locator("#modelDraftDelete").click()
                expect(page.locator("#modelDraftItem").locator("option").nth(1)).to_contain_text("버전 확인")
                page.locator("#modelDraftTitle").fill("버전 확인 수정")
                page.locator("#modelDraftMode").select_option("unused")
                page.locator("#modelDraftSave").click()
                expect(page.locator("#modelDraftItem").locator("option").nth(1)).to_contain_text("버전 확인 수정")
                page.locator("#modelCommandClose").click()
                opener.click()
                expect(page.locator("#modelCatalogRows")).to_contain_text("STANDALONE")
                saved=ConfigStore(fixture.engine.cfg.path).model_catalog({})
                self.assertEqual(next(m for m in saved["models"] if m["model"]=="JL074A")["devices"][0]["id"],"a")
                self.assertEqual(next(m for m in saved["models"] if m["model"]=="STANDALONE")["devices"],[])
                draft=next(m for m in saved["models"] if m["model"]=="STANDALONE")["drafts"][0]
                self.assertEqual((draft["title"],draft["mode"],draft["applied"]),("버전 확인 수정","unused",False))
                page.locator("#modelDraftModel").select_option(label="ARUBA STANDALONE · BB")
                page.locator("#modelDraftItem").select_option(draft["id"])
                page.once("dialog",lambda dialog:dialog.accept())
                page.locator("#modelDraftDelete").click()
                expect(page.locator("#modelDraftStatus")).to_contain_text("초안만 삭제했습니다")
                expect(page.locator("#modelDraftItem").locator("option")).to_have_count(1)
            finally:browser.close()
