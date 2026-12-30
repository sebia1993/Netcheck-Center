from pathlib import Path
from unittest import TestCase
from types import SimpleNamespace
from tests import test_engine_model_command_review
from nc.driver_review import DriverTestResult,resolve_driver,review_target
from nc.switch_identity import SwitchIdentity
from nc.server import App

class DriverIntegration(TestCase):
    def test_verified_candidate_one_use_and_stale_update(self):
        f=test_engine_model_command_review.EngineModelReview()
        f.setUp();self.addCleanup(f.doCleanups);e=f.engine
        app=App(e,Path.cwd()/"web")
        seen=[]
        def test(candidate,account,ssh,*,authorized):
            self.assertTrue(authorized());seen.append(candidate["id"])
            return DriverTestResult("success",SwitchIdentity("comware","lab","HPE FF 5945 4-slot",None,"7.1","verified"),
                tuple((k,"success") for k in ("tcp","ssh","login","initialization","identity")),
                resolve_driver(candidate),review_target(candidate))
        e.driver=SimpleNamespace(test_candidate=test)
        base={"window":"a"*32,"device_id":"a","platform":"comware","device_type":"hp_comware"}
        def req(action,**extra):
            return app.handle_driver_review({"action":action,**base,**extra},owner="fixture",authorized=lambda:True)
        code,ready=req("test");self.assertEqual(code,200)
        self.assertEqual(e.cfg.get()["devices"][0]["platform"],"aos-s")
        code,saved=req("save",receipt=ready["receipt"])
        self.assertEqual(code,200)
        self.assertEqual(saved["device"]["platform"],"comware")
        self.assertEqual(e.cfg.get()["devices"][1]["platform"],"aos-s")
        self.assertEqual(req("save",receipt=ready["receipt"])[0],409)
        code,ready=req("test");self.assertEqual(code,200)
        from nc.credentials import Credential
        e.creds.set("shared",Credential("new","fixture-only"),False)
        self.assertEqual(req("save",receipt=ready["receipt"])[0],409)
        self.assertEqual(seen,["a","a"])

    def test_actual_product_browser_local_owner(self):
        from tests.product_browser import BROWSER_SELECTED,launch_options
        if not BROWSER_SELECTED:self.skipTest("Actual browser required")
        from playwright.sync_api import sync_playwright,expect
        from threading import Thread
        from nc.server import serve
        f=test_engine_model_command_review.EngineModelReview()
        f.setUp();self.addCleanup(f.doCleanups);e=f.engine
        app=App(e,Path(__file__).resolve().parents[1]/"web")
        seen=[]
        def test(candidate,account,ssh,*,authorized):
            self.assertTrue(authorized());seen.append(candidate["id"])
            return DriverTestResult("success",SwitchIdentity("comware","lab","HPE FF 5945 4-slot",None,"7.1","verified"),
                tuple((k,"success") for k in ("tcp","ssh","login","initialization","identity")),
                resolve_driver(candidate),review_target(candidate))
        e.driver=SimpleNamespace(test_candidate=test)
        server=serve(app,"127.0.0.1",0);self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={"width":900,"height":800})
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            page.locator('tr[data-id="a"] [data-driver-review]').click()
            dlg=page.locator("#driverReviewDialog")
            expect(dlg).to_be_visible()
            dlg.get_by_label("OS",exact=True).select_option("comware")
            dlg.get_by_label("드라이버",exact=True).select_option("hp_comware")
            dlg.get_by_role("button",name="접속 테스트").click()
            expect(dlg.get_by_role("button",name="이 장비에 저장")).to_be_enabled()
            from tests.product_browser import acceptance_screen
            acceptance_screen(page,"07-driver-test.png")
            dlg.get_by_role("button",name="이 장비에 저장").click()
            expect(dlg).to_have_count(0)
            self.assertEqual(seen,["a"])
            self.assertEqual(e.cfg.get()["devices"][0]["device_type"],"hp_comware")
