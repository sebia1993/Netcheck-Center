import unittest
from pathlib import Path
from threading import Thread
from tests.product_browser import BROWSER_SELECTED, launch_options
from tests.browser_telemetry import browser_telemetry
from tests import test_engine_model_command_review
from nc.server import App, serve
from nc.config import FIXED

@unittest.skipUnless(BROWSER_SELECTED, "Use actual browser")
class DeviceDeletionBrowser(unittest.TestCase):
    def setUp(self):
        from playwright.sync_api import sync_playwright

        fixture = test_engine_model_command_review.EngineModelReview()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.cfg = fixture.engine.cfg
        app = App(fixture.engine, Path(__file__).resolve().parents[1] / "web")
        server = serve(app, "127.0.0.1", 0)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.origin = f"http://127.0.0.1:{server.server_port}"
        pw = self.enterContext(sync_playwright())
        self.browser = self.enterContext(pw.chromium.launch(**launch_options()))

    def open_settings(self):
        page = self.browser.new_page(viewport={"width": 900, "height": 800})
        page.goto(self.origin)
        page.get_by_role("tab", name="설정").click()
        return page

    def open_templates(self, page):
        from playwright.sync_api import expect

        page.locator("#addDev").click()
        chooser = page.locator("#addDeviceDialog")
        chooser.get_by_role("button", name="현장별 기본 장비 양식", exact=True).click()
        expect(chooser).to_be_hidden()
        expect(page.get_by_role("button", name="양식 닫기")).to_be_visible()

    def select_for_deletion(self, page, *rows):
        from playwright.sync_api import expect

        expect(page.locator("#devBody [data-del]")).to_have_count(0)
        expect(page.locator("#devBody [data-select-delete]:visible")).to_have_count(0)
        page.locator("#deleteDevices").click()
        expect(page.locator("#cancelDelete")).to_be_visible()
        for row in rows:
            row.locator("[data-select-delete]").check()
        expect(page.locator("#bulkDelete")).to_have_text(f"선택한 {len(rows)}대 삭제")

    def expect_selection_closed(self, page):
        from playwright.sync_api import expect

        expect(page.locator("#cancelDelete")).to_be_hidden()
        expect(page.locator("#bulkDelete")).to_be_hidden()
        expect(page.locator("#devBody [data-select-delete]:visible")).to_have_count(0)
        expect(page.locator("#devBody [data-select-delete]:checked")).to_have_count(0)

    def submit_selection(self, page, *, accept):
        messages = []

        def confirm(dialog):
            messages.append(dialog.message)
            if accept:
                dialog.accept()
            else:
                dialog.dismiss()

        page.once("dialog", confirm)
        page.locator("#bulkDelete").click()
        self.assertEqual(len(messages), 1)
        self.expect_selection_closed(page)

    def test_stop_and_resume_exact_device_with_persisted_identity(self):
        from playwright.sync_api import expect

        original = self.cfg.get()["devices"][0]
        registration = self.cfg.account_target_revision(original)
        page = self.open_settings()
        switch = page.locator('tr[data-id="a"] input[data-f=enabled][role=switch]')
        expect(switch).to_be_checked()
        for enabled in (False, True):
            with page.expect_response("**/api/config") as changed:
                switch.click()
            self.assertEqual(changed.value.status, 200)
            self.assertEqual(changed.value.request.post_data_json["action"], "device_enabled")
            expect(switch).to_be_checked(checked=enabled)
            current = self.cfg.get()["devices"][0]
            self.assertIs(current["enabled"], enabled)
            self.assertEqual(self.cfg.account_target_revision(current), registration)
            page.reload()
            page.get_by_role("tab", name="설정").click()
            expect(switch).to_be_checked(checked=enabled)

    def test_draft_delete_preserves_unrelated_pending_name_edit(self):
        from playwright.sync_api import expect

        page = self.browser.new_page(viewport={"width": 1100, "height": 800})
        with browser_telemetry(page, ("#addDev", "#devBody", "#devAutoNote")) as trace:
            trace.checkpoint("before_goto")
            page.goto(self.origin)
            trace.checkpoint("before_settings_click")
            page.get_by_role("tab", name="설정").click()
            trace.checkpoint("before_add_click")
            page.locator("#addDev").click()
            page.locator("dialog#addDeviceDialog #addManual").click()
            trace.checkpoint("after_add_click")
            draft = page.locator('#devBody tr[data-id=""]:not(.fixed-row)').last
            self.select_for_deletion(page, draft)
            self.submit_selection(page, accept=False)
            expect(draft).to_be_visible()
            page.locator('tr[data-id="a"] [data-f=name]').fill("유지할 변경")
            self.select_for_deletion(page, draft)
            self.submit_selection(page, accept=True)
            expect(draft).to_have_count(0)
            expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨", timeout=10000)
            self.assertEqual(self.cfg.get()["devices"][0]["name"], "유지할 변경")
            self.assertEqual(len(self.cfg.get()["devices"]), 3)

    def test_hiding_a_selected_template_removes_it_from_the_delete_request(self):
        from playwright.sync_api import expect

        page = self.open_settings()
        fixed = page.locator('tr[data-slot="taepyeong-bb"]')
        saved = page.locator('tr[data-id="a"]')
        self.open_templates(page)
        self.select_for_deletion(page, fixed, saved)
        page.get_by_role("button", name="양식 닫기").click()
        expect(page.locator("#cancelDelete")).to_be_focused()
        expect(fixed).to_be_hidden()
        expect(fixed.locator("[data-select-delete]")).not_to_be_checked()
        expect(saved.locator("[data-select-delete]")).to_be_checked()
        expect(page.locator("#bulkDelete")).to_have_text("선택한 1대 삭제")
        with page.expect_response("**/api/config") as response:
            self.submit_selection(page, accept=True)
        request = response.value.request.post_data_json
        self.assertEqual(response.value.status, 200)
        self.assertEqual(request["action"], "delete_devices")
        self.assertEqual([row["id"] for row in request["rows"]], ["a"])
        self.assertEqual(request["slots"], [])
        self.assertEqual([d["id"] for d in self.cfg.get()["devices"]], ["b", "c"])
        self.assertNotIn("taepyeong-bb", self.cfg.get()["removed_fixed_slots"])
        self.open_templates(page)
        expect(fixed).to_be_visible()

    def test_existing_fixed_ip_blank_is_a_draft_until_replaced(self):
        from playwright.sync_api import expect

        page = self.open_settings()
        self.open_templates(page)
        ip = page.locator('tr[data-slot="taepyeong-bb"] [data-f="host"]')
        ip.fill("192.0.2.70")
        status = page.locator("#devAutoNote")
        expect(status).to_contain_text("자동 저장됨")
        page.get_by_role("button", name="양식 닫기").click()
        expect(ip).to_be_visible()
        initial = self.cfg.get()["devices"]
        self.assertEqual(len(initial), 4)
        ip.fill("")
        expect(status).to_contain_text("이전 주소 유지", timeout=4500)
        page.get_by_role("tab", name="장비 현황").click()
        page.get_by_role("tab", name="설정").click()
        expect(ip).to_be_visible()
        expect(ip).to_have_value("")
        page.reload()
        page.get_by_role("tab", name="설정").click()
        expect(ip).to_have_value("192.0.2.70")
        self.assertEqual(initial, self.cfg.get()["devices"])
        for invalid in ("192.0.2", "192.0.2.999"):
            ip.fill(invalid)
            expect(status).to_contain_text("저장 보류")
            expect(ip).to_have_attribute("aria-invalid", "true")
            self.assertEqual(initial, self.cfg.get()["devices"])
        page.get_by_role("button", name="기존 주소 복원").click()
        expect(ip).to_have_value("192.0.2.70")
        expect(status).to_contain_text("자동 저장됨")
        self.assertEqual(initial, self.cfg.get()["devices"])
        ip.fill("192.0.2.71")
        expect(status).to_contain_text("주소 변경 적용")
        self.assertEqual(initial, self.cfg.get()["devices"])
        page.get_by_role("button", name="주소 변경 적용").click()
        expect(status).to_contain_text("자동 저장됨")
        self.assertEqual(len(self.cfg.get()["devices"]), 4)
        expect(ip).to_have_value("192.0.2.71")

    def test_cancel_then_delete_all_at_tablet_and_reload(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        page = self.open_settings()
        row = page.locator('tr[data-slot="taepyeong-bb"]')
        expect(row).to_have_count(1)
        expect(row).to_be_hidden()
        self.open_templates(page)
        expect(row).to_be_visible()
        self.select_for_deletion(page, row)
        page.locator("#cancelDelete").click()
        self.expect_selection_closed(page)
        expect(row).to_be_visible()
        self.select_for_deletion(page, row)
        self.submit_selection(page, accept=False)
        expect(row).to_be_visible()
        self.select_for_deletion(page, row)
        self.submit_selection(page, accept=True)
        expect(row).to_have_count(0)
        # The acknowledged deletion must survive a tab redraw before the
        # next background poll. A stale template lets paste re-register it.
        page.get_by_role("tab", name="장비 현황").click()
        page.get_by_role("tab", name="설정").click()
        self.assertEqual(row.count(), 0)
        self.assertIn("taepyeong-bb", self.cfg.get()["removed_fixed_slots"])
        page.locator("#addDev").click()
        page.locator("#bulkDev").click()
        page.locator("#bulkText").fill("태평 백본\t192.0.2.200")
        page.locator("#bulkApply").click()
        expect(page.locator("#bulkNote")).to_contain_text("삭제한 기본 양식 1개는 건너뛰었습니다")
        expect(row).to_have_count(0)
        self.assertEqual(len(self.cfg.get()["devices"]), 3)
        page.locator("#pasteClose").click()
        remaining = page.locator("#devBody tr:not(.group-row)").all()
        self.assertEqual(len(remaining), len(FIXED) - 1 + 3)
        self.select_for_deletion(page, *remaining)
        self.submit_selection(page, accept=True)
        expect(page.locator("#devBody tr:not(.group-row)")).to_have_count(0)
        expect(page.get_by_role("button", name="양식 닫기")).to_be_hidden()
        page.locator("#addDev").click()
        expect(page.locator("#addDeviceDialog #addFixed")).to_be_hidden()
        page.locator("#cancelAdd").click()
        acceptance_screen(page, "02-empty-roster.png")
        self.assertEqual(self.cfg.get()["devices"], [])
        self.assertEqual(set(self.cfg.get()["removed_fixed_slots"]), set(FIXED))
        page.reload()
        page.get_by_role("tab", name="설정").click()
        expect(page.locator("#devBody tr:not(.group-row)")).to_have_count(0)

class ExactDeletionAccount(unittest.TestCase):
    def test_delete_detaches_only_selected_account_and_refuses_busy(self):
        f = test_engine_model_command_review.EngineModelReview()
        f.setUp()
        self.addCleanup(f.doCleanups)
        eng=f.engine
        first, second, _=eng.cfg.get()["devices"]
        for device in (first,second):
            self.assertTrue(eng.store.require_session_device_account(device,eng.cfg.account_target_revision(device)))
        app=App(eng,Path(__file__).resolve().parents[1]/"web")
        body={"action":"delete_devices","rows":[first],"slots":[]}
        eng.running=True
        self.assertEqual(app.handle_post("/api/config",body)[0],409)
        eng.running=False
        original=eng.cfg.account_target_revision(first)
        self.assertEqual(app.handle_post("/api/config",body)[0],200)
        self.assertEqual(eng.store.device_account_requirement(first,original),"shared")
        self.assertEqual(eng.store.device_account_requirement(second,eng.cfg.account_target_revision(second)),"session_required")
