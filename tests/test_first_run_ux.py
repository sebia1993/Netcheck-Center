"""First-use journeys on the regular local UI with a synthetic transport."""
import json
import os
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest.mock import patch
from urllib.parse import urlsplit

from nc import secure
from nc.config import ConfigStore, FIXED
from nc.credentials import Credential, CredentialStore
from nc.demo import DemoWorld
from nc.engine import Engine
from nc.portable_config import PortableSettings
from nc.server import App, serve
from nc.store import Store
from tests.product_browser import BROWSER_SELECTED, launch_options
from tests.browser_telemetry import browser_telemetry

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(BROWSER_SELECTED, "Use actual browser")
class FirstRunBrowser(unittest.TestCase):
    def test_admin_before_inspection_is_neutral(self):
        from playwright.sync_api import expect
        page = self.page
        page.get_by_role("tab", name="포트·RADIUS").click()
        expect(page.locator("#adminList")).to_contain_text("아직 점검하지 않았습니다", timeout=2500)
        expect(page.locator("#adminList .ok")).to_have_count(0)
        expect(page.locator("#adminClearAll")).to_have_count(0)
        self.assert_no_check()

    def test_background_task_warns_about_session_account_without_new_login(self):
        import time
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        self.open_saved_settings()
        self.assertIsNotNone(self.engine.run_blocking())
        # Only the Windows task receipt is simulated. Use the real session-only credential.
        original = self.app.state
        def registered():
            data = original()
            data.update(windows=True, web_mode=True, keyring=True, background={"registered": True, "ok": True})
            data["config"]["schedule"].update(enabled=True, background=True)
            data["engine"]["next_run"] = time.time() + 1200
            return data

        self.enterContext(patch.object(self.app, "state", registered))
        page = self.page
        page.reload()
        expect(page.locator("#schedText")).to_contain_text("창 종료 후 계정 사용 불가 1대", timeout=3000)
        page.get_by_role("tab", name="설정").click()
        page.locator('[data-section="scheduleSettings"]').click()
        expect(page.locator("#bgNote")).to_contain_text("예약 등록됨")
        expect(page.locator("#bgNote")).to_contain_text("창 종료 후 계정 사용 불가 1대")
        acceptance_screen(page, "reliability-schedule.png")
        page.get_by_role("button", name="해당 장비 확인").click()
        expect(page.locator("#accountFilter")).to_have_value("background")
        expect(page.locator('tr[data-id="bb1"] [data-account-state]')).to_contain_text("공통 계정 · 이번 실행")
        messages = []
        def dismiss(dialog):
            messages.append(dialog.message)
            dialog.dismiss()
        page.once("dialog", dismiss)
        page.locator("#quitBtn").click()
        self.assertIn("창 종료 후 계정 사용 불가 1대", messages[0])
        self.assertEqual((self.checks, self.credential_actions, self.settings_writes), ([], [], []))

    def setUp(self):
        from playwright.sync_api import sync_playwright

        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {"NC_STATE_DIR": str(self.root / "profile")}))
        # Reproduce a fresh distribution, including its shipped configuration.
        folder = self.root / "config"
        folder.mkdir()
        shutil.copyfile(ROOT / "config/config.example.json", folder / "config.example.json")
        self.cfg = ConfigStore(folder / "config.json", backup=True)
        self.store = Store(self.root / "runs.db")
        self.addCleanup(self.store._db.close)
        self.driver = DemoWorld(speed=0)
        self.driver.devices_provider = lambda: self.cfg.get()["devices"]
        creds = CredentialStore(persistent=False)
        self.addCleanup(creds.clear, "shared")
        self.engine = Engine(self.cfg, self.store, creds, self.driver)
        self.engine.demo_quiet = True  # No desktop notifications or report side effects.
        self.engine.start_scheduler()
        self.addCleanup(self.engine.stop)
        self.app = App(self.engine, ROOT / "web")
        server = serve(self.app, "127.0.0.1", 0)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        self.page = browser.new_page()
        self.checks = []
        self.credential_actions = []
        self.settings_writes = []
        self.page.on("request", self.record_write)
        self.page.goto(f"http://127.0.0.1:{server.server_port}")

    def record_write(self, request):
        if request.method != "POST":
            return
        path = urlsplit(request.url).path
        if path == "/api/check":
            self.checks.append(request.post_data_json.get("selections"))
        elif path == "/api/credentials":
            self.credential_actions.append("clear" if request.post_data_json.get("clear") else "save")
        elif path == "/api/config":
            self.settings_writes.append(set(request.post_data_json.get("after", {})))

    def open_saved_settings(self):
        from playwright.sync_api import expect

        cfg = self.cfg.get()
        cfg["devices"] = [dict(id="bb1", name="합성 백본", role="BB", host="192.0.2.80")]
        self.cfg.save(cfg)
        self.engine.creds.set("shared", Credential("saved-operator", "synthetic-original"), False)
        self.page.reload()
        expect(self.page.locator('#tab-devices .row[data-dev="bb1"]')).to_be_visible()
        self.page.get_by_role("tab", name="설정").click()
        form = self.page.locator('.cred[data-profile="shared"]')
        expect(form.locator(".cred-head")).to_contain_text("saved-operator")
        return form

    def assert_no_check(self):
        self.assertFalse(self.cfg.get()["schedule"]["enabled"])
        self.assertIsNone(self.engine.status()["next_run"])
        self.assertEqual(self.checks, [])
        self.assertEqual(self.driver.index, 0)
        self.assertEqual(self.store.list_runs(), [])

    def test_excel_open_requires_auto_save_and_never_enables_it_on_load(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        cfg = self.cfg.get()
        cfg["report"].update(excel_auto=False, open_after=True)
        self.cfg.save(cfg)
        page = self.page
        page.set_viewport_size({"width": 390, "height": 844})
        auto, opening, save = (page.locator(s) for s in ("#rExcel", "#rOpenAfter", "#saveCfg"))
        for enable in (True, False):
            page.reload()
            page.get_by_role("tab", name="설정").click()
            page.locator('[data-section="reportSettings"]').click()
            expect(save).to_be_disabled()
            if enable:
                expect(auto).not_to_be_checked()
                expect(opening).to_be_disabled()
                expect(opening).not_to_be_checked()
                expect(page.locator("#reportSettings")).to_contain_text("상단 엑셀")
                acceptance_screen(page, "excel-manual-only.png")
                auto.check()
                expect(opening).to_be_enabled()
                expect(opening).not_to_be_checked()
                opening.check()
                expect(page.locator("#reportSettings")).to_contain_text("예약")
            else:
                expect(auto).to_be_checked()
                expect(opening).to_be_checked()
                auto.uncheck()
                expect(opening).to_be_disabled()
                expect(opening).not_to_be_checked()
            with page.expect_response(lambda r: r.url.endswith("/api/config") and r.request.method == "POST"):
                save.click()
            expect(save).to_be_disabled()
            report = self.cfg.get()["report"]
            self.assertEqual((report["excel_auto"], report["open_after"]), (enable, enable))
        page.reload()
        page.get_by_role("tab", name="설정").click()
        expect(opening).not_to_be_checked()
        expect(opening).to_be_disabled()
        self.assertEqual(self.settings_writes, [{"report"}, {"report"}])
        self.assert_no_check()

    def test_advanced_options_save_and_global_baseline_scope(self):
        from playwright.sync_api import expect

        self.store.save_baselines({"sample": {"vlan": 1}, "__cluster__": {"conn_type": {}}})
        page = self.page
        page.reload()
        page.locator('.tabs [data-tab="settings"]').click()
        advanced = page.locator("#advancedSettings")
        expect(page.locator("#resetAll")).to_be_hidden()
        expect(page.locator("#modelCommandOpen")).to_be_hidden()
        expect(page.locator("#portablePreviewExport")).to_contain_text("내보낼 내용 확인")
        page.locator('[data-section="scheduleSettings"]').click()
        expect(page.locator("#scheduleSettings h3")).to_be_focused()
        page.locator('[data-section="advancedSettings"]').click()
        expect(page.locator("#modelCommandOpen")).to_be_visible()
        page.locator("#resetAll").click()
        expect(page.locator(".choose-msg")).to_contain_text("장비 1대와 WLC 클러스터")
        expect(page.locator(".choose .primary")).to_have_text("취소")
        page.keyboard.press("Enter")
        expect(page.locator(".choose")).to_have_count(0)
        self.assertEqual(set(self.store.baselines()), {"sample", "__cluster__"})

        warn = page.locator("#t_cpu_warn")
        saved = warn.input_value()
        warn.fill(page.locator("#t_cpu_crit").input_value())
        advanced.locator("summary").first.click()
        page.locator('[data-section="accessSettings"]').click()
        expect(page.locator("#saveCfg")).to_be_in_viewport()
        page.locator("#saveCfg").click()
        expect(warn).to_be_visible()
        expect(warn).to_be_focused()
        self.assertEqual(self.settings_writes, [])
        warn.fill(saved)
        expect(page.locator("#saveCfg")).to_be_disabled()
        page.locator("#resetAll").click()
        page.locator(".choose").get_by_role("button", name="전체 비교 기준 초기화").click()
        expect(page.locator(".toast").filter(has_text="새 기준값").first).to_be_visible()
        self.assertEqual(self.store.baselines(), {})
        self.assert_no_check()

    def test_registration_and_separate_saves_wait_for_manual_check(self):
        from playwright.sync_api import expect

        page = self.page
        self.assertEqual(len(self.cfg.get()["devices"]), 0)
        self.assert_no_check()
        add = page.get_by_role("button", name="장비 추가", exact=True)
        expect(add).to_be_visible()
        expect(page.locator("#verdictState")).to_contain_text("등록 장비 0대")
        expect(page.locator("#topo")).to_be_hidden()
        expect(page.locator("#runBtn")).to_be_disabled()
        add.click()
        choices = page.locator("dialog#addDeviceDialog")
        expect(choices).to_be_visible()
        expect(choices.locator("#lookupDev")).to_be_hidden()
        expect(choices.locator("#bulkDev")).to_have_accessible_name("목록 붙여넣기")
        expect(choices.locator("#addManual")).to_have_accessible_name("직접 입력")
        choices.locator("#addManual").click()
        expect(choices).to_be_hidden()
        schedule = page.locator("#sEnabled")
        expect(schedule).not_to_be_checked()
        expect(schedule).to_be_disabled()
        expect(page.locator("#firstCheckHint")).to_be_visible()
        draft = page.locator('#devBody tr[data-id=""]:not(.fixed-row)')
        draft.locator("[data-f=role]").select_option("BB")
        draft.locator("[data-f=name]").fill("합성 백본")
        draft.locator("[data-f=host]").fill("192.0.2.80")
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨", timeout=10000)
        device, = self.cfg.get()["devices"]
        self.assertEqual(device["host"], "192.0.2.80")
        self.assertTrue(device["enabled"])
        expect(page.locator("#runLabel")).to_have_text("계정 입력하기")
        expect(page.locator("#verdictLine")).to_contain_text("계정 필요 1대")
        page.locator("#runBtn").click()
        expect(page.locator('.cred input[name="username"]')).to_be_focused()
        self.assert_no_check()

        form = page.locator('.cred[data-profile="shared"]')
        general = page.locator("#saveCfg")
        expect(general).to_have_text("변경사항 저장")
        expect(general).to_be_disabled()
        form.locator("[name=username]").fill("fixture-one")
        # Leaving an already saved host field must not start another debounce
        # window or block the operator's first manual inspection.
        self.assertIn("자동 저장됨", page.locator("#devAutoNote").inner_text())
        form.locator("[name=password]").fill("only-synthetic")
        expect(general).to_be_disabled()
        page.locator("#sSite").fill("합성 사업장")
        expect(general).to_be_enabled()
        general.click()
        expect(page.locator("#siteName")).to_have_text("합성 사업장")
        expect(general).to_be_disabled()
        self.assertEqual(self.settings_writes, [{"devices"}, {"site_name"}])
        self.assertIsNone(self.engine.creds.get())
        self.assertEqual(self.credential_actions, [])
        expect(form.locator("[name=username]")).to_have_value("fixture-one")
        expect(form.locator("[name=password]")).to_have_value("only-synthetic")
        self.assert_no_check()
        form.get_by_role("button", name="계정 저장").click()
        expect(form.locator(".cred-head")).to_contain_text("fixture-one")
        expect(form.locator("[name=password]")).to_have_value("")
        self.assertEqual(self.credential_actions, ["save"])
        self.assertEqual(self.engine.creds.get().username, "fixture-one")
        expect(page.locator("#runLabel")).to_have_text("1대 점검 시작")
        expect(page.locator("#credBanner")).to_be_hidden()
        expect(schedule).to_be_disabled()
        self.assert_no_check()

        page.get_by_role("tab", name="장비 현황").click()
        row = page.locator(f'#tab-devices .row[data-dev="{device["id"]}"]')
        expect(row).to_contain_text("합성 백본")
        expect(row.locator("[data-ready]")).to_have_text("점검 준비 완료")
        self.assert_no_check()
        with page.expect_response(lambda r: urlsplit(r.url).path == "/api/run", timeout=15000) as result:
            with page.expect_response(lambda r: urlsplit(r.url).path == "/api/check") as accepted:
                page.locator("#runBtn").click()
            self.assertEqual(accepted.value.status, 202)
        expect(row.locator(".badge")).to_be_visible()
        expect(row.locator(".badge")).not_to_have_text("대기")
        self.assertEqual(self.checks, [None])
        self.assertEqual(self.driver.index, 1)
        self.assertEqual(self.settings_writes, [{"devices"}, {"site_name"}])
        run, = self.store.list_runs()
        before = self.cfg.get()
        saved_run = self.store.get_run(run["id"])
        status, _ = self.app.handle_post("/api/import_backbone", {"text": "devices: []"})
        self.assertEqual(status, 404)
        self.assertEqual(self.cfg.get(), before)
        self.assertEqual(self.store.get_run(run["id"]), saved_run)
        self.assertEqual(run["trigger"], "manual")
        self.assertEqual(result.value.json()["id"], run["id"])
        self.assertTrue(self.store.get_run(run["id"])["devices"][device["id"]]["connected"])
        page.get_by_role("tab", name="설정").click()
        expect(schedule).to_be_enabled()
        expect(schedule).not_to_be_checked()
        expect(page.locator("#firstCheckHint")).to_be_hidden()
        self.assertFalse(self.cfg.get()["schedule"]["enabled"])

        # Use relative intervals so a clock boundary cannot trigger a second run.
        if page.locator("#sAlign").is_checked():
            with page.expect_response(lambda r: r.url.endswith("/api/config")) as alignment:
                page.locator("#sAlign").uncheck()
            self.assertEqual(alignment.value.status, 200)
            expect(page.locator("#toast")).to_contain_text("자동 점검을 껐습니다")
        for enabled in (True, False):
            with page.expect_response(lambda r: r.url.endswith("/api/config")) as change:
                schedule.set_checked(enabled)
            self.assertEqual(change.value.status, 200)
            self.assertEqual(self.cfg.get()["schedule"]["enabled"], enabled)
            expect(page.locator("#schedBox.on")).to_have_count(int(enabled))
        self.assertEqual(self.driver.index, 1)

    def test_initial_script_request_recovers_without_running_or_saving(self):
        from playwright.sync_api import expect

        page = self.page
        expect(page.locator("#verdictState")).to_contain_text("등록 장비 0대")
        failures = []
        def interrupt(route):
            failures.append(route.request.url)
            route.abort("connectionreset")

        # One missed UI download can recover. A persistent failure must be
        # visible and must not create a loop or submit an action on retry.
        page.route("**/static/app.js*", interrupt, times=1)
        page.reload()
        expect(page.locator("#verdictState")).to_contain_text("등록 장비 0대")
        page.get_by_role("tab", name="설정").click()
        expect(page.locator("#addDev")).to_have_text("장비 추가")
        page.route("**/static/app.js*", interrupt)
        page.reload()
        expect(page.locator("#reloadApp")).to_be_visible()
        expect(page.locator(".tabs")).to_have_attribute("inert", "")
        self.assertEqual(len(failures), 3)
        page.unroute("**/static/app.js*", interrupt)
        page.locator("#reloadApp").click()
        expect(page.locator("#verdictState")).to_contain_text("등록 장비 0대")
        expect(page.locator("#reloadApp")).to_be_hidden()
        self.assert_no_check()
        self.assertEqual(self.settings_writes, [])

    def open_lookup_without_account(self, option):
        from playwright.sync_api import expect

        inspect = self.enterContext(patch.object(
            self.app, "switch_inspector", side_effect=AssertionError("Unexpected device lookup")))
        page = self.page
        page.reload()
        page.get_by_role("tab", name="설정").click()
        page.locator("#addDev").click()
        page.locator("#lookupDev").click()
        choices = page.locator("#lookupMethods")
        for name in ("공통 계정 설정", "직접 입력", "목록 붙여넣기"):
            expect(choices.get_by_role("button", name=name, exact=True)).to_be_visible()
        choices.locator(option).click()
        return inspect

    def save_lookup_account(self, dialog):
        from playwright.sync_api import expect

        dialog.get_by_role("button", name="공통 계정 설정", exact=True).click()
        expect(dialog).to_be_hidden()
        form = self.page.locator('.cred[data-profile="shared"]')
        expect(form.locator("#user-shared")).to_be_focused()
        form.locator("#user-shared").fill("fixture")
        form.locator("#pass-shared").fill("only-synthetic")
        form.get_by_role("button", name="계정 저장").click()
        expect(dialog).to_be_visible()
        self.assertEqual(self.credential_actions, ["save"])
        self.assertEqual(self.cfg.get()["devices"], [])
        self.assert_no_check()

    def test_single_lookup_without_account_resumes_only_ip_without_connecting(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        inspect = self.open_lookup_without_account("#switchReviewOpen")
        page = self.page
        requests = []
        page.on("request", lambda req: requests.append(req.method)
                if urlsplit(req.url).path == "/api/switch-registration" else None)
        dialog = page.locator("#switchReviewDialog")
        field = dialog.get_by_label("관리 IP")
        expect(dialog.locator("#switchPort")).to_have_count(0)
        expect(dialog).to_contain_text("SSH 22")
        field.fill("192.0.2.101")
        page.wait_for_timeout(650)  # Cover the former automatic lookup delay.
        self.assertEqual(requests, [])
        acceptance_screen(page, "first-lookup-account.png")
        self.save_lookup_account(dialog)
        expect(field).to_have_value("192.0.2.101")
        expect(field).to_be_focused()
        expect(dialog.get_by_label("SSH 포트")).to_have_count(0)
        expect(dialog).to_contain_text("SSH 22")
        expect(dialog.locator("#switchPreview")).to_be_enabled()
        page.wait_for_timeout(650)
        self.assertEqual(requests, [])
        inspect.assert_not_called()

    def test_bulk_lookup_without_account_reports_zero_and_restores_ips_only(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        inspect = self.open_lookup_without_account("#bulkLookupOpen")
        page = self.page
        dialog = page.get_by_role("dialog", name="IP 여러 대 조회 및 등록", exact=True)
        ips = "192.0.2.101\n192.0.2.102"
        dialog.get_by_label("조회할 IP 목록").fill(ips)
        dialog.get_by_role("button", name="조회", exact=True).click()
        expect(dialog.get_by_role("status")).to_contain_text("성공 0대")
        expect(dialog.locator("tbody tr")).to_have_count(2)
        for ip in ips.splitlines():
            expect(dialog.locator("tbody tr", has_text=ip)).to_contain_text("공통")
        expect(dialog.get_by_role("button", name="선택 등록")).to_be_disabled()
        acceptance_screen(page, "first-bulk-lookup-account.png")
        self.save_lookup_account(dialog)
        expect(dialog.get_by_label("조회할 IP 목록")).to_have_value(ips)
        expect(dialog.locator("tbody tr")).to_have_count(0)
        expect(dialog.get_by_role("button", name="조회", exact=True)).to_be_enabled()
        expect(dialog.get_by_role("button", name="선택 등록")).to_be_disabled()
        inspect.assert_not_called()

    def test_cancel_add_and_toggle_a_just_saved_device_without_reopening_settings(self):
        from playwright.sync_api import expect

        # Advertise the lookup option without ever opening a transport.
        inspect = self.enterContext(patch.object(
            self.app, "switch_inspector", side_effect=AssertionError("Unexpected device lookup")))
        self.engine.creds.set("shared", Credential("fixture", "only-synthetic"), False)
        page = self.page
        add = page.locator("#addDev")
        choices = page.locator("dialog#addDeviceDialog")
        drafts = page.locator('#devBody tr[data-id=""]:not(.fixed-row)')
        with browser_telemetry(page, ("#addDev", "#devBody", "#verdictState")) as trace:
            expect(page.locator("#verdictState")).to_contain_text("등록 장비 0대")
            trace.checkpoint("before_reload")
            page.reload()
            trace.checkpoint("before_settings_click")
            tab = page.get_by_role("tab", name="설정")
            tab.click()
            expect(tab).to_have_attribute("aria-selected", "true")
            expect(add).to_have_text("장비 추가")
        expect(drafts).to_have_count(0)
        add.click()
        expect(choices).to_be_visible()
        for selector, label in (("#addManual", "직접 입력"), ("#bulkDev", "목록 붙여넣기"),
                                ("#addFixed", "현장별 기본 장비 양식"),
                                ("#lookupDev", "IP 조회 후 등록")):
            expect(choices.locator(selector)).to_be_visible()
            expect(choices.locator(selector)).to_have_accessible_name(label)
        choices.locator("#cancelAdd").click()
        expect(choices).to_be_hidden()
        expect(drafts).to_have_count(0)
        add.click()
        choices.locator("#lookupDev").click()
        expect(choices.locator("#switchReviewOpen")).to_have_accessible_name("한 대 조회")
        expect(choices.locator("#bulkLookupOpen")).to_have_accessible_name("여러 대 조회")
        choices.locator("#backToMethods").click()
        expect(choices.locator("#lookupDev")).to_be_focused()
        page.keyboard.press("Escape")
        expect(choices).to_be_hidden()
        add.click()
        choices.locator("#bulkDev").click()
        expect(page.locator("#bulkText")).to_be_focused()
        expect(drafts).to_have_count(0)
        self.assertEqual(self.settings_writes, [])
        self.assertEqual(self.cfg.get()["devices"], [])

        add.click()
        choices.locator("#addManual").click()
        expect(page.locator("#bulkBox")).to_be_hidden()
        expect(drafts).to_have_count(1)
        drafts.locator("[data-f=role]").select_option("BB")
        drafts.locator("[data-f=name]").fill("신규 백본")
        drafts.locator("[data-f=host]").fill("192.0.2.81")
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨", timeout=10000)
        device, = self.cfg.get()["devices"]
        self.assertEqual(device["host"], "192.0.2.81")
        registration = self.cfg.account_target_revision(device)
        switch = page.locator(f'#devBody tr[data-id="{device["id"]}"] input[data-f=enabled][role=switch]')
        expect(switch).to_be_checked()
        for enabled in (False, True):
            with page.expect_response("**/api/config") as change:
                switch.click()
            self.assertEqual(change.value.status, 200)
            submitted = change.value.request.post_data_json
            self.assertEqual(submitted["action"], "device_enabled")
            self.assertEqual(submitted["row"]["id"], device["id"])
            self.assertIs(submitted["enabled"], enabled)
            expect(switch).to_be_checked(checked=enabled)
            current, = self.cfg.get()["devices"]
            self.assertIs(current["enabled"], enabled)
            self.assertEqual(self.cfg.account_target_revision(current), registration)
        inspect.assert_not_called()
        self.assert_no_check()

    def test_schedule_keeps_last_edit_and_restores_saved_interval_on_failure(self):
        from playwright.sync_api import expect

        self.open_saved_settings()
        page = self.page
        interval = page.locator("#sInterval")
        page.locator("#sSite").fill("저장 전 제목")
        initial = interval.input_value()
        changed = next(x for x in ("30", "60") if x != initial)
        held, release = Event(), Event()
        original = self.app.handle_post

        def respond(path, body, *args, **kwargs):
            result = original(path, body, *args, **kwargs)
            if path == "/api/config" and not held.is_set():
                held.set()
                if not release.wait(20):
                    raise AssertionError("schedule response was not released")
            return result

        with patch.object(self.app, "handle_post", respond):
            try:
                interval.select_option(changed)
                self.assertTrue(held.wait(5))
                interval.select_option(initial)
            finally:
                release.set()
            expect(page.locator("#toast")).to_contain_text("자동 점검을 껐습니다")
            expect(interval).to_have_value(initial)
            self.assertEqual(self.settings_writes, [{"schedule"}, {"schedule"}])
            self.assertEqual(self.cfg.get()["schedule"]["interval_minutes"], int(initial))

        page.route("**/api/config", lambda route: route.fulfill(status=409, json={"error": "합성 저장 실패"}))
        interval.select_option(changed)
        expect(page.locator("#toast")).to_contain_text("합성 저장 실패")
        expect(interval).to_have_value(initial)
        expect(page.locator("#sSite")).to_have_value("저장 전 제목")
        expect(page.locator("#saveCfg")).to_be_enabled()
        self.assert_no_check()

    def test_account_device_and_schedule_writes_leave_manual_settings_unsaved(self):
        from playwright.sync_api import expect

        page = self.page
        form = self.open_saved_settings()
        initial = self.cfg.get()
        site, save = page.locator("#sSite"), page.locator("#saveCfg")
        site.fill("임시 제목")
        expect(save).to_be_enabled()
        site.fill(initial["site_name"])
        expect(save).to_be_disabled()

        # Automatic sections must not enable the manual save action.
        interval = 30 if initial["schedule"]["interval_minutes"] != 30 else 60
        with page.expect_response("**/api/config"):
            page.locator("#sInterval").select_option(str(interval))
        self.assertEqual(self.cfg.get()["schedule"]["interval_minutes"], interval)
        expect(save).to_be_disabled()
        name = page.locator('#devBody tr[data-id="bb1"] [data-f="name"]')
        name.fill("수정한 백본")
        expect(save).to_be_disabled()
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨", timeout=10000)
        self.assertEqual(self.cfg.get()["devices"][0]["name"], "수정한 백본")
        expect(save).to_be_disabled()
        self.assertEqual(self.settings_writes, [{"schedule"}, {"devices"}])

        def change_account_during_autosave(button, device_name):
            # A later device acknowledgment invalidates the credential refresh.
            # The account badge and editable ID must still match the committed account.
            held, release = Event(), Event()
            original = self.app.handle_get
            previous = self.engine.creds.status()

            def delayed_state(path, query):
                result = original(path, query)
                if path == "/api/state" and result[1]["credentials"] != previous and not held.is_set():
                    held.set()
                    if not release.wait(20):
                        raise AssertionError("credential state response was not released")
                return result

            with patch.object(self.app, "handle_get", delayed_state):
                try:
                    with page.expect_response("**/api/credentials") as response:
                        form.get_by_role("button", name=button).click()
                    self.assertTrue(held.wait(5))
                    name.fill(device_name)
                    expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨", timeout=10000)
                finally:
                    release.set()
                expect(form.get_by_role("button", name="계정 저장")).to_be_enabled()
            expect(form.locator("[name=password]")).to_have_value("")
            self.assertNotIn("synthetic-replacement", response.value.text())
            self.assertEqual(response.value.json()["credentials"], self.engine.creds.status())
            config = self.cfg.path.read_bytes()
            self.assertNotIn(b"synthetic-replacement", config)
            self.assertNotIn(b"new-operator", config)
            self.assertEqual(self.cfg.get()["devices"][0]["name"], device_name)

        site.fill("저장 전 사업장")
        days = str(initial["retention_days"] + 1)
        page.locator("#sRetention").fill(days)
        form.locator("[name=username]").fill("new-operator")
        form.locator("[name=password]").fill("synthetic-replacement")
        change_account_during_autosave("계정 저장", "계정 저장 중 수정")
        expect(form.locator(".cred-head")).to_contain_text("new-operator")
        expect(form.locator("[name=username]")).to_have_value("new-operator")
        self.assertEqual(self.credential_actions, ["save"])
        self.assertEqual(self.engine.creds.get().username, "new-operator")
        self.assertEqual(self.settings_writes, [{"schedule"}, {"devices"}, {"devices"}])
        self.assertEqual(self.cfg.get()["site_name"], initial["site_name"])
        self.assertEqual(self.cfg.get()["retention_days"], initial["retention_days"])
        expect(site).to_have_value("저장 전 사업장")
        expect(page.locator("#sRetention")).to_have_value(days)
        expect(save).to_be_enabled()
        change_account_during_autosave("계정 지우기", "계정 삭제 중 수정")
        expect(form.locator(".cred-head")).to_contain_text("미입력")
        expect(form.locator("[name=username]")).to_have_value("")
        expect(form.locator("[data-clear]")).to_have_count(0)
        self.assertIsNone(self.engine.creds.get())
        self.assertEqual(self.credential_actions, ["save", "clear"])
        self.assertEqual(self.settings_writes, [{"schedule"}, {"devices"}, {"devices"}, {"devices"}])
        expect(site).to_have_value("저장 전 사업장")
        expect(page.locator("#sRetention")).to_have_value(days)
        expect(save).to_be_enabled()
        save.click()
        expect(save).to_be_disabled()
        expect(page.locator("#siteName")).to_have_text("저장 전 사업장")
        self.assertEqual(self.cfg.get()["retention_days"], int(days))
        self.assertEqual(self.cfg.get()["schedule"]["interval_minutes"], interval)
        self.assertEqual(self.cfg.get()["devices"][0]["name"], "계정 삭제 중 수정")
        self.assertEqual(self.credential_actions, ["save", "clear"])
        self.assertEqual(self.settings_writes[-1], {"site_name", "retention_days"})
        self.assert_no_check()

    def test_manual_check_confirms_the_shared_account_only_for_unsaved_changes(self):
        from playwright.sync_api import expect

        form = self.open_saved_settings()
        page = self.page
        run = page.locator("#runBtn")
        prompt = page.get_by_role("dialog").filter(has_text="saved-operator")
        original_open = self.driver.open
        usernames = []

        def observe(device, creds, ssh):
            usernames.append(creds.username)
            return original_open(device, creds, ssh)

        self.enterContext(patch.object(self.driver, "open", observe))
        form.locator("#user-shared").fill("next-operator")
        form.locator("#pass-shared").fill("synthetic-draft")
        expect(form.locator("[data-account-draft]")).to_contain_text("saved-operator")
        run.click()
        expect(prompt).to_be_visible()
        prompt.get_by_text("취소", exact=True).click()
        self.assert_no_check()
        page.route("**/api/credentials", lambda route: route.fulfill(status=409, json={"error":"저장 실패"}))
        run.click()
        prompt.get_by_text("계정 저장 후 점검", exact=True).click()
        expect(page.locator("#toast")).to_have_text("저장 실패")
        self.assert_no_check()
        page.unroute("**/api/credentials")
        run.click()
        prompt.get_by_text("기존 계정으로 점검", exact=True).click()
        expect(run).to_be_enabled(timeout=15000)
        self.assertEqual(usernames, ["saved-operator"])
        self.assertEqual(self.engine.creds.get().username, "saved-operator")
        run.click()
        prompt.get_by_text("계정 저장 후 점검", exact=True).click()
        expect(run).to_be_enabled(timeout=15000)
        self.assertEqual(usernames, ["saved-operator", "next-operator"])
        self.assertEqual(self.engine.creds.get().username, "next-operator")
        self.assertEqual(self.checks, [None, None])
        expect(form.locator("[data-account-draft]")).to_be_hidden()

    def test_inspection_allows_account_typing_and_preserves_draft_after_result_navigation(self):
        from playwright.sync_api import expect

        page = self.page
        form = self.open_saved_settings()
        username, password = form.locator("[name=username]"), form.locator("[name=password]")
        save = form.get_by_role("button", name="계정 저장")
        clear = form.get_by_role("button", name="계정 지우기")
        general = page.locator("#saveCfg")
        initial = self.cfg.get()["site_name"]
        started, release = Event(), Event()
        original_open = self.driver.open

        def held_open(*args):
            started.set()
            if not release.wait(30):
                raise TimeoutError("Synthetic inspection was not released")
            return original_open(*args)

        with patch.object(self.driver, "open", held_open):
            try:
                page.locator("#runBtn").click()
                self.assertTrue(started.wait(5))
                expect(page.locator("#runLabel")).to_have_text("점검 중")
                expect(save).to_be_disabled()
                expect(clear).to_be_disabled()
                expect(username).to_be_editable()
                expect(password).to_be_editable()
                username.fill("next-operator")
                password.fill("synthetic-draft")
                password.press("Enter")
                expect(general).to_be_disabled()
                page.locator("#sSite").fill("점검 중 입력")
                expect(general).to_be_enabled()
                self.assertEqual(self.credential_actions, [])
                self.assertEqual(self.engine.creds.get().username, "saved-operator")
            finally:
                release.set()

        expect(page.locator('.tabs [data-tab="devices"]')).to_have_attribute(
            "aria-selected", "true", timeout=15000)
        expect(page.locator("#runBtn")).to_be_enabled(timeout=15000)
        self.assertEqual(self.checks, [None])
        self.assertTrue(self.store.get_run()["devices"]["bb1"]["connected"])
        page.get_by_role("tab", name="설정").click()
        expect(username).to_have_value("next-operator")
        expect(password).to_have_value("synthetic-draft")
        expect(page.locator("#sSite")).to_have_value("점검 중 입력")
        expect(save).to_be_enabled()
        expect(clear).to_be_enabled()
        expect(general).to_be_enabled()
        self.assertEqual(self.cfg.get()["site_name"], initial)
        self.assertEqual(self.settings_writes, [])
        self.assertEqual(self.credential_actions, [])
        save.click()
        expect(form.locator(".cred-head")).to_contain_text("next-operator")
        self.assertEqual(self.engine.creds.get().username, "next-operator")
        self.assertEqual(self.credential_actions, ["save"])
        expect(page.locator("#sSite")).to_have_value("점검 중 입력")
        general.click()
        expect(page.locator("#siteName")).to_have_text("점검 중 입력")
        self.assertEqual(self.driver.index, 1)
        self.assertEqual(self.credential_actions, ["save"])

    def test_optional_site_rows_and_import_do_not_activate_devices(self):
        from playwright.sync_api import expect

        page = self.page
        entry = page.get_by_role("button", name="설정 불러오기", exact=True)
        expect(entry).to_be_visible()
        entry.click()
        file_input = page.locator("#portableFile")
        expect(file_input).to_be_visible()
        expect(file_input).to_be_enabled()
        expect(file_input).to_have_attribute("accept", ".nccfg")
        expect(page.locator("#importOld, #importFile")).to_have_count(0)
        expect(page.locator('input[type=file][accept*="yaml" i], input[type=file][accept*="yml" i]')).to_have_count(0)
        expect(page.get_by_role("button", name="기존 백본 도구 설정 가져오기")).to_have_count(0)
        fixed = page.locator("#devBody tr[data-slot]:visible")
        expect(fixed).to_have_count(0)
        add = page.locator("#addDev")
        dialog = page.locator("#addDeviceDialog")
        close = page.get_by_role("button", name="양식 닫기", exact=True)
        expect(close).to_be_hidden()
        expect(page.get_by_role("button", name="현장별 기본 장비 양식")).to_have_count(0)
        add.click()
        dialog.get_by_role("button", name="현장별 기본 장비 양식", exact=True).press("Enter")
        expect(dialog).to_be_hidden()
        expect(fixed).to_have_count(len(FIXED))
        expect(fixed.first.locator("[data-f=host]")).to_be_focused()
        close.click()
        expect(close).to_be_hidden()
        expect(add).to_be_focused()
        expect(fixed).to_have_count(0)
        self.assertEqual(self.settings_writes, [])
        self.assertEqual(self.cfg.get()["devices"], [])

        source = ConfigStore(self.root / "sender/config.json")
        source.save({"devices": [{"id": "incoming", "role": "BB", "name": "이전 백본",
                                  "host": "192.0.2.90", "enabled": True}],
                     "schedule": {"enabled": True}})
        payload = PortableSettings(source).export()
        with page.expect_file_chooser() as picker:
            file_input.click()
        picker.value.set_files({"name": "first.nccfg", "mimeType": "application/json",
                                "buffer": json.dumps(payload).encode()})
        expect(page.locator("#portableInfo")).to_contain_text("변경 전 차이")
        expect(page.locator("#portableApply")).to_be_enabled()
        self.assertEqual(self.cfg.get()["devices"], [])
        # On non-Windows hosts only, stand in for the undo file protector.
        if not secure.dpapi_available():
            self.enterContext(patch.object(secure, "dpapi_available", return_value=True))
            self.enterContext(patch.object(secure, "protect_text", return_value="dpapi1:synthetic"))
        page.once("dialog", lambda d: d.accept())
        page.locator("#portableApply").click()
        imported = page.locator('#devBody tr[data-id="incoming"]')
        expect(imported.locator("[data-f=name]")).to_have_value("이전 백본")
        expect(imported.locator("input[data-f=enabled][role=switch]")).not_to_be_checked()
        device, = self.cfg.get()["devices"]
        self.assertTrue(device["driver_review_required"])
        self.assertFalse(device["enabled"])
        expect(page.locator("#runBtn")).to_be_disabled()
        self.assert_no_check()
