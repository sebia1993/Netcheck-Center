import unittest
from pathlib import Path
from threading import Thread
from unittest.mock import Mock
from tests.product_browser import BROWSER_SELECTED,launch_options
from tests import test_device_account_commit
from nc.server import App,serve
from nc.switch_identity import SwitchIdentity


def open_ip_lookup(page, *, multiple=False):
    from playwright.sync_api import expect
    opener = page.locator("#addDev")
    expect(opener).to_have_accessible_name("장비 추가")
    opener.click()
    chooser = page.locator("dialog#addDeviceDialog")
    expect(chooser).to_be_visible()
    lookup = chooser.locator("#lookupDev")
    expect(lookup).to_have_accessible_name("IP 조회 후 등록")
    lookup.click()
    option = chooser.locator("#bulkLookupOpen" if multiple else "#switchReviewOpen")
    expect(option).to_have_accessible_name("여러 대 조회" if multiple else "한 대 조회")
    option.click()
    expect(chooser).to_be_hidden()
    title = "IP 여러 대 조회 및 등록" if multiple else "IP로 장비 등록"
    dialog = page.get_by_role("dialog", name=title, exact=True)
    expect(dialog).to_be_visible()
    return dialog


@unittest.skipUnless(BROWSER_SELECTED,"Actual browser required")
class BulkSwitchBrowser(unittest.TestCase):
    def test_mixed_results_only_selected_verified_reregistration(self):
        from playwright.sync_api import sync_playwright,expect
        f=test_device_account_commit.AccountCommit();f.setUp();self.addCleanup(f.doCleanups)
        app=App(f.engine,Path(__file__).resolve().parents[1]/"web")
        calls=[]
        def observe(endpoint,account,_):
            calls.append(endpoint.host)
            return {"192.0.2.198":"auth_rejected","192.0.2.199":"timeout"}.get(endpoint.host,
                SwitchIdentity("comware","lab-"+endpoint.host.rsplit(".",1)[1],"HPE FF 5940",None,"7.1","verified"))
        app.switch_inspector=observe
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={"width":900,"height":800})
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            dlg=open_ip_lookup(page,multiple=True)
            dlg.get_by_label("조회할 IP 목록").fill("192.0.2.101\n192.0.2.102\n192.0.2.101\n192.0.2.198\n192.0.2.199\ninvalid")
            dlg.get_by_role("button",name="조회",exact=True).click()
            expect(dlg.get_by_role("status")).to_contain_text("조회 완료")
            expect(dlg.get_by_text("입력 내 중복")).to_be_visible()
            expect(dlg.get_by_text("공통 계정 인증이 거부",exact=False)).to_be_visible()
            expect(dlg.get_by_text("응답 시간이 초과",exact=False)).to_be_visible()
            register = dlg.get_by_role("button", name="선택 등록")
            expect(register).to_have_text("선택 등록 (2대)")
            second = dlg.get_by_role("checkbox", name="192.0.2.102 선택")
            second.uncheck()
            expect(register).to_have_text("선택 등록 (1대)")
            page.once("dialog",lambda d:d.accept())
            register.click()
            expect(dlg.get_by_role("status")).to_contain_text("1대 등록 완료")
            expect(second).not_to_be_checked()
            expect(second).to_be_enabled()
            expect(register).to_have_text("선택 등록 (0대)")
            expect(register).to_be_disabled()
            second.check()
            expect(register).to_be_enabled()
            second.uncheck()
            expect(register).to_be_disabled()
            self.assertEqual(calls,["192.0.2.101","192.0.2.102","192.0.2.198","192.0.2.199","192.0.2.101"])
            registrations={x["host"] for x in f.engine.cfg.get()["devices"]}
            self.assertIn("192.0.2.101",registrations)
            self.assertNotIn("192.0.2.102",registrations)
            dlg.get_by_role("button",name="닫기",exact=True).click()
            expect(dlg).to_be_hidden()
            expect(page.locator("#addDev")).to_be_focused()

    def _open_lookup(self, browser, observe, *, multiple):
        fixture = test_device_account_commit.AccountCommit()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        app = App(fixture.engine, Path(__file__).resolve().parents[1] / "web")
        app.switch_inspector = observe
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        page = browser.new_page()
        page.goto(f"http://127.0.0.1:{server.server_port}")
        page.get_by_role("tab", name="설정").click()
        return fixture, page, open_ip_lookup(page, multiple=multiple)

    def test_bulk_selection_survives_late_results_and_recheck(self):
        from playwright.sync_api import sync_playwright, expect
        from threading import Event
        release, recheck = Event(), Event()
        calls = []

        def observe(endpoint, account, _):
            calls.append(endpoint.host)
            if endpoint.host.endswith(".102"):
                (release if len(calls) == 2 else recheck).wait(15)
            name = "changed" if len(calls) > 2 else "lab"
            return SwitchIdentity("comware", name, "HPE FF 5940", None, "7.1", "verified")

        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            fixture, page, dlg = self._open_lookup(browser, observe, multiple=True)
            dlg.get_by_label("조회할 IP 목록").fill("192.0.2.101\n192.0.2.102")
            dlg.get_by_role("button", name="조회", exact=True).click()
            register = dlg.get_by_role("button", name="선택 등록")
            first = dlg.get_by_role("checkbox", name="192.0.2.101 선택")
            second = dlg.get_by_role("checkbox", name="192.0.2.102 선택")
            try:
                expect(dlg.get_by_role("status")).to_contain_text("192.0.2.102 조회 중")
                expect(register).to_be_disabled()
                first.uncheck()
                release.set()
                expect(dlg.get_by_role("status")).to_contain_text("조회 완료")
                expect(first).not_to_be_checked()
                expect(second).to_be_checked()
                expect(register).to_have_text("선택 등록 (1대)")
                page.once("dialog", lambda dialog: dialog.accept())
                register.click()
                expect(register).to_be_disabled()
                expect(first).to_be_disabled()
                expect(second).to_be_disabled()
                recheck.set()
                expect(dlg.get_by_role("status")).to_contain_text("0대 등록 완료")
                expect(dlg.get_by_text("장비 정보 변경", exact=False)).to_be_visible()
                expect(first).not_to_be_checked()
                expect(first).to_be_enabled()
                expect(second).to_be_disabled()
                expect(register).to_be_disabled()
                self.assertEqual(calls, ["192.0.2.101", "192.0.2.102", "192.0.2.102"])
                self.assertFalse(set(calls).intersection(d["host"] for d in fixture.engine.cfg.get()["devices"]))
            finally:
                release.set()
                recheck.set()

    def test_bulk_lookup_limit_counts_nonempty_lines_before_requests(self):
        from playwright.sync_api import sync_playwright, expect
        calls = []

        def observe(endpoint, account, _):
            calls.append(endpoint.host)
            return SwitchIdentity("comware", "lab", "HPE FF 5940", None, "7.1", "verified")

        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            _, page, dlg = self._open_lookup(browser, observe, multiple=True)
            requests = []
            page.on("request", lambda req: requests.append(req) if req.url.endswith("/api/switch-registration") else None)
            field = dlg.get_by_label("조회할 IP 목록")
            lookup = dlg.get_by_role("button", name="조회", exact=True)
            note = dlg.get_by_role("status")
            # Duplicates count against the input limit, but only the first IP is queried.
            field.fill("192.0.2.101\n \n" * 101)
            lookup.click()
            expect(note).to_contain_text("101줄")
            expect(note).to_contain_text("100줄")
            expect(dlg.get_by_role("button", name="선택 등록")).to_be_disabled()
            expect(dlg.locator("tbody tr")).to_have_count(0)
            self.assertEqual(requests, [])
            field.fill("192.0.2.101\n \n" * 100)
            lookup.click()
            expect(note).to_contain_text("조회 완료")
            expect(dlg.locator("tbody tr")).to_have_count(100)
            expect(dlg.get_by_role("button", name="선택 등록")).to_have_text("선택 등록 (1대)")
            self.assertEqual(calls, ["192.0.2.101"])

    def test_late_bulk_result_is_ignored_after_input_change(self):
        from playwright.sync_api import sync_playwright,expect
        from threading import Event
        f=test_device_account_commit.AccountCommit(); f.setUp();self.addCleanup(f.doCleanups)
        app=App(f.engine,Path(__file__).resolve().parents[1]/"web")
        started,release=Event(),Event()
        def observe(endpoint,account,_):
            started.set();release.wait(10)
            return SwitchIdentity("comware","stale","HPE FF 5940",None,"7.1","verified")
        app.switch_inspector=observe
        server=serve(app,"127.0.0.1",0);self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        self.addCleanup(release.set)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page()
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            opener=page.locator("#addDev")
            opener.press("Enter")
            chooser=page.locator("dialog#addDeviceDialog")
            expect(chooser).to_be_visible()
            chooser.locator("#lookupDev").press("Space")
            expect(chooser.locator("#switchReviewOpen")).to_be_focused()
            expect(chooser.locator("#bulkLookupOpen")).to_be_visible()
            chooser.get_by_role("button",name="이전",exact=True).press("Enter")
            expect(chooser.locator("#lookupDev")).to_be_focused()
            expect(chooser.locator("#bulkLookupOpen")).to_be_hidden()
            chooser.get_by_role("button",name="취소",exact=True).click()
            expect(chooser).to_be_hidden()
            expect(opener).to_be_focused()
            self.assertFalse(started.is_set())
            dlg=open_ip_lookup(page,multiple=True)
            field=dlg.get_by_label("조회할 IP 목록")
            field.fill("192.0.2.101")
            dlg.get_by_role("button",name="조회",exact=True).click()
            self.assertTrue(started.wait(3))
            field.fill("192.0.2.102")
            release.set()
            expect(dlg.get_by_role("button",name="조회",exact=True)).to_be_enabled()
            expect(dlg.get_by_role("button",name="선택 등록")).to_be_disabled()
            expect(dlg.locator("tbody tr")).to_have_count(0)
            self.assertFalse(any(d["host"] in ("192.0.2.101","192.0.2.102") for d in f.engine.cfg.get()["devices"]))
            page.keyboard.press("Escape")
            expect(dlg).to_be_hidden()
            expect(opener).to_be_focused()

    def test_single_lookup_only_on_explicit_enter_or_button(self):
        from playwright.sync_api import sync_playwright, expect

        observe = Mock(return_value=SwitchIdentity("comware", "lab", "HPE FF 5940", None, "7.1", "verified"))
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            fixture, page, dlg = self._open_lookup(browser, observe, multiple=False)
            original = fixture.engine.cfg.get()["devices"]
            previews = []

            def record(request):
                if request.url.endswith("/api/switch-registration") and request.method == "POST":
                    body = request.post_data_json
                    if body["action"] == "preview":
                        previews.append((body["host"], int(body["port"])))

            page.on("request", record)
            field = dlg.get_by_label("관리 IP")
            button = dlg.get_by_role("button", name="조회", exact=True)
            for i, host in enumerate(("192.0.2.101", "192.0.2.102")):
                field.fill(host)
                field.press("Tab")
                page.wait_for_timeout(650)  # Longer than the old 450 ms debounce.
                self.assertEqual(len(previews), i)
                self.assertEqual(observe.call_count, i)
                if i == 0:
                    field.press("Enter")
                else:
                    button.click()
                expect(dlg.locator("#switchConfirmForm")).to_be_visible()
                self.assertEqual(previews[i:], [(host, 22)])
                self.assertEqual(observe.call_count, i + 1)
                endpoint = observe.call_args.args[0]
                self.assertEqual((endpoint.host, endpoint.port), (host, 22))
                if i == 0:
                    dlg.get_by_role("button", name="IP 다시 입력", exact=True).click()
                    expect(field).to_be_focused()
            dlg.get_by_role("button", name="취소", exact=True).click()
            expect(dlg).to_be_hidden()
            self.assertEqual(fixture.engine.cfg.get()["devices"], original)

    def test_single_explicit_lookup_late_reply_never_reuses_old_ip(self):
        from playwright.sync_api import sync_playwright, expect
        from threading import Event

        started, release = Event(), Event()
        calls = []

        def observe(endpoint, account, _):
            calls.append(endpoint.host)
            started.set()
            release.wait(10)
            return SwitchIdentity("comware", "stale", "HPE FF 5940", None, "7.1", "verified")

        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            fixture, page, dlg = self._open_lookup(browser, observe, multiple=False)
            field = dlg.get_by_label("관리 IP")
            try:
                field.fill("192.0.2.101")
                field.press("Enter")
                self.assertTrue(started.wait(5))
                field.fill("192.0.2.102")
            finally:
                release.set()
            expect(dlg.get_by_role("status")).to_contain_text("입력이 변경되었습니다")
            page.wait_for_timeout(650)
            expect(field).to_have_value("192.0.2.102")
            expect(dlg.locator("#switchConfirmForm")).to_be_hidden()
            self.assertEqual(calls, ["192.0.2.101"])
            self.assertFalse(any(d["host"] in ("192.0.2.101", "192.0.2.102")
                                 for d in fixture.engine.cfg.get()["devices"]))

    def test_controller_role_preview_and_local_model_recommendation(self):
        from playwright.sync_api import sync_playwright,expect
        f=test_device_account_commit.AccountCommit();f.setUp();self.addCleanup(f.doCleanups)
        f.engine.cfg.register_model("ARUBA","7240XM","WLC","aos8")
        app=App(f.engine,Path(__file__).resolve().parents[1]/"web")
        calls=[]
        def observe(endpoint,account,_):
            calls.append(endpoint.host)
            return SwitchIdentity("aos8","LAB-WLC","7240XM","7240XM","8.10.0.7","verified","WLC")
        app.switch_inspector=observe
        server=serve(app,"127.0.0.1",0);self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={"width":1200,"height":850})
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            dlg=open_ip_lookup(page)
            dlg.get_by_label("관리 IP").fill("192.0.2.104")
            dlg.get_by_role("button",name="조회",exact=True).click()
            expect(dlg.locator("#switchDetected")).to_contain_text("7240XM · WLC · aos8 · 8.10.0.7")
            expect(dlg.locator("#switchRecommended")).to_contain_text("추천만")
            self.assertEqual(calls,["192.0.2.104"])
            self.assertFalse(any(d["host"]=="192.0.2.104" for d in f.engine.cfg.get()["devices"]))
            dlg.get_by_label("표시 호스트명").fill("Friendly")
            from os import environ
            if folder:=environ.get("NC_ACCEPTANCE_SCREENSHOTS"):
                page.screenshot(path=str(Path(folder)/"03-controller-preview.png"))
            dlg.get_by_role("button",name="이 장비 등록").click()
            expect(dlg).not_to_be_visible()
            expect(page.locator("#addDev")).to_be_focused()
            d=next(d for d in f.engine.cfg.get()["devices"] if d["host"]=="192.0.2.104")
            self.assertEqual((d["role"],d["name"],d["detected_hostname"]),("WLC","Friendly","LAB-WLC"))
            self.assertEqual(calls,["192.0.2.104"])
