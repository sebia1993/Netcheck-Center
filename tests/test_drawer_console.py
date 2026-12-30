"""Local device actions and saved observations must never cross device boundaries."""
from pathlib import Path
from threading import Thread
from unittest import TestCase, skipUnless
from unittest.mock import patch
from urllib.parse import urlsplit

from nc.remote import RemoteAccess, make_remote_handler
from nc.server import App, _Server, serve
from tests import test_engine_execution_modes
from tests.product_browser import BROWSER_SELECTED, launch_options


class InspectionFixture(TestCase):
    def setUp(self):
        self.fixture = test_engine_execution_modes.EngineExecutionModeTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.engine = self.fixture.engine
        self.engine.demo_quiet = True
        self.addCleanup(self.engine.stop)
        self.app = App(self.engine, Path(__file__).resolve().parents[1] / "web")
        # Never allow a real TCP/SSH probe, even if a UI regression dispatches it.
        self.diagnose = self.enterContext(patch("nc.diagnose.diagnose", return_value={
            "ok": True, "summary": "합성 접속 성공", "steps": [], "log": "", "copy_text": "",
        }))

    def change_port(self):
        cfg = self.engine.cfg.get()
        cfg["devices"][0]["port"] = 2222
        self.assertEqual(self.engine.cfg.save(cfg)["devices"][0]["id"], "a")


class InspectionTargetTests(InspectionFixture):
    def test_rejects_different_or_malformed_target_before_transport(self):
        device = self.engine.cfg.get()["devices"][0]
        expected = {k: device[k] for k in ("host", "role", "platform", "protocol", "port", "device_type")}
        for path in ("/api/console", "/api/diagnose"):
            for stale in (None, {}, {**expected, "host": "192.0.2.99"}, {**expected, "port": 2222}):
                _, result = self.app.handle_post(path, {
                    "device": "a", "command": "display clock", "expected": stale,
                })
                self.assertIn("error", result)
        self.assertEqual(self.fixture.calls, [])
        self.diagnose.assert_not_called()

    def test_rechecks_registration_after_resolving_account(self):
        original = self.engine.resolve_device_account
        for path in ("/api/console", "/api/diagnose"):
            device = self.engine.cfg.get()["devices"][0]
            expected = {k: device[k] for k in ("host", "role", "platform", "protocol", "port", "device_type")}

            def replace_target(row):
                resolved = original(row)
                cfg = self.engine.cfg.get()
                cfg["devices"][0]["port"] += 1
                self.engine.cfg.save(cfg)
                return resolved

            with patch.object(self.engine, "resolve_device_account", side_effect=replace_target):
                _, result = self.app.handle_post(path, {
                    "device": "a", "command": "display clock", "expected": expected,
                })
            self.assertIn("error", result)
        self.assertEqual(self.fixture.calls, [])
        self.diagnose.assert_not_called()


@skipUnless(BROWSER_SELECTED, "Use actual browser")
class DrawerConsoleBrowser(InspectionFixture):
    def open_page(self, *, remote=False):
        from playwright.sync_api import sync_playwright
        if remote:
            access = RemoteAccess(self.app, self.fixture.root / "remote.json")
            access.set_password("synthetic-only")
            server = _Server(("127.0.0.1", 0), make_remote_handler(access))
        else:
            server = serve(self.app, "127.0.0.1", 0)
        Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        if not hasattr(self, "browser"):
            pw = self.enterContext(sync_playwright())
            self.browser = self.enterContext(pw.chromium.launch(**launch_options()))
        page = self.browser.new_page(viewport={"width": 390 if remote else 1024, "height": 790})
        page.goto(f"http://127.0.0.1:{server.server_port}")
        if remote:
            page.get_by_placeholder("비밀번호").fill("synthetic-only")
            page.get_by_role("button", name="로그인").click()
        return page

    def test_first_check_optional_keyboard_focus_and_draft_survives_auto_refresh(self):
        from playwright.sync_api import expect
        page = self.open_page()
        row = page.locator('#tab-devices .row[data-dev="a"]')
        row.focus()
        row.press("Enter")
        expect(page.locator(".drawer-head [data-close]")).to_be_focused()
        live = page.locator('[data-dtab="console"]')
        expect(live).to_be_visible()
        live.press("Enter")
        cmd = page.locator("#cCmd")
        expect(cmd).to_be_focused()
        expect(page.locator("#cDev")).to_have_count(0)
        cmd.fill("display clock")
        self.assertIsNotNone(self.engine.run_blocking("auto"))
        with page.expect_response(lambda r: urlsplit(r.url).path == "/api/run"):
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator("#drawerSub")).to_contain_text("점검")
        expect(cmd).to_have_value("display clock")
        expect(cmd).to_be_focused()
        self.fixture.calls.clear()
        with page.expect_response("**/api/console") as request:
            cmd.press("Enter")
        self.assertEqual(request.value.status, 200)
        self.assertEqual(request.value.request.post_data_json["expected"]["host"], "192.0.2.1")
        expect(page.locator("#cOut")).to_contain_text("12:01:00")
        self.assertEqual(self.fixture.calls, [("a", "display clock")])
        page.keyboard.press("Escape")
        expect(row).to_be_focused()

    def test_issue_opens_matching_query_without_sending_or_overwriting_a_draft(self):
        from playwright.sync_api import expect
        self.engine.run_blocking("manual")
        self.fixture.typed_outputs["display interface brief"] = "Ten-GigabitEthernet1/0/2 DOWN"
        self.engine.run_blocking("manual")
        self.fixture.calls.clear()
        page = self.open_page()
        page.locator('#tab-devices .row[data-dev="a"]').click()
        expect(page.locator("#drawerTopology")).to_be_hidden()
        page.locator("#drawerManage summary").click()
        expect(page.locator("#drawerTopology")).to_be_visible()
        page.locator("#drawerManage summary").click()
        row = page.locator(".chk").filter(has=page.locator('[data-raw="interface"]'))
        action = row.get_by_role("button", name="직접 확인")
        expect(row.get_by_role("button", name="저장된 원본")).to_be_visible()
        expect(page.locator(".chk").filter(has=page.locator(".ic.ok")).locator("[data-check-live]")).to_have_count(0)
        action.press("Enter")
        command = page.locator("#cCmd")
        expect(command).to_be_focused()
        expect(command).to_have_value("display interface brief")
        command.fill("display clock")
        page.locator("#detail-checks").click()
        action.click()
        expect(command).to_have_value("display clock")
        expect(page.locator("#cSuggested")).to_contain_text("display interface brief")
        page.locator("#cSuggested").click()
        expect(command).to_have_value("display interface brief")
        self.assertFalse(self.fixture.calls)
        with page.expect_response("**/api/console"):
            page.locator("#cRun").click()
        self.assertEqual(self.fixture.calls, [("a", "display interface brief")])

    def test_device_management_reopens_collapsed_topology_at_selected_device(self):
        from playwright.sync_api import expect
        self.engine.run_blocking("manual")
        self.fixture.calls.clear()
        page = self.open_page()
        page.locator("#foldTopo").click()
        expect(page.locator("#topo")).to_be_hidden()
        page.locator('#tab-devices .row[data-dev="a"]').click()
        page.locator("#drawerManage summary").click()
        page.locator("#drawerTopology").click()
        expect(page.locator("#topo")).to_be_visible()
        expect(page.locator('#topo [data-membership="a"]')).to_be_focused()
        self.assertFalse(self.fixture.calls)

    def test_delayed_answer_does_not_replace_second_device_and_read_only_rules_remain(self):
        from playwright.sync_api import expect
        page = self.open_page()
        page.locator('#tab-devices .row[data-dev="a"]').click()
        live = page.locator('[data-dtab="console"]')
        expect(live).to_be_visible()
        live.click()
        pending = []
        page.route("**/api/console", lambda route: pending.append((route, route.fetch())), times=1)
        page.locator('#cChips [data-cmd="display interface brief"]').click()
        expect(page.locator("#cRun")).to_be_disabled()
        page.keyboard.press("Escape")
        page.locator('#tab-devices .row[data-dev="b"]').click()
        live.click()
        cmd = page.locator("#cCmd")
        cmd.fill("display clock")
        cmd.press("Enter")
        expect(page.locator("#cOut")).to_contain_text("12:01:00")
        route, response = pending[0]
        with page.expect_response("**/api/console"):
            route.fulfill(response=response)
        expect(page.locator("#cOut")).to_contain_text("12:01:00")
        expect(cmd).to_have_value("display clock")
        cmd.fill("configure terminal")
        cmd.press("Enter")
        expect(page.locator("#cOut")).to_contain_text("조회 명령")
        expect(page.locator("#cCopy")).to_be_disabled()
        self.assertEqual(self.fixture.calls, [("a", "display interface brief"), ("b", "display clock")])
        self.assertEqual(self.engine.store.list_runs(), [])

    def test_saved_raw_and_diagnostic_are_distinct_and_stale_registration_blocks_live(self):
        from playwright.sync_api import expect
        self.engine.run_blocking("manual")
        self.fixture.calls.clear()
        page = self.open_page()
        page.locator('#tab-devices .row[data-dev="a"]').click()
        raw = page.locator('[data-dtab="raw"]')
        expect(raw).to_contain_text("저장")
        raw.click()
        expect(page.locator("#rawPre")).to_contain_text("HPE Comware")
        self.assertFalse(self.fixture.calls)
        page.locator('[data-dtab="diag"]').click()
        page.locator("#diagRun").click()
        expect(page.locator("#drawerContent")).to_contain_text("합성 접속 성공")
        self.assertEqual(self.diagnose.call_args.args[0]["id"], "a")
        self.change_port()
        with page.expect_response("**/api/state"):
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator('[data-dtab="console"]')).to_be_hidden()
        expect(page.locator("#diagRun")).to_be_hidden()
        self.assertFalse(self.fixture.calls)
        self.diagnose.assert_called_once()

    def test_history_and_authenticated_remote_offer_only_saved_evidence(self):
        from playwright.sync_api import expect
        old = self.engine.run_blocking("manual")
        self.engine.run_blocking("auto")
        self.fixture.calls.clear()
        for remote in (False, True):
            page = self.open_page(remote=remote)
            if not remote:
                page.locator('[data-tab="history"]').click()
                page.locator(f'.cell[data-run="{old}"]').first.click()
                expect(page.locator("#historyBanner")).to_be_visible()
                page.locator('[data-tab="devices"]').click()
            page.locator('#tab-devices .row[data-dev="a"]').click()
            expect(page.locator('[data-dtab="console"]')).to_be_hidden()
            expect(page.locator('[data-dtab="diag"]')).to_be_hidden()
            expect(page.locator("#drawerManage")).to_be_hidden()
            expect(page.locator("#drawerLiveNotice")).to_contain_text("점검 PC" if remote else "최신 결과")
            expect(page.locator("[data-check-live]")).to_have_count(0)
            page.locator('[data-dtab="raw"]').click()
            expect(page.locator("#rawPre")).to_contain_text("HPE Comware")
            self.assertFalse(self.fixture.calls)
            self.diagnose.assert_not_called()

    def test_latest_snapshot_keeps_saved_raw_after_target_change(self):
        from playwright.sync_api import expect

        self.engine.run_blocking("manual")
        self.fixture.calls.clear()
        self.change_port()
        cfg = self.engine.cfg.get()
        cfg["devices"][1]["enabled"] = False
        cfg["devices"].pop()
        self.engine.cfg.save(cfg)
        page = self.open_page()
        expect(page.locator("#deviceList .row[data-dev]")).to_have_count(3)
        summary = page.locator("#nextRoster summary")
        expect(summary).to_contain_text("다음 점검 1대")
        expect(summary).to_contain_text("제외 1대")
        summary.click()
        expect(page.locator("#nextRoster")).to_contain_text("점검 대상 제외")
        for device_id in ("a", "b", "c"):
            row = page.locator(f'#deviceList .row[data-dev="{device_id}"]')
            row.click()
            expect(page.locator("#drawerLiveNotice")).to_contain_text("점검 당시")
            expect(page.locator("#detail-console")).to_be_hidden()
            expect(page.locator("#detail-diag")).to_be_hidden()
            expect(page.locator("#drawerManage")).to_be_hidden()
            page.locator("#detail-raw").click()
            expect(page.locator("#rawPre")).to_contain_text("HPE Comware")
            page.keyboard.press("Escape")
        self.assertFalse(self.fixture.calls)
        self.diagnose.assert_not_called()
