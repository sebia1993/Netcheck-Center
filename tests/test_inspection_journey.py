"""Actual UI, SQLite, and workbooks with an in-process synthetic device driver."""
from io import BytesIO
from pathlib import Path
import re
from threading import Thread
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from openpyxl import load_workbook

from nc.remote import RemoteAccess, make_remote_handler
from nc.server import App, _Server, serve
from tests import test_engine_execution_modes
from tests.product_browser import BROWSER_SELECTED, launch_options


@unittest.skipUnless(BROWSER_SELECTED, "Select Edge or a Chromium executable")
class InspectionJourney(unittest.TestCase):
    def setUp(self):
        self.fixture = test_engine_execution_modes.EngineExecutionModeTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.engine = self.fixture.engine
        self.app = App(self.engine, Path(__file__).resolve().parents[1] / "web")
        config = self.engine.cfg.get()
        config["report"].update(folder=str(self.fixture.root / "exports"),
                                excel_auto=False, notify=False, open_after=False)
        self.engine.cfg.save(config)
        self.addCleanup(self.engine.stop)

    def _origin(self, remote):
        if remote:
            access = RemoteAccess(self.app, self.fixture.root / "remote.json")
            access.set_password("synthetic-only")
            server = _Server(("127.0.0.1", 0), make_remote_handler(access))
        else:
            server = serve(self.app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def _mark(self, label):
        self.fixture.typed_outputs["display interface brief"] = "Ten-GigabitEthernet1/0/2 UP\n" + label

    def _verify_report(self, page, remote, run, label):
        from playwright.sync_api import expect
        # Both selected runs predate the final automatic check.
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(run["started"]))
        button = page.locator("header #excelBtn")
        expect(page.locator("[data-excel]")).to_have_count(0)
        expect(page.get_by_role("button", name=re.compile(r"엑셀 (열기|다운로드)"))).to_have_count(1)
        expect(button).to_be_visible()
        expect(button).to_be_enabled()
        expect(button).to_have_text(f"{stamp} 엑셀 {'다운로드' if remote else '열기'}")
        expect(button).to_have_attribute("title", re.compile(rf"점검 #{run['id']} 엑셀"))
        expect(page.locator("#verdictMeta")).to_contain_text(stamp)
        data = self._export_xlsx(page, remote, run["id"])
        workbook = load_workbook(BytesIO(data), read_only=True)
        try:
            self.assertIn(f"회차 #{run['id']} ", workbook["요약"]["A2"].value)
            outputs = [r[4] for r in workbook["원본 출력"].values if r[2] == "display interface brief"]
            self.assertEqual(len(outputs), len(run["devices"]))
            self.assertTrue(all(label in output for output in outputs), outputs)
        finally:
            workbook.close()

    def _export_xlsx(self, page, remote, run_id):
        button = page.locator("header #excelBtn")
        if remote:
            with page.expect_download() as download:
                button.click()
            target = urlsplit(download.value.url)
            self.assertEqual(target.path, "/report.xlsx")
            self.assertEqual(parse_qs(target.query).get("id"), [str(run_id)])
            data = download.value.path().read_bytes()
        else:
            # Suppress only the OS file association. The actual server saves the workbook.
            with patch("nc.server._open_path") as opened, page.expect_response(
                lambda r: r.url.endswith("/api/excel_open")
            ) as response:
                button.click()
            self.assertEqual(response.value.status, 200)
            self.assertEqual(response.value.request.post_data_json["id"], run_id)
            path = Path(response.value.json()["path"])
            opened.assert_called_once_with(path)
            self.assertTrue(path.is_relative_to(self.fixture.root))
            data = path.read_bytes()
        return data

    def _journey(self, remote):
        from playwright.sync_api import expect, sync_playwright
        self._mark("historical-A")
        first = self.engine.run_blocking("manual", now=time.time() - 600)
        self._mark("prior-latest")
        previous = self.engine.run_blocking("auto", now=time.time() - 300)
        self.assertGreater(previous, first)
        historical = self.engine.store.get_run(first)
        self._mark("requested-B")
        self.fixture.calls.clear()
        observed = {}

        def later_automatic_run(route):
            # Delay only the request, never manufacture or change the response.
            # The server must still associate the caller's request with B, not C.
            deadline = time.monotonic() + 10
            while self.engine.status()["running"] and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertFalse(self.engine.status()["running"])
            observed["manual"] = self.engine.store.get_run()
            self.assertNotIn(("a", "display ospf peer"), self.fixture.calls)
            self._mark("automatic-C")
            observed["automatic"] = self.engine.run_blocking("auto", now=time.time() + 120)
            route.continue_()

        origin = self._origin(remote)
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page()
            page.goto(origin)
            if remote:
                page.get_by_placeholder("비밀번호").fill("synthetic-only")
                page.get_by_role("button", name="로그인").click()
            history = page.locator('[data-tab="history"]')
            expect(page.locator("#excelLabel")).to_have_text(re.compile(r"^\d\d:\d\d 엑셀 (열기|다운로드)$"))
            history.click()
            old = page.locator(f'#tab-history .cell[data-run="{first}"]').first
            expect(page.locator(".history-key")).to_contain_text("! 주의")
            expect(page.locator(".heat h2")).to_have_text("최근 48시간 · 최대 48회")
            expect(page.locator(".events h3")).to_contain_text("전체 회차")
            expect(old).to_have_accessible_name(re.compile(f"회차 #{first} ·"))
            old.click()
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{first} ·")
            expect(page.locator(".report-run")).to_contain_text("과거 결과")
            expect(old).to_have_attribute("aria-pressed", "true")
            expect(page.locator("#historyBanner")).to_be_visible()
            expect(page.locator("#verdictMeta")).to_contain_text(
                time.strftime("%H:%M", time.localtime(historical["started"])))
            state = re.compile(r"/api/state\?request_id=")
            page.route(state, later_automatic_run, times=1)
            with page.expect_response(state) as status, page.expect_response(
                lambda r: r.url.endswith("/api/check")
            ) as start:
                page.locator("#runBtn").click()
            self.assertEqual(start.value.status, 202)
            self.assertTrue(start.value.json()["started"])
            manual = observed["manual"]
            self.assertEqual(manual["trigger"], "manual")
            self.assertGreater(manual["id"], previous)
            self.assertGreater(observed["automatic"], manual["id"])
            reply = status.value.json()
            self.assertEqual(reply["latest_run_id"], observed["automatic"])
            requested = reply["requested_check"]
            self.assertEqual(requested["request_id"], start.value.json()["request_id"])
            self.assertEqual(requested["status"], "completed")
            self.assertEqual(requested["run_id"], manual["id"])
            expect(page.locator('[data-tab="devices"]')).to_have_attribute("aria-selected", "true")
            self._verify_report(page, remote, manual, "requested-B")
            history.click()
            old.click()
            self._verify_report(page, remote, historical, "historical-A")

    def test_local_manual_result_and_xlsx_survive_later_auto_check(self):
        self._journey(remote=False)

    def test_remote_manual_result_and_xlsx_survive_later_auto_check(self):
        self._journey(remote=True)

    def test_missing_uptime_warning_matches_drawer_xlsx_and_downloaded_html(self):
        from playwright.sync_api import expect, sync_playwright
        from nc.collector import CmdResult, DeviceCollection

        cfg = self.engine.cfg.get()
        cfg["devices"] = [device for device in cfg["devices"] if device["id"] == "a"]
        self.engine.cfg.save(cfg)
        now = time.time()
        for age, duration in ((120, "14 minutes"), (60, "---")):
            text = f"HPE FF 5940 Switch uptime is {duration}"
            version = CmdResult("version", "장비", "display version", text, True)
            observation = DeviceCollection("a", True, results={"version": version})
            with patch("nc.engine.collect_device", return_value=observation):
                run_id = self.engine.run_blocking("manual", now=now - age)
            self.assertIsNotNone(run_id, self.engine.last_error)
        device = self.engine.store.get_run(run_id)["devices"]["a"]
        self.assertEqual(device["status"], "unknown")
        self.assertEqual(device["unobserved_issues"]["uptime"]["level"], "warn")
        note = "가동시간 · 마지막 측정 주의 · 현재 확인 불가"
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page()
            page.goto(self._origin(False))
            page.locator('[data-tab="devices"]').click()
            expect(page.locator("#fleetScope")).to_contain_text(f"#{run_id} ·")
            page.locator('#deviceList [data-dev="a"]').click()
            checks = page.locator("#drawerContent .chk").filter(
                has=page.locator(".lab", has_text=re.compile("^가동시간$")))
            expect(checks).to_have_count(1)
            expect(checks.locator(".ic.unknown")).to_be_visible()
            # The drawer shows the check name and its summary in adjacent columns.
            detail = " · ".join(checks.locator(".lab, .sum").all_inner_texts())
            self.assertEqual(detail.count(note), 1, detail)
            page.locator("#drawer .drawer-head [data-close]").click()
            page.locator('[data-tab="history"]').click()
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{run_id} ·")
            data = self._export_xlsx(page, False, run_id)
            workbook = load_workbook(BytesIO(data), read_only=True)
            try:
                sheet = workbook["요약"]
                self.assertIn(f"회차 #{run_id} ", sheet["A2"].value)
                self.assertEqual(sheet["C5"].value, device["host"])
                self.assertEqual(sheet["I5"].value.count(note), 1)
            finally:
                workbook.close()
            with page.expect_download() as download:
                page.locator('#tab-history a[href*="download=1"]').click()
            target = urlsplit(download.value.url)
            self.assertEqual(target.path, "/report")
            self.assertEqual(parse_qs(target.query).get("id"), [str(run_id)])
            html = download.value.path().read_text(encoding="utf-8")
            self.assertIn(f"회차 #{run_id} ·", html)
            self.assertEqual(html.count(note), 1)

    def test_completed_device_recheck_is_visible_without_replacing_the_fleet(self):
        from playwright.sync_api import expect, sync_playwright
        from nc.excel import build_workbook
        from nc.report import render
        from tests.product_browser import acceptance_screen
        fleet, _ = self.fixture.run_count("manual")
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page()
            page.goto(self._origin(False))
            history = page.locator('[data-tab="history"]')
            history.click()
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{fleet} ·")
            status, _ = self.app.handle_device_account({"action": "recheck", "device_id": "a"},
                                                        owner="fixture", authorized=lambda: True)
            self.assertEqual(status, 202)
            deadline = time.monotonic() + 10
            while self.engine.running and time.monotonic() < deadline:
                time.sleep(.01)
            latest = self.engine.store.list_runs(1)[0]["id"]
            self.assertGreater(latest, fleet)
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
            expect(page.locator("#recheckComplete")).to_contain_text("단독 재점검 완료")
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{fleet} ·")
            expect(page.locator(f'.heat .cell[data-run="{latest}"]')).to_have_count(1)
            expect(page.locator('.heat .cell:disabled[aria-label*="대상 아님"]')).to_have_count(2)
            acceptance_screen(page, "recheck-complete.png")
            page.locator("#showRecheck").click()
            expect(page.locator("#historyBanner")).to_contain_text("단독 재점검")
            expect(page.locator("#historyBanner")).not_to_contain_text("최신 결과가 아닙니다")
            history.click()
            expect(page.locator(".report-run")).to_contain_text("단독 재점검")
            expect(page.locator(".cell.sel")).to_have_count(1)
            page.locator("#backLatest").click()
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{fleet} ·")
            expect(page.locator("#recheckComplete")).to_be_hidden()
            run = self.engine.store.get_run(latest)
            label = "192.0.2.1 단독 재점검"
            self.assertIn(label, render(run, "Test"))
            book = load_workbook(BytesIO(build_workbook(run, "Test", {}, lambda *_: None)))
            self.assertIn(label, book["요약"]["A2"].value)
            self.assertIn(label, book["점검 결과"]["A1"].value)
            book.close()

    def test_search_includes_recent_matches_without_changing_report_until_chosen(self):
        from playwright.sync_api import expect, sync_playwright
        old = self.engine.run_blocking("manual", now=time.time() - 3600)
        current = self.engine.run_blocking("auto")
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page(viewport={"width": 390, "height": 844})
            page.goto(self._origin(False))
            page.locator('[data-tab="history"]').click()
            page.locator(f'.cell[data-run="{old}"]').first.click()
            report = page.locator(".report-run")
            expect(report).to_contain_text(f"회차 #{old} ·")
            page.locator("[data-find-history]").click()
            number = page.locator('[data-search-history] input[name="run"]')
            number.fill(str(current))
            number.press("Enter")
            match = page.locator(f'[data-older-run="{current}"]')
            expect(match).to_contain_text("최근 표")
            expect(report).to_contain_text(f"회차 #{old} ·")
            match.press("Enter")
            expect(report).to_contain_text(f"회차 #{current} ·")
            number.fill(str(current + 10))
            number.press("Enter")
            expect(page.locator(".heat")).to_contain_text("조건에 맞는 점검이 없습니다")
            expect(match).to_have_count(0)
            expect(report).to_contain_text(f"회차 #{current} ·")
            number.fill(str(current))
            page.locator('[data-search-history] input[name="day"]').fill("2001-01-01")
            number.press("Enter")
            expect(page.locator(".heat")).to_contain_text("조건에 맞는 점검이 없습니다")
            expect(match).to_have_count(0)

    def test_old_history_is_distinct_from_empty_and_failed_queries(self):
        from playwright.sync_api import expect, sync_playwright
        from tests.product_browser import acceptance_screen
        origin = self._origin(False)
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page(viewport={"width": 390, "height": 844})
            page.goto(origin)
            page.locator('[data-tab="history"]').click()
            panel = page.locator("#historyRuns")
            expect(panel).to_contain_text("이력이 아직 없습니다")
            cfg = self.engine.cfg.get()
            cfg["devices"][0]["name"] = "이전 백본"
            self.engine.cfg.save(cfg)
            older = self.engine.run_blocking("auto", now=time.time() - 73 * 3600)
            self._mark("archived-B")
            latest = self.engine.run_blocking("manual", now=time.time() - 72 * 3600)
            page.route("**/api/trends?hours=48", lambda route: route.abort())
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
            expect(panel).to_contain_text("점검 이력을 불러오지 못했습니다")
            expect(panel).not_to_contain_text("이력이 아직 없습니다")
            page.unroute("**/api/trends?hours=48")
            panel.locator("[data-retry-history]").click()
            expect(panel).to_contain_text("최근 48시간 동안 점검 기록이 없습니다")
            expect(panel).to_contain_text("마지막 전체 점검 3일 전")
            expect(panel).to_contain_text(f"회차 #{latest} ·")
            panel.get_by_role("button", name="이전 점검 찾기").click()
            entry = panel.locator(f'[data-older-run="{older}"]')
            expect(entry).to_contain_text("전체")
            acceptance_screen(page, "older-history.png")
            entry.click()
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{older} ·")
            expect(page.locator(".report-run")).to_contain_text("과거 결과")
            archived = self.engine.store.get_run(latest)
            cfg = self.engine.cfg.get()
            cfg["devices"][0]["name"] = "신규 백본"
            self.engine.cfg.save(cfg)
            self._mark("recent-C")
            current = self.engine.run_blocking("manual")
            page.reload()
            page.locator('[data-tab="history"]').click()
            expect(panel.locator(f'[data-run="{current}"]').first).to_be_visible()
            panel.get_by_role("button", name="이전 점검 찾기").click()
            expect(panel.locator(f'[data-older-run="{current}"]')).to_have_count(0)
            expect(panel.locator("[data-older-run]")).to_have_count(2)
            panel.get_by_label("점검 날짜").fill(time.strftime("%Y-%m-%d", time.localtime(archived["started"])))
            panel.get_by_label("회차 번호").fill(str(latest))
            panel.get_by_role("button", name="검색", exact=True).click()
            expect(panel.locator("[data-older-run]")).to_have_count(1)
            saved = panel.locator(f'[data-older-run="{latest}"]')
            saved.press("Enter")
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{latest} ·")
            expect(saved).to_be_focused()
            lab = panel.locator(".lab").first
            expect(lab).to_contain_text(archived["devices"]["a"]["name"])
            expect(lab).to_contain_text("192.0.2.1")
            expect(lab).to_contain_text("신규 백본")
            expect(panel.locator('a[download], a[href*="download=1"]').first).to_have_attribute(
                "href", re.compile(rf"/report\?id={latest}&download=1"))
            acceptance_screen(page, "history-archived-report.png")
            self._verify_report(page, False, archived, "archived-B")
            for _ in range(100):
                t = time.time()
                self.engine.store.save_run(t, t, "auto", archived, {}, None)
            page.reload()
            page.locator('[data-tab="history"]').click()
            panel.get_by_role("button", name="이전 점검 찾기").click()
            expect(panel.locator("[data-older-run]")).to_have_count(48)
            panel.get_by_role("button", name="이전 점검 더 보기").click()
            expect(panel.locator("[data-older-run]")).to_have_count(55)
            self.assertEqual(panel.locator("[data-older-run]").evaluate_all(
                "els => els.map(el => Number(el.dataset.olderRun))"), list(range(55,0,-1)))
