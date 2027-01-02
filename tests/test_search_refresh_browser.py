"""Search and time labels in the installed UI, using synthetic loopback data."""
from datetime import datetime
import time
import unittest

from tests.product_browser import BROWSER_SELECTED, launch_options
from tests.test_installed_web import LocalFixture


@unittest.skipUnless(BROWSER_SELECTED, "Select a local Chromium browser or Edge")
class SearchRefreshBrowser(LocalFixture):
    def setUp(self):
        super().setUp()
        self.engine.demo_quiet = True
        self.engine.reports_dir = self.root / "reports"
        self.engine.open_reports = False
        self.errors = []

    def open_page(self):
        from playwright.sync_api import sync_playwright
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        page = browser.new_page(viewport={"width": 1440, "height": 980}, reduced_motion="reduce")
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        page.goto(f"{self.origin}/#ticket={self.session.issue()}&window=abcdef0123456789")
        return page

    def test_downloads_distinguish_same_minute_runs_and_keep_site_after_rename(self):
        from openpyxl import load_workbook
        from playwright.sync_api import expect

        self.engine.cfg.save(dict(self.engine.cfg.get(), site_name="서초센터"))
        start = (int(time.time() // 60) - 4) * 60
        first = self.engine.run_blocking("manual", now=start + 3)
        latest = self.engine.run_blocking("manual", now=start + 37)
        page = self.open_page()
        page.locator('.tabs [data-tab="history"]').click()

        def download(run_id, timestamp):
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{run_id}")
            with page.expect_download() as pending:
                page.locator('[data-local-report="save"]').click()
            file = pending.value
            stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime(timestamp))
            self.assertEqual(file.suggested_filename, f"netcheck_report_{stamp}_r{run_id}.html")
            self.assertIn("<h1>서초센터", file.path().read_text(encoding="utf-8"))

        download(latest, start + 37)
        page.locator(f'.cell[data-run="{first}"][data-history-id="bb1"]').click()
        download(first, start + 3)
        page.locator('.tabs [data-tab="settings"]').click()
        page.locator("#sSite").fill("부산센터")
        page.locator("#saveCfg").click()
        expect(page.locator("#siteName")).to_have_text("부산센터")
        page.locator('.tabs [data-tab="history"]').click()
        download(first, start + 3)
        code, result = self.app.handle_post("/api/excel_save", {"id": first})
        self.assertEqual(code, 200, result)
        workbook = load_workbook(result["path"], read_only=True)
        self.addCleanup(workbook.close)
        for cell in ("A1", "A2"):
            self.assertTrue(workbook["요약"][cell].value.startswith("서초센터"))
        self.assertEqual(self.errors, [])

    def test_map_selection_does_not_conceal_a_fault_at_another_site(self):
        from playwright.sync_api import expect

        self.engine.driver.index = 17
        for index in range(4):
            self.engine.run_blocking("auto", now=time.time() - (3 - index) * 3600 - 35)
        page = self.open_page()
        page.get_by_role("button", name="장애 1대 보기").click()
        page.get_by_role("button", name="개발망 6대 정상 6").click()
        expect(page.locator("#topo .map-scope")).to_contain_text("구성도만 · 개발망 6대")
        expect(page.locator("#fleetScope")).to_contain_text("전체 영역")
        expect(page.locator(".status-selection strong")).to_have_text("전체 22대 중 장애 1대 · 서초")
        rows = page.locator("#deviceList .row[data-dev]")
        expect(rows).to_have_count(1)
        expect(rows).to_have_attribute("data-dev", "bb3")
        page.set_viewport_size({"width": 390, "height": 844})
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        page.get_by_role("button", name="전체 22대 보기").click()
        expect(rows).to_have_count(22)
        expect(page.locator("#topo .net-top-canvas [data-device]")).to_have_count(6)
        self.assertEqual(self.errors, [])

    def test_latest_fleet_refresh_reapplies_search_until_explicit_clear(self):
        from playwright.sync_api import expect

        first = self.engine.run_blocking("manual", now=time.time() - 120)
        page = self.open_page()
        search = page.locator("#deviceSearch")
        rows = page.locator("#deviceList .row[data-dev]")
        expect(rows).to_have_count(22)
        search.fill("WLC-IN-01")
        search.evaluate("field => field.setSelectionRange(1, 4)")
        expect(rows).to_have_count(1)

        def refresh():
            latest = self.engine.run_blocking("auto")
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
            expect(page.locator("#fleetScope")).to_contain_text(f"#{latest}")
            expect(search).to_have_value("WLC-IN-01")
            expect(search).to_be_focused()
            self.assertEqual(search.evaluate("f => [f.selectionStart, f.selectionEnd]"), [1, 4])

        refresh()
        expect(rows).to_have_count(1)
        expect(rows).to_have_attribute("data-dev", "wlc1")
        cfg = self.engine.cfg.get()
        next(d for d in cfg["devices"] if d["id"] == "wlc1")["enabled"] = False
        self.engine.cfg.save(cfg)
        refresh()
        expect(rows).to_have_count(0)
        expect(page.locator("#searchCount")).to_have_text("검색 결과 0대")
        expect(page.locator("#deviceList")).to_contain_text("검색 조건에 맞는 장비가 없습니다")
        page.locator("#clearSearch").click()
        expect(search).to_have_value("")
        expect(rows).to_have_count(21)
        search.fill("WLC-IN-02")
        page.locator('.tabs [data-tab="history"]').click()
        page.locator(f'.cell[data-run="{first}"][data-history-id="bb1"]').click()
        expect(page.locator(".report-run")).to_contain_text(f"회차 #{first}")
        page.locator('.tabs [data-tab="devices"]').click()
        expect(search).to_have_value("")
        expect(rows).to_have_count(22)
        self.assertEqual(self.errors, [])

    def test_raw_highlight_and_copy_use_literal_command_output(self):
        from playwright.sync_api import expect
        self.engine.run_blocking("manual", now=time.time() - 73 * 3600)
        run = self.engine.run_blocking("auto")
        output = self.engine.store.get_raw(run, "wlc1", "wlog")["output"]
        self.assertIn("<CRIT>", output)
        page = self.open_page()
        # Capture the browser's copy request without touching the host clipboard.
        page.evaluate("""Object.defineProperty(navigator, "clipboard", {
            value: {writeText: async text => { window.copiedOutput = text; }}
        })""")
        page.locator('#deviceList .row[data-dev="wlc1"]').click()
        page.locator("#detail-raw").click()
        page.locator('.raw-list [data-c="wlog"]').click()
        raw = page.locator("#rawPre")
        expect(raw).to_contain_text("<CRIT>")
        for word in ("<CRIT>", "lt", "[", "crit", "&", "<"):
            with self.subTest(word=word):
                page.locator("#rawFind").fill(word)
                self.assertEqual(raw.text_content(), output)
                marks = raw.locator("mark").all_text_contents()
                self.assertEqual([s.lower() for s in marks], [word.lower()] * output.lower().count(word.lower()))
        page.locator("#rawCopy").click()
        self.assertEqual(page.evaluate("window.copiedOutput"), output)
        self.assertEqual(self.errors, [])

    def test_historical_preview_uses_saved_name_without_changing_report_target(self):
        from playwright.sync_api import expect

        cfg = self.engine.cfg.get()
        first, current = "교체 전 백본", "신규 백본"
        cfg["devices"][0]["name"] = first
        self.engine.cfg.save(cfg)
        old = self.engine.run_blocking("manual", now=time.time() - 3600)
        cfg["devices"][0]["name"] = current
        self.engine.cfg.save(cfg)
        new = self.engine.run_blocking("auto")
        page = self.open_page()
        page.locator('.tabs [data-tab="history"]').click()
        report = page.locator(".report-run")
        preview = page.locator(".history-preview")
        old_cell = page.locator(f'.cell[data-run="{old}"][data-history-id="bb1"]')
        current_cell = page.locator(f'.cell[data-run="{new}"][data-history-id="bb1"]')
        expect(report).to_contain_text(f"회차 #{new}")
        old_cell.hover()
        expect(preview).to_contain_text(first + " · 192.0.2.1 / 현재 · " + current)
        expect(report).to_contain_text(f"회차 #{new}")
        current_cell.focus()
        expect(preview).not_to_contain_text(first)
        current_cell.press("ArrowLeft")
        expect(old_cell).to_be_focused()
        expect(preview).to_contain_text(first + " · 192.0.2.1 / 현재 · " + current)
        expect(report).to_contain_text(f"회차 #{new}")
        old_cell.press("Enter")
        expect(report).to_contain_text(f"회차 #{old}")
        expect(page.locator(".history-scroll .lab").first).to_contain_text(first)
        expect(preview).to_contain_text(first + " · 192.0.2.1 / 현재 · " + current)
        self.assertEqual(self.errors, [])

    def test_archive_preserves_input_selection_and_date_when_new_run_arrives(self):
        from playwright.sync_api import expect
        now = time.time()
        first = self.engine.run_blocking("manual", now=now - 99 * 3600)
        stamp = now - 73 * 3600
        other = self.engine.run_blocking("auto", now=stamp)
        self.engine.run_blocking("auto")
        page = self.open_page()
        page.locator('.tabs [data-tab="history"]').click()
        page.locator("[data-find-history]").click()
        first_row = page.locator(f'[data-older-run="{first}"]')
        other_row = page.locator(f'[data-older-run="{other}"]')
        expect(first_row).to_be_visible()
        expect(other_row).to_be_visible()
        day = page.locator('[data-search-history] input[name="day"]')
        number = page.locator('[data-search-history] input[name="run"]')
        date = datetime.fromtimestamp(stamp).date().isoformat()
        day.fill(date)
        number.fill("2026")
        number.evaluate("field => field.setSelectionRange(1, 3)")
        new = self.engine.run_blocking("auto")
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator(".report-run")).to_contain_text(f"회차 #{new}")
        expect(page.locator("[data-find-history]")).to_have_attribute("aria-expanded", "true")
        expect(day).to_have_value(date)
        expect(number).to_have_value("2026")
        expect(number).to_be_focused()
        self.assertEqual(number.evaluate("f => [f.selectionStart, f.selectionEnd]"), [1, 3])
        number.fill(str(other))
        number.press("Enter")
        expect(other_row).to_be_visible()
        expect(first_row).to_have_count(0)
        other_row.click()
        expect(page.locator(".report-run")).to_contain_text(f"회차 #{other}")
        page.locator("[data-clear-search]").click()
        expect(first_row).to_be_visible()
        expect(other_row).to_be_visible()
        expect(day).to_have_value("")
        expect(number).to_have_value("")
        self.assertEqual(self.errors, [])

    def test_vrrp_time_window_requires_ordered_seconds_and_prefers_device_logs(self):
        from playwright.sync_api import expect
        start = (int(time.time() // 60) - 2) * 60
        self.engine.run_blocking("manual", now=start + 7)
        latest = self.engine.run_blocking("auto", now=start + 25)
        rows = [dict(device_id="bb1", device_name="백본 1호기", grp=f"Vlan{n}/{n}",
                     old="Master", new="Backup", detected=start + 25.7, prev_check=start + previous,
                     run_id=latest, source="check+log" if n == 24 else "check",
                     log_ts=start + 18 if n == 24 else None)
                for n, previous in ((21, 7), (22, 25.1), (23, 29), (24, 7))]
        self.assertEqual(self.engine.store.add_vrrp(rows), 4)
        page = self.open_page()
        page.locator('.tabs [data-tab="history"]').click()
        page.locator("#historyVrrpBtn").click()

        def timing(n):
            row = page.locator("#tab-vrrp tbody tr").filter(has_text=f"Vlan{n}/{n}")
            return row.locator("td").nth(1)

        def stamp(seconds):
            return datetime.fromtimestamp(start + seconds).strftime("%Y-%m-%d %H:%M:%S")

        expect(timing(21)).to_contain_text(f"{stamp(7)} ~ {stamp(25)}")
        for n in (22, 23):
            expect(timing(n)).to_contain_text(stamp(25))
            expect(timing(n)).to_contain_text("점검에서 발견")
            expect(timing(n)).not_to_contain_text("~")
        expect(timing(24)).to_contain_text("장비 로그 시각")
        expect(timing(24)).to_contain_text(stamp(18))
        expect(timing(24)).not_to_contain_text("~")
        self.assertEqual(self.errors, [])
