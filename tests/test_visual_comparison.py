"""Opt-in browser journeys for the installed dashboard using only temporary demo data."""
import re
import unittest

from nc.demo import seed_history
from tests.product_browser import BROWSER_SELECTED, launch_options
from tests.test_installed_web import LocalFixture


@unittest.skipUnless(BROWSER_SELECTED, "Select Edge or a Chromium executable")
class VisualComparison(LocalFixture):
    def setUp(self):
        super().setUp()
        from playwright.sync_api import expect, sync_playwright

        self.engine.reports_dir = self.root / "reports"
        seed_history(self.engine, self.engine.driver, runs=24)
        self.engine.demo_quiet = True
        self.latest = self.engine.store.get_run()
        self.assertEqual(len(self.latest["devices"]), 22)
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        self.page = browser.new_page(viewport={"width": 1440, "height": 980},
                                     reduced_motion="reduce", has_touch=True)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.goto(f"{self.origin}/#ticket={self.session.issue()}&window=abcdef0123456789")
        expect(self.page.locator("#deviceList .row[data-dev]")).to_have_count(22)
        self.assert_report(self.latest["id"])

    def assert_report(self, run):
        from playwright.sync_api import expect

        expect(self.page.locator("#excelBtn")).to_have_attribute("title", re.compile(f"점검 #{run} 엑셀"))

    def narrow(self):
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.assertTrue(self.page.evaluate("""() =>
            Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) <= innerWidth"""))

    def test_area_selection_keeps_fleet_scope_and_wlc_series_show_independent_gaps(self):
        from playwright.sync_api import expect

        page = self.page
        current = self.latest["id"]
        expect(page.locator(".map-scope")).to_contain_text("14대 · 자동 배치")
        page.locator(".area-choice").filter(has_text="개발망").click()
        expect(page.locator(".net-top-canvas [data-device]")).to_have_count(6)
        expect(page.locator(".map-scope")).to_contain_text("6대 · 자동 배치")
        expect(page.locator("#deviceList .row[data-dev]")).to_have_count(22)
        expect(page.locator("#verdictScope")).to_contain_text(f"전체 점검 #{current} · 22대")
        self.assert_report(current)

        # Supply an incomplete sample for this browser response only.
        def sparse_clients(route):
            response = route.fetch()
            data = response.json()
            items = {m["id"]: m for m in data["summary"]["cluster"]}
            items["wlc1"].update(active=0, standby=None)
            items["wlc2"].update(active=None, standby=12)
            items["wlc3"].update(active=None, standby=None)
            route.fulfill(response=response, json=data)

        page.route(re.compile(r"/api/run\?overview=1"), sparse_clients, times=1)
        page.reload()
        page.locator('[data-tab="cluster"]').click()
        rows = page.locator('#tab-cluster tr[data-dev]')
        one = rows.filter(has_text="WLC-IN-01").first
        two = rows.filter(has_text="WLC-IN-02").first
        three = rows.filter(has_text="WLC-IN-03").first
        expect(one.locator(".active b")).to_have_text("0")
        expect(one.locator(".active i")).to_have_css("width", "0px")
        expect(one.locator(".standby.unavailable b")).to_have_text("확인 불가")
        expect(two.locator(".active.unavailable b")).to_have_text("확인 불가")
        expect(two.locator(".standby b")).to_have_text("12")
        expect(three.locator(".unavailable b")).to_have_count(2)
        self.narrow()
        one.locator(".cluster-device").tap()
        expect(page.locator("#drawerTitle")).to_contain_text("WLC-IN-01")
        self.assert_report(current)
        self.assertEqual(self.errors, [])

    def test_filter_and_history_preview_only_selects_a_report_on_activation(self):
        from playwright.sync_api import expect

        page = self.page
        current = self.latest["id"]
        search = page.locator("#deviceSearch")
        search.fill("WLC-IN-01")
        status = page.locator('#verdictStats [data-status="ok"]')
        expect(status).to_have_attribute("aria-pressed", "false")
        status.click()
        expect(status).to_have_attribute("aria-pressed", "true")
        expect(page.locator("#deviceList .row[data-dev]")).to_have_count(self.latest["summary"]["counts"]["ok"])
        page.locator("#restoreDeviceSearch").click()
        expect(status).to_have_attribute("aria-pressed", "false")
        expect(search).to_have_value("WLC-IN-01")
        expect(page.locator("#deviceList .row[data-dev]")).to_have_count(1)
        page.locator("#clearSearch").click()
        page.locator('[data-tab="history"]').click()
        grid = page.locator(".history-scroll")
        report = page.locator(".report-run")
        preview = page.locator(".history-preview")
        row = grid.locator('.cell[data-history-id="bb1"][data-run]')
        expect(row).to_have_count(24)
        expect(grid.locator('.cell[tabindex="0"]')).to_have_count(1)
        self.narrow()
        row.last.press("ArrowLeft")
        previous = grid.locator(f'.cell[data-history-id="bb1"][data-run="{current - 1}"]')
        expect(previous).to_be_focused()
        expect(preview).to_contain_text(f"회차 #{current - 1}")
        expect(previous).to_have_attribute("aria-pressed", "false")
        expect(report).to_contain_text(f"회차 #{current}")
        self.assert_report(current)
        previous.press("Home")
        expect(row.first).to_be_focused()
        expect(preview).to_contain_text("회차 #1 ·")
        self.assert_report(current)
        row.first.press("End")
        expect(row.last).to_be_focused()
        row.last.press("ArrowLeft")
        previous.press("Enter")
        expect(report).to_contain_text(f"회차 #{current - 1}")
        expect(previous).to_have_attribute("aria-pressed", "true")
        expect(previous).to_be_focused()
        self.assert_report(current - 1)
        page.locator("#backLatest").click()
        self.assert_report(current)
        self.assertEqual(self.errors, [])

    def test_shared_cpu_memory_probe_preserves_report_and_resets_on_reentry(self):
        from playwright.sync_api import expect

        page = self.page
        current = self.latest["id"]
        points = self.engine.store.trends_for_run(current, 24, device="bb1")["bb1"]
        self.assertEqual(len(points), 24)
        device = page.locator('#deviceList .row[data-dev="bb1"]')
        drawer = page.locator("#drawerContent")
        slider = drawer.locator('.trend-probe input[type="range"]')

        def assert_sample(point):
            run = point["run"]
            expect(drawer.locator("[data-probe-run]")).to_contain_text(f"#{run} ·")
            for key in ("cpu", "mem"):
                expect(drawer.locator(f'[data-probe-value="{key}"]')).to_have_text(f"{point[key]:g}%")
                marker = drawer.locator(f'.trend-chart[data-metric="{key}"] .trend-marker')
                expect(marker).to_have_attribute("data-probe-id", str(run))
            self.assert_report(current)

        device.click()
        page.locator("#detail-trend").click()
        assert_sample(points[-1])
        slider.press("ArrowLeft")
        assert_sample(points[-2])
        drawer.locator('.trend-chart[data-metric="mem"] svg').tap(position={"x": 8, "y": 70})
        assert_sample(points[0])
        self.narrow()
        page.wait_for_function("""() => {
            const svg = document.querySelector('.trend-chart svg');
            return svg && Math.abs(svg.clientWidth - svg.viewBox.baseVal.width) <= 1;
        }""", timeout=5000)
        assert_sample(points[0])
        slider.press("End")
        assert_sample(points[-1])

        # The normal 24h response above is unmodified. Model partial readings
        # only in this tab's next 7-day response, without changing the database.
        def sparse_week(route):
            response = route.fetch()
            data = response.json()
            data["bb1"][0].update(cpu=0, mem=None)
            data["bb1"][1].update(cpu=None, cpu_partial=0, mem=None, excluded=["mem"])
            route.fulfill(response=response, json=data)

        page.route(re.compile(r"/api/trends\?.*hours=168.*device=bb1"), sparse_week, times=1)
        drawer.locator('[data-h="168"]').tap()
        expect(drawer.locator('[data-h="168"].primary')).to_be_visible()
        slider.press("Home")
        cpu = drawer.locator('[data-probe-value="cpu"]')
        memory = drawer.locator('[data-probe-value="mem"]')
        expect(cpu).to_have_text("0%")
        expect(memory).to_have_text("미수집")
        cpu_point = drawer.locator('[data-metric="cpu"] .trend-marker circle')
        mem_point = drawer.locator('[data-metric="mem"] .trend-marker circle')
        expect(cpu_point).to_have_attribute("visibility", "visible")
        expect(mem_point).to_have_attribute("visibility", "hidden")
        drawer.locator('[data-step="1"]').tap()
        expect(cpu).to_have_text("일부 수집 0%")
        expect(memory).to_have_text("제외")
        expect(cpu_point).to_have_class(re.compile(r"\bhollow\b"))
        self.assert_report(current)
        page.keyboard.press("Escape")
        expect(slider).to_have_count(0)
        device.tap()
        page.locator("#detail-trend").tap()
        assert_sample(points[-1])
        expect(slider).to_have_count(1)
        self.assertEqual(self.errors, [])
