"""An in-flight history selection must not acknowledge live device changes."""
import threading
import time
import unittest

from tests.product_browser import BROWSER_SELECTED, launch_options
from tests.test_ifnet_history import PORT, advance, event, pending, stream
from tests.test_installed_web import LocalFixture


@unittest.skipUnless(BROWSER_SELECTED, "Select a local Chromium browser or Edge")
class AckNavigationBrowser(LocalFixture):
    def setUp(self):
        super().setUp()
        self.engine.demo_quiet = True
        self.engine.reports_dir = self.root / "reports"
        self.engine.open_reports = False
        self.start = (int(time.time() // 60) - 2) * 60
        self.old = self.engine.run_blocking("manual", now=self.start + 7)
        self.latest = self.engine.run_blocking("auto", now=self.start + 25)
        self.assertTrue(self.old and self.latest)
        self.store = self.engine.store

    def test_automatic_check_holds_ack_until_fresh_vrrp_targets_arrive(self):
        from playwright.sync_api import expect

        self.store.add_vrrp([dict(device_id="bb1", device_name="백본 1호기",
                                  detected=self.start + 25, prev_check=self.start + 7,
                                  grp="Vlan20/20", old="Master", new="Backup",
                                  source="check", run_id=self.latest)])
        page = self.open_history()
        page.locator("#historyVrrpBtn").click()
        target = page.locator('#tab-vrrp [data-ack="bb1"]')
        all_targets = page.locator('#tab-vrrp [data-ack=""]')
        expect(target).to_be_enabled()
        gate = threading.Event()
        output = self.engine.driver.output

        def held(*args, **kwargs):
            gate.wait(20)
            return output(*args, **kwargs)

        self.engine.driver.output = held
        try:
            self.assertTrue(self.engine.start_check("auto"))
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
            expect(page.locator("#runLabel")).to_have_text("점검 중")
            expect(page.locator("[data-vrrp-hold]")).to_contain_text("점검 중")
            expect(target).to_be_disabled()
            expect(all_targets).to_be_disabled()
            expect(page.locator('#tab-vrrp [data-vf="open"]')).to_be_enabled()
            page.route("**/api/vrrp?*", lambda route: route.fulfill(status=503, json={"error": "조회 실패"}))
        finally:
            gate.set()
            until = time.monotonic() + 10
            while self.engine.status()["running"] and time.monotonic() < until:
                page.wait_for_timeout(50)
        self.assertFalse(self.engine.status()["running"])
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator("#tab-vrrp")).to_contain_text("VRRP 이력을 갱신하지 못했습니다")
        expect(target).to_have_count(0)
        page.unroute("**/api/vrrp?*")
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(target).to_be_enabled()
        expect(all_targets).to_be_enabled()
        self.assertEqual(self.acks, [])

    def open_history(self):
        from playwright.sync_api import sync_playwright
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        page = browser.new_page(viewport={"width": 1440, "height": 980}, reduced_motion="reduce")
        self.acks = []
        page.on("request", lambda r: self.acks.append(r.url) if r.url.endswith("/ack") else None)
        page.goto(f"{self.origin}/#ticket={self.session.issue()}&window=abcdef0123456789")
        page.locator('.tabs [data-tab="history"]').click()
        self.cell = page.locator(f'.history-scroll .cell[data-run="{self.old}"]').first
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        original = self.app.handle_get

        def delayed(path, query, *args, **kwargs):
            if path == "/api/run" and query.get("id") == str(self.old):
                self.release.wait(20)
            return original(path, query, *args, **kwargs)

        self.app.handle_get = delayed
        return page

    def test_vrrp_individual_and_all_unavailable_while_selecting_history(self):
        from playwright.sync_api import expect
        self.store.add_vrrp([dict(device_id="bb1", device_name="백본 1호기",
                                  detected=self.start + 25, prev_check=self.start + 7,
                                  grp="Vlan20/20", old="Master", new="Backup",
                                  source="check", run_id=self.latest)])
        page = self.open_history()
        tab = page.locator("#historyVrrpBtn")
        tab.click()
        for target in ("bb1", ""):
            expect(page.locator(f'#tab-vrrp [data-ack="{target}"]')).to_be_enabled()
        page.locator("#historyRunsBtn").click()
        self.cell.click()
        expect(page.locator("#runtimeText")).to_contain_text("불러오는 중")
        tab.click()
        expect(page.locator("#tab-vrrp")).to_contain_text("미확인 1건")
        expect(page.locator("#tab-vrrp [data-ack]:visible")).to_have_count(0)
        self.release.set()
        expect(page.locator("#historyBanner")).to_be_visible()
        expect(page.locator("#tab-vrrp [data-ack]:visible")).to_have_count(0)
        self.assertEqual(self.acks, [])
        self.assertEqual(self.store.vrrp_unacked(), 1)

    def test_ifnet_pending_survives_selection_and_stale_dialog(self):
        from playwright.sync_api import expect
        cfg = self.engine.cfg
        device = next(d for d in cfg.get()["devices"] if d["id"] == "bb1")
        revision = cfg.account_target_revision(device)
        state = advance(None, "", observed=self.start + 7, interface_states={PORT: "UP"})
        logs = stream(event(100, "PHY", "DOWN"), event(109, "LINK", "DOWN"))
        state = advance(state, logs, observed=self.start + 25, interface_states={})
        with self.store.atomic():
            self.store.save_ifnet_state(device, revision, state)
        page = self.open_history()
        self.cell.click()
        expect(page.locator("#runtimeText")).to_contain_text("불러오는 중")
        page.locator('.tabs [data-tab="admin"]').click()
        actionable = page.locator("[data-ifnet-detail]:visible:enabled")
        expect(actionable).to_have_count(0)
        self.release.set()
        banner = page.locator("#historyBanner")
        expect(banner).to_be_visible()
        expect(actionable).to_have_count(0)
        page.locator("#backLatest").click()
        expect(banner).to_be_hidden()
        actionable.click()
        ack = page.get_by_role("button", name="확인 완료로 표시", exact=True)
        expect(ack).to_be_visible()
        # Deliver a queued history selection while the confirmation overlay is open.
        self.cell.dispatch_event("click")
        expect(banner).to_be_visible()
        if ack.is_visible() and ack.is_enabled():
            ack.click()
            expect(page.locator("#toast")).to_contain_text("처리하지 않았습니다")
        self.assertEqual(self.acks, [])
        self.assertEqual(len(pending(self.store.ifnet_state(device, revision))), 1)
