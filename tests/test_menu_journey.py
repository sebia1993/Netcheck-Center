"""Menu and VRRP journeys through the real UI, with loopback demo devices only."""
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from nc.remote import RemoteAccess, make_remote_handler
from nc.server import App, _Server, serve
from tests.product_browser import BROWSER_SELECTED, launch_options
from tests.test_vrrp_stability import make


@unittest.skipUnless(BROWSER_SELECTED, "Select Edge or a Chromium executable")
class MenuJourney(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.engine, _ = make(self.root)
        self.store = self.engine.store
        self.addCleanup(self.store._db.close)
        self.addCleanup(self.engine.stop)
        now = time.time()
        self.assertIsNotNone(self.engine.run_blocking("auto", now=now - 60))

        # Include a previously confirmed record, and more than one page of
        # pending records for bb1. The newest row belongs to another device.
        def row(i, num):
            return dict(device_id=f"bb{num}", device_name=f"백본 {num}호기",
                        detected=now - 400 + i, grp=f"Vlan{i}/20",
                        old="Master", new="Backup", source="check")

        self.store.add_vrrp([row(0, 3)])
        self.store.ack_vrrp("bb3")
        self.store.add_vrrp([row(i, 1) for i in range(1, 302)] + [row(302, 2)])
        self.assertEqual(self.store.vrrp_unacked(), 302)
        self.before = self.store.baselines()
        self.rechecks = []
        start = self.engine.start_check

        def observe(trigger, **kwargs):
            # See the persisted baseline *after* acknowledgement and *before*
            # the real automatic recheck can establish a new baseline.
            self.rechecks.append((trigger, self.store.baselines()))
            return start(trigger, **kwargs)

        self.enterContext(patch.object(self.engine, "start_check", observe))

    def _open(self, remote, pending=302):
        from playwright.sync_api import expect, sync_playwright

        app = App(self.engine, Path(__file__).resolve().parents[1] / "web")
        if remote:
            access = RemoteAccess(app, self.root / "remote.json")
            access.set_password("synthetic-only")
            server = _Server(("127.0.0.1", 0), make_remote_handler(access))
        else:
            server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        page = browser.new_page(viewport={"width": 390, "height": 844}, reduced_motion="reduce")
        self.errors, self.acks = [], []
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        page.on("request", lambda r: self.acks.append(r.post_data_json)
                if urlsplit(r.url).path == "/api/vrrp/ack" else None)
        page.goto(f"http://127.0.0.1:{server.server_port}")
        if remote:
            page.get_by_placeholder("비밀번호").fill("synthetic-only")
            page.get_by_role("button", name="로그인").click()
        expect(page.locator("#vrrpBadge")).to_have_text(f"VRRP 미확인 {pending}건")
        return page

    def _width(self, page):
        # Capture the active panel and geometry in the same layout pass as
        # the assertion. Exclude nested scroll regions, never the page itself.
        layout = page.evaluate("""() => {
            const width = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth);
            const tab = document.querySelector('.tabs [aria-selected="true"]')?.dataset.tab;
            const outside = [];
            if (width > innerWidth) {
                for (const el of document.querySelectorAll('header *,main *')) {
                    const rect = el.getBoundingClientRect();
                    if (rect.right <= innerWidth && el.scrollWidth <= el.clientWidth) continue;
                    if (!(el instanceof HTMLElement) || !rect.width) continue;
                    if (rect.right <= innerWidth && getComputedStyle(el).overflowX !== 'visible') continue;
                    let clipped = false;
                    for (let parent = el.parentElement; parent; parent = parent.parentElement) {
                        if (getComputedStyle(parent).overflowX !== 'visible'
                            && parent.getBoundingClientRect().right <= innerWidth) {
                            clipped = true;
                            break;
                        }
                    }
                    if (clipped) continue;
                    outside.push([el.id || el.getAttribute('class') || el.tagName,
                        Math.round(rect.left), Math.round(rect.right), el.scrollWidth]);
                    if (outside.length >= 15) break;
                }
            }
            return {tab, viewport:innerWidth, width, outside};
        }""")
        self.assertEqual(layout["viewport"], 390, layout)
        self.assertLessEqual(layout["width"], 390, layout)

    def _menus(self, page, remote):
        from playwright.sync_api import expect

        labels = {"devices": "장비 현황", "cluster": "WLC 클러스터",
                  "admin": "포트·RADIUS", "history": "이력·보고서"}
        if not remote:
            labels["settings"] = "설정"
        tag = page.locator("#remoteTag")
        if remote:
            expect(tag).to_be_visible()
            expect(tag).to_have_text("원격 접속 · 점검 실행 가능")
            expect(page.locator("#runBtn")).to_be_enabled()
        else:
            expect(tag).to_be_hidden()
        tabs = page.locator(".tabs [data-tab]")
        expect(tabs).to_have_count(len(labels))
        self.assertEqual(tabs.evaluate_all("els => els.map(el => el.dataset.tab)"), list(labels))
        tabs.first.press("ArrowLeft")
        expect(tabs.last).to_be_focused()
        page.keyboard.press("Home")
        for index, (key, title) in enumerate(labels.items()):
            tab = page.locator(f'.tabs [data-tab="{key}"]')
            if key == "devices":
                expect(tab).to_have_text("장비 현황전체 22대")
            else:
                expect(tab).to_have_text(re.compile(rf"^{re.escape(title)}(?:\s*\d+[건대])?$"))
            if index:
                page.keyboard.press("ArrowRight")
            expect(tab).to_be_focused()
            page.keyboard.press("Enter")
            expect(tab).to_have_attribute("aria-selected", "true")
            expect(page.locator(f"#tab-{key}")).to_be_visible()
            self._width(page)
            if key == "devices":
                expect(page.locator('#tab-devices .row[data-dev="bb1"] .chev')).to_be_visible()
            if key == "cluster":
                detail = page.get_by_role("button", name="WLC-IN-01 상세 보기")
                detail.press("Enter")
                expect(page.locator("#drawerTitle")).to_contain_text("WLC-IN-01")
                self._width(page)
                page.keyboard.press("Escape")
                expect(detail).to_be_focused()
                tab.focus()

        if not remote:
            # Exercise a Windows path without opening a folder on the host.
            location = "C:/" + "siteAccount" * 9 + "reports"
            page.route("**/api/open_reports", lambda route: route.fulfill(json={"path": location}))
            page.locator("#rOpen").click()
            expect(page.locator("#rNote")).to_contain_text(location)
            self._width(page)
            bounds = page.locator("#portableFile").bounding_box()
            self.assertGreaterEqual(bounds["x"], 0)
            self.assertLessEqual(bounds["x"] + bounds["width"], 390)

        page.locator('.tabs [data-tab="devices"]').click()
        page.locator('#tab-devices .row[data-dev="bb1"]').click()
        drawer = page.locator("#drawer")
        expect(drawer.locator('[data-dtab="raw"]')).to_have_text("저장된 원본")
        direct = drawer.locator('[data-dtab="console"]')
        if remote:
            expect(direct).to_be_hidden()
            expect(drawer.locator('[data-dtab="diag"]')).to_be_hidden()
            expect(page.locator("#extraCheckBtn")).to_be_hidden()
            # Exercise the logged-in remote handler, not just hidden controls.
            for path in ("/api/console", "/api/diagnose", "/api/config", "/api/admin/clear_all",
                         "/api/ifnet/ack"):
                status = page.evaluate("""async path => (await fetch(path, {method: "POST",
                    headers: {"X-NC-Token": window.NC_TOKEN, "Content-Type": "application/json"},
                    body: "{}"})).status""", path)
                self.assertEqual(status, 403, path)
        else:
            expect(direct).to_have_text("직접 확인")
            direct.press("Enter")
            expect(drawer.locator("#cCmd")).to_be_visible()
            self._width(page)
        drawer.locator(".drawer-head [data-close]").click()

    def _browse(self, page):
        from playwright.sync_api import expect

        history = page.locator('.tabs [data-tab="history"]')
        history.click()
        runs = page.locator("#tab-history #historyRuns")
        panel = page.locator("#tab-history #tab-vrrp")
        expect(runs).to_be_visible()
        expect(panel).to_be_hidden()
        vrrp = page.locator("#historyVrrpBtn")
        expect(vrrp).to_have_text("VRRP 이력")
        vrrp.press("Enter")
        expect(vrrp).to_have_attribute("aria-pressed", "true")
        expect(runs).to_be_hidden()
        expect(panel).to_be_visible()
        panel.locator('[data-vf="all"]').click()
        panel.locator('[data-page="300"]').click()
        expect(panel.locator("tbody tr")).to_have_count(3)
        expect(panel.locator("tbody tr.acked")).to_have_count(1)
        page.locator('.tabs [data-tab="devices"]').click()
        # A badge shortcut must not reuse the previous filter or second page.
        with page.expect_response(lambda r: urlsplit(r.url).path == "/api/vrrp"
                                  and parse_qs(urlsplit(r.url).query).get("open") == ["1"]) as shown:
            page.locator("#vrrpBadge").press("Enter")
        self.assertEqual(parse_qs(urlsplit(shown.value.url).query).get("offset"), ["0"])
        expect(history).to_have_attribute("aria-selected", "true")
        expect(vrrp).to_be_focused()
        expect(panel).to_be_visible()
        expect(panel.locator("tbody tr")).to_have_count(300)
        expect(panel.locator("tbody tr").first).to_contain_text("Vlan302/20")
        expect(panel.locator("tbody tr.acked")).to_have_count(0)
        self._width(page)
        page.reload()
        expect(page.locator("#vrrpBadge")).to_have_text("VRRP 미확인 302건")
        page.locator("#vrrpBadge").click()
        expect(panel.locator("tbody tr")).to_have_count(300)
        self.assertEqual(self.acks, [])
        self.assertEqual(self.rechecks, [])
        self.assertEqual(self.store.vrrp_unacked(), 302)
        self.assertEqual(self.store.baselines(), self.before)

    def _ack(self, page, device, remaining):
        from playwright.sync_api import expect

        button = page.locator(f'#tab-vrrp [data-ack="{device or ""}"]')
        name = "백본 1호기" if device else "전체"
        expect(button).to_have_text(f"{name} 확인 및 기준 재설정")
        if device:
            warnings = []

            def cancel(dialog):
                warnings.append(dialog.message)
                dialog.dismiss()

            page.once("dialog", cancel)
            button.click()
            self.assertEqual(len(warnings), 1)
            self.assertIn("페이지", warnings[0])
            self.assertEqual(self.acks, [])
            self.assertEqual(self.store.vrrp_unacked(), 302)
            page.once("dialog", lambda dialog: dialog.accept())
        previous = self.store.latest_fleet_run_id()
        with page.expect_response(lambda r: urlsplit(r.url).path == "/api/vrrp/ack") as reply:
            button.click()
        self.assertEqual(reply.value.status, 200)
        self.assertIs(reply.value.json()["recheck"], True)
        self.assertRegex(self.acks[-1]["revision"], r"^\d+:\d+:\d+$")
        self.assertEqual((self.acks[-1]["device"], self.acks[-1]["recheck"]), (device, True))
        trigger, cleared = self.rechecks[-1]
        self.assertEqual(trigger, "manual")
        self.assertNotIn("vrrp", cleared["bb1"])
        self.assertEqual(cleared["bb1"]["ospf"], self.before["bb1"]["ospf"])
        if device:
            self.assertEqual(cleared["bb2"]["vrrp"], self.before["bb2"]["vrrp"])
        else:
            self.assertNotIn("vrrp", cleared["bb2"])
        expect(page.locator("#vrrpBadge")).to_have_text(f"VRRP 미확인 {remaining}건", timeout=15000)
        deadline = time.monotonic() + 15
        while self.engine.status()["running"] and time.monotonic() < deadline:
            page.wait_for_timeout(25)
        self.assertFalse(self.engine.status()["running"])
        self.assertGreater(self.store.latest_fleet_run_id(), previous)
        self.assertEqual(self.store.vrrp_unacked(), remaining)
        self.assertEqual(self.store.vrrp_total(), 303)
        self.assertIn("vrrp", self.store.baselines()["bb1"])

    def _journey(self, remote):
        from playwright.sync_api import expect

        page = self._open(remote)
        self._menus(page, remote)
        self._browse(page)
        self._ack(page, "bb1", 1)
        self.assertEqual([r["device_id"] for r in self.store.list_vrrp(unacked_only=True)], ["bb2"])
        self._ack(page, None, 0)
        page.reload()
        expect(page.locator("#vrrpBadge")).to_be_hidden()
        expect(page.locator("#vrrpBadge")).to_have_text("VRRP 미확인 0건")
        page.locator('[data-tab="history"]').click()
        page.locator("#historyVrrpBtn").click()
        expect(page.locator("#tab-vrrp")).to_be_visible()
        self.assertEqual(len(self.acks), 2)
        self.assertEqual(len(self.rechecks), 2)
        self.assertEqual(self.errors, [])

    def test_waiting_schedule_retains_last_measured_fleet(self):
        from playwright.sync_api import expect
        cfg = self.engine.cfg.get()
        cfg["schedule"]["enabled"] = True
        for d in cfg["devices"]:
            d["enabled"] = False
        self.engine.cfg.save(cfg)
        page = self._open(False)
        expect(page.locator("#schedText")).to_have_text("자동 점검 대기 · 포함 장비 0대")
        expect(page.locator("#runBtn")).to_be_disabled()
        expect(page.locator("#fleetScope")).to_contain_text(re.compile(r"22대 · 측정 \d{4}-\d\d-\d\d \d\d:\d\d"))
        expect(page.locator("#tab-devices .row[data-dev]")).to_have_count(22)
        self.assertFalse(self.errors)

    def test_ack_stale_view_requires_a_new_choice(self):
        from playwright.sync_api import expect
        page = self._open(False)
        page.locator("#vrrpBadge").click()
        button = page.locator('#tab-vrrp [data-ack="bb1"]')
        expect(button).to_be_visible()

        def race(route):
            self.store.add_vrrp([dict(device_id="bb1", device_name="백본 1호기", detected=time.time(),
                                      grp="Vlan301/20", old="Backup", new="Master", source="check")])
            route.continue_()

        page.route("**/api/vrrp/ack", race, times=1)
        page.once("dialog", lambda dialog: dialog.accept())
        button.click()
        expect(page.locator('#tab-vrrp [role="alert"]')).to_contain_text("보류")
        expect(page.locator("#tab-vrrp tbody tr").first).to_contain_text("Vlan301/20")
        expect(button).to_be_enabled()
        self.assertEqual(self.store.vrrp_unacked(), 303)
        self.assertEqual(self.store.baselines(), self.before)
        self.assertEqual(self.rechecks, [])
        self.assertEqual(len(self.acks), 1)
        self.assertFalse(self.errors)

    def test_status_filter_and_collapsible_diagram(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen
        from nc.demo import INCIDENT_AT
        # The second incident check also shows a WLC link event.
        self.engine.driver.index = INCIDENT_AT + 1
        self.assertIsNotNone(self.engine.run_blocking("manual"))
        page = self._open(False, pending=304)
        page.set_viewport_size({"width":1280, "height":720})
        status = page.get_by_role("button", name="장애 1대 보기")
        expect(status).to_be_visible(timeout=3500)
        scope = page.locator(".check-scope").first
        self.assertFalse(scope.evaluate("el => el.open"))
        scope.locator("summary").click()
        self.assertTrue(scope.evaluate("el => el.open"))
        scope.locator("summary").click()
        meter = page.locator("#deviceList .meter-top span").first
        expect(meter).to_have_css("position", "absolute")
        expect(page.locator('#topo [data-device="bb3"]')).to_contain_text("장애")
        page.evaluate("window.scrollTo(0,0)")
        page.locator("#foldTopo").wait_for()
        acceptance_screen(page, "ux-03-fleet.png")
        search = page.locator("#deviceSearch")
        search.fill("WLC")
        expect(page.locator("#searchCount")).to_have_text("검색 결과 8대")
        status.click()
        expect(search).to_have_value("")
        expect(page.locator("#tab-devices .row[data-dev]")).to_have_count(1)
        expect(page.locator('#tab-devices .row[data-dev="bb3"]')).to_be_focused()
        page.get_by_role("button", name="WLC 검색 복원").click()
        expect(search).to_be_focused()
        expect(search).to_have_value("WLC")
        expect(page.locator("#tab-devices .row[data-dev]")).to_have_count(8)
        status.click()
        search.fill("WLC")
        expect(page.locator("#searchCount")).to_have_text("검색 결과 0대")
        expect(page.locator("#restoreDeviceSearch")).to_have_count(0)
        page.get_by_role("button", name="검색 초기화").click()
        expect(page.locator('#tab-devices .row[data-dev="bb3"]')).to_be_visible()
        page.get_by_role("button", name="전체 22대 보기").click()
        expect(page.locator("#tab-devices .row[data-dev]")).to_have_count(22)
        page.get_by_role("button", name="구성도 접기").click()
        expect(page.locator("#topo")).to_be_hidden()
        acceptance_screen(page, "ux-03-list.png")
        page.get_by_role("button", name="구성도 펼치기").click()
        expect(page.locator("#topo")).to_be_visible()
        page.locator('.tabs [data-tab="cluster"]').click()
        cluster = page.locator("#tab-cluster")
        expect(cluster.locator('[data-dev="wlc2"]')).to_contain_text("재부팅 감지")
        link = cluster.locator('[data-dev="wlc7"]')
        expect(link.locator(".badge")).to_have_text("주의")
        expect(link).to_contain_text("GE0/0/1 링크 +4")
        expect(link.locator("td:last-child .cbar")).to_be_visible()
        link.scroll_into_view_if_needed()
        acceptance_screen(page, "ux-05-wlc.png")
        page.set_viewport_size({"width": 390, "height": 844})
        self._width(page)
        link.scroll_into_view_if_needed()
        expect(link.locator(".cluster-issue")).to_be_in_viewport(ratio=1)
        link.get_by_role("button", name="WLC-OUT-03 상세 보기").press("Enter")
        expect(page.locator("#drawerTitle")).to_contain_text("WLC-OUT-03")
        self.assertFalse(self.errors)

    def test_wlc_membership_fallback_is_context_not_a_connection_type_warning(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        original = self.engine.driver._aruba

        def fallback(device_id, device, command):
            if device.get("cluster") != "IN" or command != "show lc-cluster group-membership":
                return original(device_id, device, command)
            if device_id == "wlc1":
                return "unsupported output"
            table = ["Type IPv4 Address    Priority Connection-Type STATUS",
                     "---- --------------- -------- --------------- ------"]
            for i in range(1, 5):
                kind, conn = ("self", "N/A") if i == 2 else ("peer", "L2-Connected")
                role = "Leader" if i == 1 else "Member"
                ip = f"198.51.100.1{i}"
                table.append(f"{kind} {ip:<15}      128 {conn:>15} CONNECTED ({role})")
            return "\n".join(table)

        with patch.object(self.engine.driver, "_aruba", fallback):
            self.assertIsNotNone(self.engine.run_blocking("manual"))
        page = self._open(False, self.store.vrrp_unacked())
        page.locator('.tabs [data-tab="cluster"]').click()
        group = page.locator("#tab-cluster .group").filter(has_text="WLC IN 클러스터")
        expect(group).to_contain_text("멤버 조회 장비 변경 · WLC-IN-01 → WLC-IN-02")
        expect(group).to_contain_text("분배 조회 WLC-IN-01")
        expect(group.locator(".stat").last).to_contain_text("WLC-IN-01")
        expect(group.locator("tbody .badge.ok")).to_have_count(4)
        expect(group).not_to_contain_text("Connection-Type 변화")
        self._width(page)
        page.set_viewport_size({"width": 1280, "height": 900})
        group.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
        acceptance_screen(page, "wlc-membership-fallback.png")
        self.assertFalse(self.errors)

    def test_wlc_conflicting_leaders_and_unregistered_peer_coverage(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        original = self.engine.driver._aruba

        def mixed(device_id, device, command):
            output = original(device_id, device, command)
            if device.get("cluster") == "IN":
                if command == "show lc-cluster group-membership":
                    output = output.replace("CONNECTED (Member", "CONNECTED (Leader", 1)
                    output += "\npeer 198.51.100.99       128    L2-Connected CONNECTED (Member)"
                if command == "show lc-cluster load distribution client":
                    output = output.split("Total:")[0] + "Total: Active Clients 5000"
            return output

        with patch.object(self.engine.driver, "_aruba", mixed):
            self.assertIsNotNone(self.engine.run_blocking("manual"))
        page = self._open(False, self.store.vrrp_unacked())
        conflict = "Leader 2대 보고 · 역할 확인 필요 · WLC-IN-01, WLC-IN-02"
        missing = "198.51.100.99 미수집 (미등록 멤버)"
        coverage = "총인원 수집 2/2 · IN 분배 수집 4/5대"
        for detail in (conflict, missing, coverage):
            expect(page.locator("#verdictMeta")).to_contain_text(detail)
        self._width(page)
        page.locator('.tabs [data-tab="cluster"]').click()
        expect(page.locator("#tab-cluster > .cluster-coverage")).to_contain_text(coverage)
        group = page.locator("#tab-cluster .group").filter(has_text="WLC IN 클러스터")
        expect(group.locator(".stat").first).to_contain_text("5,000")
        expect(group.locator(".stat").last).to_contain_text("역할 확인 필요")
        expect(group).to_contain_text(conflict)
        expect(group).to_contain_text(missing)
        expect(group.locator("tbody tr")).to_have_count(4)
        self._width(page)
        page.set_viewport_size({"width": 1280, "height": 1080})
        group.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
        acceptance_screen(page, "wlc-leader-distribution-coverage.png")
        self.assertFalse(self.errors)

    def test_impossible_client_total_shows_both_counts_and_pending_recovery(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        original = self.engine.driver._aruba
        def load(device_id, device, command):
            if device.get("cluster") == "IN" and command == "show lc-cluster load distribution client":
                rows = [f"198.51.100.1{i}  {n}  30" for i, n in enumerate((5, 100, 100, 100), 1)]
                return "\n".join(rows + [f"Total: Active Clients {reported}"])
            return original(device_id, device, command)

        with patch.object(self.engine.driver, "_aruba", load):
            for reported in (305, 0):
                self.assertIsNotNone(self.engine.run_blocking("manual"))
        page = self._open(False, self.store.vrrp_unacked())
        page.locator('.tabs [data-tab="cluster"]').click()
        group = page.locator("#tab-cluster .group").filter(has_text="WLC IN 클러스터")
        expect(group.locator(".stat").first).to_contain_text("확인 불가")
        expect(group).to_contain_text("합계 불일치 · 장비 보고 0명 / 행 합계 305명")
        expect(group.locator('tr[data-dev="wlc1"]')).to_contain_text("복구 미확인")
        self._width(page)
        page.set_viewport_size({"width": 1280, "height": 900})
        group.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
        acceptance_screen(page, "wlc-total-mismatch.png")
        self.assertFalse(self.errors)

    def test_partial_client_cells_keep_real_measurements_and_hold_recovery(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        original = self.engine.driver._aruba
        def load(device_id, device, command):
            if device.get("cluster") == "IN" and command == "show lc-cluster load distribution client":
                return "\n".join(f"198.51.100.1{i} {value}" for i, value in enumerate(values, 1))
            return original(device_id, device, command)

        with patch.object(self.engine.driver, "_aruba", load):
            for values in (("5 30", "100 12", "100 30", "100 30"), ("0 -", "- 12", "100 30", "100 30")):
                self.assertIsNotNone(self.engine.run_blocking("manual"))
        page = self._open(False, self.store.vrrp_unacked())
        page.locator('.tabs [data-tab="cluster"]').click()
        group = page.locator("#tab-cluster .group").filter(has_text="WLC IN 클러스터")
        expect(group.locator(".stat").first).to_contain_text("확인 불가 · 3/4대 수집")
        expect(group).not_to_contain_text("목록에 없음")
        expect(group.locator('tr[data-dev="wlc1"]')).to_contain_text("복구 미확인")
        for key, values in (("wlc1", ["0", "미수집"]), ("wlc2", ["미수집", "12"])):
            expect(group.locator(f'tr[data-dev="{key}"] .client-series b')).to_have_text(values)
        self._width(page)
        page.set_viewport_size({"width": 1280, "height": 900})
        group.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
        acceptance_screen(page, "wlc-partial-distribution.png")
        self.assertFalse(self.errors)

    def test_partial_cluster_and_missing_admin_evidence_on_remote(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        original = self.engine.driver._aruba
        def partial(device_id, device, command):
            if device.get("cluster") == "OUT" and command in (
                    "show lc-cluster load distribution client", "show lc-cluster group-membership"):
                return "unsupported output"
            if command == "show switches" or (device_id == "wlc7" and "radius statistics" in command):
                return "unsupported output"
            return original(device_id, device, command)

        with patch.object(self.engine.driver, "_aruba", partial):
            rid = self.engine.run_blocking("manual")
        run = self.store.get_run(rid)
        active = next(c["total_active"] for c in run["summary"]["clusters"] if c["name"] == "IN")
        self.assertIsInstance(active, int)
        page = self._open(True, self.store.vrrp_unacked())
        expected = f"Active Client {active:,}명 · 2개 클러스터 중 1개 수집 · OUT 확인 불가"
        expect(page.locator("#verdictMeta")).to_contain_text(expected, timeout=3000)
        coverage = page.locator("#verdictCoverage")
        expect(coverage).to_be_visible()
        expect(coverage).to_contain_text("MM 보고 확인 불가")
        self._width(page)
        page.locator('.tabs [data-tab="cluster"]').click()
        cluster = page.locator("#tab-cluster")
        expect(cluster).to_contain_text(expected)
        for group in ("IN", "OUT"):
            section = cluster.locator(".group").filter(has_text=f"WLC {group} 클러스터")
            expect(section.locator(".cluster-coverage.partial")).to_contain_text("MM 보고 확인 불가")
        self.assertTrue(all(d["status"] == "ok" for d in run["devices"].values()
                            if d.get("cluster") == "IN" and d["role"] == "WLC"))
        outside = cluster.locator(".group").filter(has_text="WLC OUT 클러스터")
        expect(outside.locator(".stat").nth(0)).to_contain_text("확인 불가")
        expect(outside.locator(".stat").nth(1)).to_contain_text("확인 불가")
        expect(outside.locator(".stat").nth(2)).to_contain_text("확인 불가")
        self._width(page)
        page.set_viewport_size({"width": 1280, "height": 900})
        cluster.evaluate("el => window.scrollBy({top:el.getBoundingClientRect().top - 135,behavior:'instant'})")
        page.wait_for_function("Math.abs(document.querySelector('#tab-cluster').getBoundingClientRect().top - 135) < 3")
        acceptance_screen(page, "reliability-wlc.png")
        expect(page.locator('.tabs [data-tab="admin"]')).to_contain_text("확인 불가 1대")
        page.locator('.tabs [data-tab="admin"]').click()
        expect(page.locator("#adminCoverage")).to_contain_text("대상 20대 중 19대 확인 · 확인 불가 1대")
        expect(page.locator("#adminCoverage")).to_contain_text("해당 없음 2대")
        acceptance_screen(page, "observation-ports.png")
        gap = page.locator('[data-admin-gap="wlc7"]')
        expect(gap).to_be_visible()
        expect(gap.locator("..")).to_contain_text("RADIUS · 출력 해석 불가")
        expect(page.locator("#adminClearAll, [data-clear]:visible")).to_have_count(0)
        page.set_viewport_size({"width": 390, "height": 844})
        self._width(page)
        gap.scroll_into_view_if_needed()
        acceptance_screen(page, "reliability-ports-mobile.png")
        gap.press("Enter")
        expect(page.locator("#drawerTitle")).to_contain_text("WLC-OUT-03")
        expect(page.locator("#drawer")).to_contain_text("출력 해석 불가")
        self.assertFalse(self.errors)

        # A second recording supplies only membership and a malformed IFNET log.
        # All observations, including the last successful poll, come from the app.
        members = [m for m in run["summary"]["cluster"] if m["cluster"] == "IN"]
        table = "IP Address       Connection-Type\n----------       ---------------\n"
        table += "\n".join(f"{m['ip']:<17}{m['conn']}" for m in members)
        comware = self.engine.driver._comware

        def legacy(device_id, device, command):
            if device.get("cluster") == "IN" and command == "show lc-cluster group-membership":
                return table
            return original(device_id, device, command)

        def bad_log(device_id, device, command):
            if device_id == "bb1" and command == "show logbuffer reverse | inc ifnet":
                return "%Oct 22 13:12:45 2026 BB IFNET/3/PHY_UPDOWN: unreadable payload"
            return comware(device_id, device, command)

        with patch.object(self.engine.driver, "_aruba", legacy), patch.object(self.engine.driver, "_comware", bad_log):
            observed = self.engine.run_blocking("manual")
        self.assertIsNotNone(observed)
        page.set_viewport_size({"width": 1280, "height": 900})
        page.reload()
        expect(coverage).to_contain_text("연결 상태 미제공 4대")
        expect(coverage).not_to_contain_text("MM 보고 확인 불가")
        expect(page.locator("#verdictState")).not_to_have_text("모두 정상")
        ifnet = coverage.locator('button[data-coverage-device="bb1"]')
        expect(ifnet).to_contain_text("포트 변동(IFNET) 확인 불가 1대")
        acceptance_screen(page, "observation-verdict-coverage.png")
        ifnet.click()
        expect(page.locator("#drawerTitle")).to_contain_text(run["devices"]["bb1"]["name"])
        expect(page.locator("#drawerContent")).to_contain_text("IFNET 확인 불가")
        page.locator("#drawer .drawer-head [data-close]").click()
        expect(page.locator("#drawer")).to_have_attribute("aria-hidden", "true")
        page.locator('.tabs [data-tab="cluster"]').click()
        inside = cluster.locator(".group").filter(has_text="WLC IN 클러스터")
        expect(inside.locator(".stat").nth(1)).to_contain_text("상태 미제공 4대")
        expect(inside.locator("tbody tr").first).to_contain_text("멤버 등록 확인 · 연결 상태 미제공")
        inside.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
        acceptance_screen(page, "observation-legacy-wlc.png")
        page.locator('.tabs [data-tab="admin"]').click()
        page.locator('[data-admin-gap="bb1"]').first.click()
        detail = page.locator("#drawerContent")
        expect(detail).to_contain_text("IFNET 확인 불가")
        expect(detail).to_contain_text("마지막 정상 수집")
        expect(detail).not_to_contain_text("신규 IFNET 변동 없음")
        detail.get_by_text("IFNET 확인 불가", exact=False).first.scroll_into_view_if_needed()
        page.locator("#drawer").evaluate("el => Promise.all(el.getAnimations().map(a => a.finished))")
        acceptance_screen(page, "observation-ifnet.png")
        self.assertFalse(self.errors)

    def test_search_filters_events_and_selected_report(self):
        from playwright.sync_api import expect
        from tests.product_browser import acceptance_screen

        old = self.store.get_run()
        row = old["devices"]["bb1"]
        self.engine.run_blocking("manual")
        now = time.time()
        self.store.add_events([
            (now, old["id"], "bb1", "warn", "new", "이전 장비 확인"),
            (now, None, "bb1", "info", "admin", "회차 없는 기록"),
            (now, old["id"], "missing", "info", "admin", "결과 없는 기록"),
        ])
        page = self._open(False)
        search = page.get_by_role("searchbox", name="장비명 또는 IP 검색")
        status = page.locator("#verdictStats [data-status]").first
        status.click()
        search.fill("absent-device")
        expect(search).to_be_focused()
        expect(page.locator("#searchCount")).to_have_text("검색 결과 0대")
        expect(page.locator("#clearDeviceFilter")).to_be_visible()
        page.locator("#clearSearch").click()
        expect(search).to_be_focused()
        expect(page.locator("#deviceList .row[data-dev]").first).to_be_visible()
        page.locator("#clearDeviceFilter").click()
        search.fill("wlc-in-01")
        expect(page.locator("#deviceList .meter-top span").first).to_have_css("position", "static")
        expect(page.locator("#deviceList .row[data-dev]")).to_have_count(1)
        expect(page.locator("#deviceList")).to_contain_text("WLC-IN-01")
        self._width(page)
        acceptance_screen(page, "search-mobile.png")
        page.set_viewport_size({"width":1280, "height":720})
        search.fill(row["host"])
        page.locator('#deviceList .row[data-dev="bb1"]').click()
        page.locator("#detail-trend").click()
        last = self.store.trend("bb1", 0)[-1]
        stamp = time.localtime(last["t"])
        measured = f"{stamp.tm_mon}/{stamp.tm_mday} " + time.strftime("%H:%M", stamp)
        drawer = page.locator("#drawerContent")
        for hours in (24, 168):
            if hours == 168:
                drawer.locator('[data-h="168"]').click()
            expect(drawer.locator(f'[data-h="{hours}"].primary')).to_be_visible()
            for metric in ("cpu", "mem"):
                chart = drawer.locator(f'.trend-box .trend-chart[data-metric="{metric}"]')
                expect(chart.locator("svg")).to_be_visible()
                expect(chart).to_contain_text(f"마지막 측정 회차 {measured} · {last[metric]:g}%")
                expect(chart).not_to_contain_text(re.compile("미수집|제외"))
        expect(drawer.locator('[data-h="168"]')).to_be_focused()
        page.keyboard.press("Escape")
        expect(page.locator("#drawer")).to_have_attribute("aria-hidden", "true")
        expect(page.locator("#verdictRecent button", has_text="결과 없는 기록")).to_have_count(0)
        page.locator("#verdictRecent button", has_text="이전 장비 확인").press("Enter")
        expect(page.locator("#drawerTitle")).to_contain_text(row["name"])
        expect(page.locator("#drawerSub")).to_contain_text(row["host"])
        expect(page.locator("#detail-diag")).to_be_hidden()
        date = time.strftime("%Y-%m-%d %H:%M", time.localtime(old["started"]))
        expect(page.locator("#excelLabel")).to_contain_text(date)
        expect(search).to_have_value("")
        page.keyboard.press("Escape")
        page.locator('[data-tab="history"]').click()
        expect(page.locator(".events button", has_text="회차 없는 기록")).to_have_count(0)
        expect(page.locator(".events button", has_text="결과 없는 기록")).to_have_count(0)
        expect(page.locator(".events")).to_contain_text("회차 없는 기록")
        page.locator(".events button", has_text="이전 장비 확인").click()
        expect(page.locator("#drawerTitle")).to_contain_text(row["name"])
        self.assertEqual(self.errors, [])

    def test_history_keeps_names_and_selected_run_visible_across_48_columns(self):
        from playwright.sync_api import expect

        sample = self.store.get_run()
        for index in range(50):
            started = sample["started"] + index + 1
            latest = self.store.save_run(started, started, "auto", sample, {}, None)
        page = self._open(False)
        for width in (390, 1280):
            page.set_viewport_size({"width": width, "height": 844})
            page.locator('[data-tab="history"]').click()
            view = page.locator(".history-scroll")
            expect(view.locator(".cell")).to_have_count(48 * len(sample["devices"]))
            view.evaluate("el => window.scrollBy(0, el.getBoundingClientRect().top - 260)")
            expect(view.locator(".lab").first).to_be_in_viewport(ratio=1)
            expect(view.locator(".cell.sel").first).to_be_in_viewport(ratio=1)
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{latest} ·")
            self.assertTrue(view.evaluate("""el => {
              const name = el.querySelector('.lab').getBoundingClientRect();
              const box = el.getBoundingClientRect();
              return el.scrollLeft > 0 && name.left >= box.left && name.right <= box.right;
            }"""))
            view.locator(f'[data-run="{latest - 1}"]').first.click()
            expect(page.locator(".report-run")).to_contain_text(f"회차 #{latest - 1} ·")
            expect(view.locator(".lab").first).to_be_in_viewport(ratio=1)
            page.locator("#backLatest").click()
            expect(page.locator("#historyBanner")).to_be_hidden()
        self.assertFalse(self.errors)

    def test_local_menu_and_vrrp_history(self):
        self._journey(remote=False)

    def test_signed_in_remote_menu_and_vrrp_history(self):
        self._journey(remote=True)

    def test_partial_cpu_slot_is_not_a_healthy_fleet_maximum(self):
        from playwright.sync_api import expect
        from tests.test_target_observations import cpu
        from tests.product_browser import acceptance_screen
        original = self.engine.driver._comware

        def sample(did, device, command):
            if did == "bb1" and "cpu" in command:
                return cpu(value)
            if did == "bb1" and "memory" in command:
                return ("Slot Total Used Free FreeRatio\n1 100000 20000 80000 80%"
                        + ("\n2 100000 90000 10000 10%" if value is not None else ""))
            return original(did, device, command)

        with patch.object(self.engine.driver, "_comware", sample):
            for value in (95, None):
                self.assertIsNotNone(self.engine.run_blocking("manual"))
        page = self._open(False, self.store.vrrp_unacked())
        page.set_viewport_size({"width": 1280, "height": 800})
        row = page.locator('#deviceList .row[data-dev="bb1"]')
        expect(row.locator(".meter").first).to_contain_text("일부 수집")
        expect(row.locator(".spark .l-cpu.partial")).to_have_count(1)
        expect(row.locator(".meter").last).to_contain_text("메모리")
        expect(row.locator(".meter").last).to_contain_text("일부 수집")
        expect(row.locator(".spark .l-mem.partial")).to_have_count(1)
        row.click()
        page.locator("#detail-trend").click()
        chart = page.locator('.trend-chart[data-metric="cpu"]')
        for phrase in ("일부 수집", "마지막 전체 측정", "슬롯 1/0 7%", "슬롯 2/0 미수집"):
            expect(chart).to_contain_text(phrase)
        expect(chart.locator(".partial")).to_have_count(1)
        memory = page.locator('.trend-chart[data-metric="mem"]')
        for phrase in ("일부 수집", "마지막 전체 측정", "슬롯 1 20%", "슬롯 2 미수집"):
            expect(memory).to_contain_text(phrase)
        expect(memory.locator(".partial")).to_have_count(1)
        acceptance_screen(page, "partial-cpu.png")
        page.keyboard.press("Escape")
        page.locator('[data-tab="history"]').click()
        current = page.locator(".history-scroll .cell.sel").first
        expect(current).to_have_attribute("aria-label", re.compile("CPU 일부 수집.*메모리 일부 수집"))
        self.assertFalse(self.errors)
