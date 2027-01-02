"""Run the installed HTTP and UI boundary on ephemeral loopback, with synthetic devices."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from nc.server import App, serve
from nc.local_session import LocalSession
from tests.product_browser import BROWSER_SELECTED, launch_options
from tests.test_vrrp_stability import make


class LocalFixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.engine, _ = make(self.root)
        self.addCleanup(self.engine.store.close)
        self.addCleanup(self.engine.stop)
        self.app = App(self.engine, Path(__file__).resolve().parents[1] / "web", version="fixture")
        self.app.web_mode = self.app.tray_available = True
        self.session = self.app.local_session = LocalSession(self.root / "state")
        self.httpd = serve(self.app, "127.0.0.1", 0)
        self.addCleanup(self.httpd.server_close)
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        self.addCleanup(self.httpd.shutdown)
        self.host = f"127.0.0.1:{self.httpd.server_port}"
        self.origin = "http://" + self.host

    def request(self, path, *, post=False, token=None, origin=None, host=None, extra=(), payload=b"{}"):
        request = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=5)
        try:
            request.putrequest("POST" if post else "GET", path, skip_host=True)
            request.putheader("Host", host or self.host)
            if token:
                request.putheader("X-NC-Token", token)
            if origin:
                request.putheader("Origin", origin)
            if post:
                request.putheader("Content-Length", str(len(payload)))
                request.putheader("Content-Type", "application/json")
            for name, field in extra:
                request.putheader(name, field)
            request.endheaders(payload if post else None)
            response = request.getresponse()
            return response.status, response.read()
        finally:
            request.close()

    def exchange(self, ticket):
        return self.request("/api/local-session", post=True, origin=self.origin,
                            extra=[("X-NC-Launch", ticket)])


class LocalAPI(LocalFixture):
    def test_only_the_granted_browser_can_read_and_modify(self):
        self.assertGreater(self.httpd.server_port, 0)
        with self.assertRaises(ValueError):
            serve(self.app, "0.0.0.0", 0)
        status, shell = self.request("/")
        self.assertEqual(status, 200)
        self.assertNotIn(self.app.token.encode(), shell)
        self.assertNotIn(b"__NC_TOKEN__", shell)
        self.assertIn(b"local-session.js", shell)
        for path in ("/api/state", "/api/version", "/report?id=1&t="+self.app.token,
                     "/report.xlsx?id=1", "/device-images/test.png"):
            self.assertEqual(self.request(path)[0], 403)
        grant = self.session.issue()
        self.assertEqual(self.request("/api/state", token=grant)[0], 403)
        status, data = self.exchange(grant)
        self.assertEqual(status, 200)
        token = json.loads(data)["token"]
        self.assertEqual(self.request("/api/state", token=token)[0], 200)
        self.assertEqual(self.exchange(grant)[0], 403)
        refresh = json.loads(data)["reload"]
        self.assertEqual(self.request("/api/state", token=refresh)[0], 403)
        self.assertEqual(self.exchange(refresh)[0], 200)
        self.assertEqual(self.exchange(refresh)[0], 403)
        wrong = "http://127.0.0.1:1"
        for fields in ({"origin": wrong}, {"host": "127.0.0.1:1"},
                       {"extra": [("Host",self.host)]}, {"extra": [("X-NC-Token",token)]},
                       {"extra": [("Sec-Fetch-Site","cross-site")]}):
            self.assertEqual(self.request("/api/state",token=token, **fields)[0], 403)
        with patch("nc.remote.open_firewall") as firewall:
            for path in ("/api/remote/firewall", "/api/remote/password", "/api/focus", "/api/bye"):
                self.assertEqual(self.request(path, post=True, origin=self.origin, token=token)[0], 404)
                self.assertEqual(self.request(path+";x", post=True, origin=self.origin, token=token)[0], 403)
                self.assertEqual(self.app.handle_post(path, {})[0], 404)
            firewall.assert_not_called()
        self.assertEqual(self.request("/api/config", post=True, origin=self.origin, token=token,
                                      payload=b'{"remote":{"enabled":true}}')[0], 400)
        for origin in ("null", None, wrong):
            self.assertEqual(self.request("/api/quit", post=True, origin=origin, token=token)[0], 403)
        self.assertEqual(self.request("/api/quit", post=True, origin=self.origin,
                                      extra=[("Origin", self.origin)], token=token)[0], 403)
        self.assertFalse(self.session.stopped.is_set())

    def test_session_ticket_expiry_and_competing_claims(self):
        clock = [9]
        session = LocalSession(self.root, clock=lambda: clock[0])
        grant = session.issue()
        clock[0] += 61
        self.assertIsNone(session.exchange(grant))
        grant = session.issue()
        self.assertIsNone(self.session.exchange(grant))
        results = []
        threads = [threading.Thread(target=lambda: results.append(session.exchange(grant))) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(bool(r) for r in results), 1)

    def test_quit_refuses_busy_commit_then_rejects_further_calls(self):
        def quit():
            return self.request("/api/quit", token=self.app.token, post=True, origin=self.origin)[0]
        with patch.object(self.engine, "running", True):
            self.assertEqual(quit(), 409)
        self.assertFalse(self.engine._stop.is_set())
        self.assertTrue(self.session.enter())
        self.assertEqual(quit(), 409)
        self.session.leave()
        self.assertEqual(quit(), 200)
        self.assertTrue(self.session.stopped.is_set())
        self.assertFalse(self.engine.start_check("manual"))
        self.assertEqual(self.request("/api/state", token=self.app.token)[0], 503)

    def test_reports_require_session_and_valid_identifier(self):
        run = self.engine.run_blocking("manual")
        for path in ("/report", "/report.xlsx"):
            for suffix in ("?id=bad", "?id=1&id=2", "?id=-1", "?id=2&t=token"):
                self.assertEqual(self.request(path + suffix, token=self.app.token)[0], 400)
            self.assertEqual(self.request(f"{path}?id={run}", token=self.app.token)[0], 200)


@unittest.skipUnless(BROWSER_SELECTED, "Select a local Chromium browser or Edge")
class LocalBrowser(LocalFixture):
    def test_offline_reports_wait_for_reconnection_and_keep_selected_run(self):
        from playwright.sync_api import sync_playwright, expect
        from tests.product_browser import acceptance_screen

        old = self.engine.run_blocking("manual")
        latest = self.engine.run_blocking("auto")
        self.assertNotEqual(old, latest)
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        page = browser.new_page(viewport={"width": 1280, "height": 950}, reduced_motion="reduce")
        requests = []
        page.on("request", lambda r: requests.append(urlsplit(r.url).query)
                if urlsplit(r.url).path in ("/report", "/api/open_reports", "/api/excel_open") else None)
        page.goto(f"{self.origin}/#ticket={self.session.issue()}&window=1234567890abcdef")
        page.locator('[data-tab="history"]').click()
        page.locator(f'.cell[data-run="{old}"][data-history-id="bb1"]').click()
        selection = page.locator(".report-run")
        expect(selection).to_contain_text(f"회차 #{old} ·")
        actions = [page.locator(selector) for selector in
                   ("#excelBtn", "[data-reports]", "[data-local-report=open]", "[data-local-report=save]")]
        page.route("**/api/state", lambda route: route.abort())
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        for action in actions:
            expect(action).to_be_disabled(timeout=2500)
            action.evaluate("button => button.click()")
        expect(page.locator("#historyRuns")).to_contain_text("연결되면 보고서를 다시 열거나 저장할 수 있습니다")
        expect(selection).to_contain_text(f"회차 #{old} ·")
        self.assertEqual(requests, [])
        selection.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
        acceptance_screen(page, "history-reports-offline.png")
        page.unroute("**/api/state")
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        for action in actions:
            expect(action).to_be_enabled()
        expect(selection).to_contain_text(f"회차 #{old} ·")
        expect(page.locator("#historyRuns")).not_to_contain_text("연결되면 보고서")
        with page.expect_download() as download:
            actions[-1].click()
        self.assertTrue(download.value.suggested_filename.endswith(".html"))
        self.assertGreater(download.value.path().stat().st_size, 100)
        self.assertEqual(requests, [f"id={old}&download=1"])

    def test_stale_window_cannot_remove_a_replaced_shared_account(self):
        from playwright.sync_api import sync_playwright, expect
        from nc.credentials import Credential
        self.engine.demo = False
        self.engine.creds.set("shared", Credential("operator-A", "first"), False)
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))

        def open_settings(marker):
            page = browser.new_page()
            page.goto(f"{self.origin}/#ticket={self.session.issue()}&window={marker:016d}")
            page.locator('[data-tab="settings"]').click()
            expect(page.locator("#user-shared")).to_have_value("operator-A")
            return page

        a, b = open_settings(12), open_settings(34)
        a.locator("#sSite").fill("유지할 사업장")
        a.locator("#pass-shared").fill("uncommitted")
        b.locator("#user-shared").fill("operator-B")
        b.locator("#pass-shared").fill("replacement")
        b.get_by_role("button", name="계정 저장", exact=True).click()
        expect(b.locator(".cred-head")).to_contain_text("operator-B")
        clear = a.get_by_role("button", name="계정 지우기", exact=True)
        if clear.is_enabled():  # A may already know about the conflict after a poll.
            clear.click(timeout=3000)
        expect(a.locator(".cred")).to_contain_text("다른 창에서")
        expect(clear).to_be_disabled()
        expect(a.get_by_role("button", name="계정 저장", exact=True)).to_be_disabled()
        self.assertEqual(self.engine.creds.get(), Credential("operator-B", "replacement"))
        a.locator("[data-reload-account]").click()
        expect(a.locator("#user-shared")).to_have_value("operator-B")
        expect(a.locator("#pass-shared")).to_have_value("")
        expect(a.locator("#sSite")).to_have_value("유지할 사업장")
        expect(clear).to_be_enabled()

    def test_installed_login_reload_reports_and_browser_close(self):
        from playwright.sync_api import sync_playwright, expect
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        errors = []
        page = browser.new_page()
        page.on("pageerror", lambda err: errors.append(str(err)))
        outgoing = []
        page.on("request", lambda r: outgoing.append(r.url))
        marker = "abcdef0123456789"
        page.goto(f"{self.origin}/#ticket={self.session.issue()}&window={marker}")
        expect(page.locator("#appVer")).to_contain_text("fixture")
        self.assertEqual(page.url, self.origin + "/")
        self.assertIn("[NC-" + marker + "]",page.title())
        page.locator('[data-tab="settings"]').click()
        expect(page.locator("#remoteCard")).to_have_count(0)
        page.locator("#sSite").fill("설치형 센터")
        with page.expect_response("**/api/config") as saved:
            page.locator("#saveCfg").click()
        self.assertTrue(saved.value.ok)
        expect(page.locator("#siteName")).to_have_text("설치형 센터")
        with page.expect_response("**/api/theme") as update:
            page.locator("#themeBtn").click()
        self.assertTrue(update.value.ok)
        theme = self.session.theme()
        self.assertIn(theme, ("light", "dark"))
        page.reload()
        expect(page.locator("#appVer")).to_contain_text("fixture")
        self.assertEqual(page.locator("html").get_attribute("data-theme"), theme)
        self.assertIn("[NC-" + marker + "]", page.title())
        self.assertFalse(any("ticket=" in urlsplit(url).query for url in outgoing))
        page.close()
        self.assertFalse(self.session.stopped.is_set())
        self.assertIsNotNone(self.engine.run_blocking("manual"))
        tab = browser.new_page()
        tab.on("pageerror", lambda err: errors.append(str(err)))
        tab.on("request", lambda r: outgoing.append(r.url))
        tab.goto(f"{self.origin}/#ticket={self.session.issue()}&window={marker}")
        expect(tab.locator("#appVer")).to_contain_text("fixture")
        tab.locator('[data-tab="history"]').click()
        with tab.expect_download() as download:
            tab.locator("[data-local-report=save]").click()
        self.assertTrue(download.value.suggested_filename.endswith(".html"))
        self.assertGreater(download.value.path().stat().st_size, 100)
        self.assertFalse(any(self.app.token in url for url in outgoing))
        self.assertEqual(errors, [])
        bad = browser.new_page()
        bad.goto(f"{self.origin}/#ticket=expired&window={marker}")
        expect(bad.get_by_role("alert")).to_contain_text("다시 열어")
        self.assertNotIn(marker, bad.title())
        tab.on("dialog", lambda d: d.accept())
        tab.locator("#quitBtn").click()
        expect(tab.get_by_role("heading", name="프로그램을 종료했습니다.")).to_be_visible()
        self.assertTrue(self.session.stopped.is_set())
