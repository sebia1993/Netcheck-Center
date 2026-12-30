"""Real Edge/HTTP regressions for the shipped frontend and backend.

    python -m pip install -r requirements-test.txt
    python tests/windows_browser_check.py

Windows always uses installed Edge. For local checks on another OS, set
NC_TEST_CHROMIUM to an installed Chromium executable. Every case
has an isolated demo configuration, database, memory-only account and loopback
HTTP server. Network faults/delays affect real HTTP responses; app.js is served
unchanged. No scheduler, native notifications, or production devices are used.
The JSON report and failure screenshots contain only these synthetic fixtures.
"""

from __future__ import annotations

import asyncio
from collections import Counter
import copy
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from playwright.async_api import async_playwright, expect

from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore
from nc.demo import DEMO_CONFIG, DemoWorld
from nc.engine import Engine
from nc.secure import redact
from nc.server import App, serve
from nc.store import Store

ARTIFACTS = ROOT / "browser-artifacts"
TIMEOUT = 15_000
BUILD_COMMIT = os.environ.get("GITHUB_SHA", "a" * 40)
BUILD_VERSION = "browser-integration"
LOCAL_CHROMIUM = os.getenv("NC_TEST_CHROMIUM") if sys.platform != "win32" else None


class HeldResponse:
    """An upstream response already captured, but not yet sent to the page."""

    def __init__(self):
        self.ready = asyncio.Event()
        self.release = asyncio.Event()
        self.finished = asyncio.Event()
        self.request = None
        self.payload = None
        self.error = None


class BrowserRecovery(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.page = None
        self.browser_version = ""
        self.page_errors = []
        self.route_errors = []
        self.external_requests = []
        self.requests = Counter()
        self.active_requests = set()
        self.network_changed = asyncio.Event()
        self.held_responses = []
        self.layout = {}
        self.diagnostics = []
        self._browser_failed = False

        temporary = tempfile.TemporaryDirectory(prefix="nc-browser-")
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name)
        config = copy.deepcopy(DEMO_CONFIG)
        config["site_name"] = "Browser regression demo"
        config["schedule"].update(enabled=False, background=False)
        config["report"] = {"excel_auto": False, "notify": False, "open_after": False,
                            "folder": str(self.temp / "reports")}
        config_path = self.temp / "config.json"
        config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        cfg = ConfigStore(config_path, backup=False)
        creds = CredentialStore(persistent=False)
        creds.set("shared", Credential("browser_demo", "synthetic_demo_password"), remember=False)
        self.addCleanup(redact.set_account, None, None)
        world = DemoWorld(speed=0)
        world.devices_provider = lambda: cfg.get()["devices"]
        store = Store(self.temp / "demo.sqlite3")
        self.addCleanup(store._db.close)
        self.engine = Engine(cfg, store, creds, world, demo=True)
        self.engine.reports_dir = self.temp / "reports"
        self.addCleanup(self.engine.stop)
        self.run_time = time.time() - 5 * 60
        self.runs = [self.add_run() for _ in range(3)]
        self.latest = self.runs[-1]
        self.app = App(self.engine, ROOT / "web", version=BUILD_VERSION, build_commit=BUILD_COMMIT)
        self.server = serve(self.app, "127.0.0.1", 0)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.addCleanup(self.close_server)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=5)
        self.assertFalse(self.worker.is_alive(), "fixture HTTP server did not stop")

    def add_run(self):
        self.run_time += 60
        run_id = self.engine.run_blocking("manual", now=self.run_time)
        self.assertIsNotNone(run_id, self.engine.last_error)
        return run_id

    async def asyncSetUp(self):
        playwright = await async_playwright().start()
        self.addAsyncCleanup(playwright.stop)
        options = {"executable_path": LOCAL_CHROMIUM} if LOCAL_CHROMIUM else {"channel": "msedge"}
        browser = await playwright.chromium.launch(headless=True, **options)
        self.browser_version = browser.version
        self.addAsyncCleanup(browser.close)
        context = await browser.new_context(viewport={"width": 1440, "height": 1000},
                                            reduced_motion="reduce", service_workers="block")
        self.addAsyncCleanup(context.close)
        self.page = await context.new_page()
        self.page.set_default_timeout(TIMEOUT)
        self.page.on("pageerror", lambda error: self.page_errors.append(str(error)))
        self.page.on("request", self.record_request)
        self.page.on("requestfinished", self.finish_request)
        self.page.on("requestfailed", self.finish_request)
        await context.route("**/*", self.allow_only_fixture)
        self.addAsyncCleanup(self.capture_failure)
        self.addAsyncCleanup(self.release_pending_responses)

    async def asyncTearDown(self):
        self.assertEqual(self.page_errors, [], "uncaught JavaScript errors")
        self.assertEqual(self.route_errors, [], "HTTP fault injection failed")
        self.assertEqual(self.external_requests, [], "frontend requested an external resource")

    async def allow_only_fixture(self, route):
        if route.request.url.startswith(self.base_url + "/"):
            await route.continue_()
        else:
            # The demo UI is offline-capable; fail closed if it gains an external dependency.
            self.external_requests.append(urlsplit(route.request.url).netloc)
            await route.abort("blockedbyclient")

    @staticmethod
    def request_key(request):
        parsed = urlsplit(request.url)
        run_id = parse_qs(parsed.query).get("id", [""])[0]
        return parsed.path + (f"?id={run_id}" if run_id else "")

    def record_request(self, request):
        if request.method == "GET" and urlsplit(request.url).path.startswith("/api/"):
            self.requests[self.request_key(request)] += 1
            self.active_requests.add(request)
            self.network_changed.set()

    def finish_request(self, request):
        self.active_requests.discard(request)
        self.network_changed.set()

    async def paint(self):
        # Let response/body promise callbacks and their DOM updates reach a browser
        # rendering boundary. This uses frames, not a fixed sleep or network-idle delay.
        await self.page.evaluate("""() => new Promise(resolve =>
            requestAnimationFrame(() => requestAnimationFrame(resolve)))""")

    async def drain(self, ignored=None):
        """Wait for observed API requests and the resulting render, except a held response."""
        deadline = time.monotonic() + TIMEOUT / 1000
        while True:
            await self.paint()
            active = self.active_requests - ({ignored} if ignored else set())
            if not active:
                return
            self.network_changed.clear()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.fail(f"API requests did not finish: {[self.request_key(r) for r in active]}")
            await asyncio.wait_for(self.network_changed.wait(), timeout=remaining)

    async def open_page(self):
        response = await self.page.goto(self.base_url + "/", wait_until="domcontentloaded")
        self.assertEqual(response.status, 200)
        await self.drain()
        await expect(self.page.locator("#siteName")).to_have_text("Browser regression demo")
        await expect(self.page.locator("#appVer")).to_have_text(f"v{BUILD_VERSION}")
        await expect(self.page.locator("#appVer")).to_have_attribute("title", f"빌드 소스: {BUILD_COMMIT}")
        await self.show_tab("history")

    async def show_tab(self, tab):
        await self.page.locator(f'.tabs [data-tab="{tab}"]').click()
        await expect(self.page.locator(f"#tab-{tab}")).to_be_visible()

    async def refresh(self, ignored=None):
        # Exercise the existing restore-from-minimized event handler, without
        # exposing/replacing closure state or adding production test hooks.
        async with self.page.expect_response(lambda response: urlsplit(response.url).path == "/api/state") as response:
            await self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        await (await response.value).finished()
        await self.drain(ignored)

    async def assert_displayed(self, run_id):
        cells = self.page.locator("#tab-history .cell.sel")
        await expect(cells.first).to_have_attribute("data-run", str(run_id))
        self.assertEqual(set(await cells.evaluate_all("els => els.map(el => el.dataset.run)")), {str(run_id)})

    async def assert_reports_blocked(self):
        await expect(self.page.locator("#excelBtn")).to_be_disabled()
        await expect(self.page.locator('a[href^="/report?"]')).to_have_count(0)

    async def assert_transition(self, displayed, requested, previous_meta=None):
        await self.assert_displayed(displayed)
        if previous_meta is not None:
            await expect(self.page.locator("#verdictMeta")).to_have_text(previous_meta)
        notice = self.page.locator("#runtimeNotice #runtimeText")
        await expect(notice).to_be_visible()
        await expect(notice).to_be_in_viewport(ratio=1)
        await self.page.wait_for_function("""() => document.querySelector('#runtimeNotice').getBoundingClientRect().top
            >= document.querySelector('.bar').getBoundingClientRect().bottom - 1""", timeout=3000)
        await expect(notice).to_contain_text(re.compile(rf"이전 결과 #{displayed}(?!\d)"))
        await expect(notice).to_contain_text(re.compile(rf"#{requested}(?!\d)"))
        await self.assert_reports_blocked()

    async def assert_selected(self, run_id, historical=False):
        await self.assert_displayed(run_id)
        excel = self.page.locator("#excelBtn")
        await expect(excel).to_be_enabled()
        await expect(excel).to_have_attribute("title", re.compile(rf"#{run_id}(?!\d)"))
        await expect(self.page.locator('#tab-history a[download], #tab-history a[href*="download=1"]').first).to_have_attribute(
            "href", f"/report?id={run_id}&download=1&t={self.app.token}")
        await expect(self.page.locator('#tab-history a[href^="/report?"]:not([href*="download=1"])')).to_have_attribute(
            "href", f"/report?id={run_id}&t={self.app.token}")
        if historical:
            await expect(self.page.locator("#historyBanner")).to_be_visible()
        else:
            await expect(self.page.locator("#historyBanner")).to_be_hidden()

    async def fail_requests(self, path, *, run_id=None, network_error=False):
        control = {"failing": True, "injected": 0}

        async def handler(route):
            selected = run_id is None or parse_qs(urlsplit(route.request.url).query).get("id") == [str(run_id)]
            if selected and control["failing"]:
                control["injected"] += 1
                if network_error:
                    await route.abort("failed")
                else:
                    await route.fulfill(status=503, json={"error": "synthetic temporary HTTP failure"})
            else:
                await route.continue_()

        await self.page.route(self.base_url + path + "*", handler)
        return control

    async def hold_next(self, path, *, run_id=None, fail=False):
        held = HeldResponse()
        self.held_responses.append(held)

        async def handler(route):
            selected = run_id is None or parse_qs(urlsplit(route.request.url).query).get("id") == [str(run_id)]
            if held.request is not None or not selected:
                await route.continue_()
                return
            held.request = route.request
            try:
                response = await route.fetch()
                if response.status != 200:
                    raise AssertionError(f"upstream response was {response.status}")
                held.payload = await response.json()
                held.ready.set()
                await held.release.wait()
                if fail:
                    await route.fulfill(status=503, json={"error": "synthetic delayed HTTP failure"})
                else:
                    await route.fulfill(response=response)
                await response.dispose()
            except Exception as exc:
                held.error = str(exc)
                self.route_errors.append(held.error)
                held.ready.set()
            finally:
                held.finished.set()

        await self.page.route(self.base_url + path + "*", handler)
        return held

    async def wait_held(self, held):
        await asyncio.wait_for(held.ready.wait(), timeout=TIMEOUT / 1000)
        self.assertIsNone(held.error)

    async def release_held(self, held):
        held.release.set()
        await asyncio.wait_for(held.finished.wait(), timeout=TIMEOUT / 1000)
        self.assertIsNone(held.error)
        await self.drain()

    async def release_pending_responses(self):
        for held in self.held_responses:
            held.release.set()
        for held in self.held_responses:
            if held.request is not None:
                try:
                    await asyncio.wait_for(held.finished.wait(), timeout=5)
                except TimeoutError:
                    self.diagnostics.append("held response cleanup timed out")

    async def capture_failure(self):
        if self._browser_failed and self.page and not self.page.is_closed():
            try:
                name = self._testMethodName + ".png"
                await self.page.screenshot(path=str(ARTIFACTS / name), full_page=True, timeout=TIMEOUT)
                self.diagnostics.append(name)
            except Exception as exc:
                self.diagnostics.append(f"screenshot unavailable: {type(exc).__name__}")

    async def test_initial_failure_retries_same_latest_run(self):
        failure = await self.fail_requests("/api/run", run_id=self.latest)
        await self.open_page()
        await expect(self.page.locator("#runtimeNotice")).to_contain_text("최신 점검 결과를 불러오지 못했습니다")
        saved = self.engine.store.get_run(self.latest)
        title = {"crit": "장애 발생", "warn": "주의 필요", "unknown": "일부 확인 불가",
                 "ok": "전체 판정 정상"}[saved["overall"]]
        await expect(self.page.locator("#verdictState")).to_have_text(title)
        await expect(self.page.locator("#verdictLine")).not_to_contain_text("첫 점검")
        await self.assert_reports_blocked()
        self.assertGreaterEqual(failure["injected"], 1)
        reads = self.requests[f"/api/run?id={self.latest}"]
        failure["failing"] = False
        await self.refresh()
        await self.assert_selected(self.latest)
        await expect(self.page.locator("#runtimeNotice")).to_be_hidden()
        await expect(self.page.locator("#verdictStats [data-status]")).not_to_have_count(0)
        self.assertGreater(self.requests[f"/api/run?id={self.latest}"], reads)

    def save_critical_fleet_then_healthy_recheck(self):
        store = self.engine.store
        healthy = store.get_run(self.latest)["devices"]["bb1"]
        self.assertEqual(healthy["status"], "ok")
        cpu = self.engine.driver.cpu
        with patch.object(self.engine.driver, "cpu", lambda device: 97.0 if device == "bb1" else cpu(device)):
            fleet = self.add_run()
        self.assertEqual(store.get_run(fleet)["overall"], "crit")
        # Demo mode does not launch rechecks. Save one normal demo observation
        # separately so the latest history ID differs from the latest fleet ID.
        self.run_time += 30
        single = store.save_run(self.run_time, self.run_time + 1, "device-recheck", {
            "summary": {"scope": "device-recheck", "overall": "ok", "total_devices": 1,
                        "counts": {"ok": 1, "warn": 0, "crit": 0, "unknown": 0}},
            "devices": {"bb1": healthy},
        }, {}, None)
        return fleet, single

    async def test_latest_fleet_verdict_survives_detail_failure_and_newer_healthy_recheck(self):
        await self.open_page()
        fleet, single = await asyncio.to_thread(self.save_critical_fleet_then_healthy_recheck)
        failure = await self.fail_requests("/api/run", run_id=fleet)
        await self.refresh()
        await expect(self.page.locator("#runtimeNotice")).to_contain_text("장비별 상세 조회 실패")
        await expect(self.page.locator("#recheckText")).to_contain_text(f"#{single}")
        await expect(self.page.locator("#verdictState")).to_have_text("장애 발생")
        await expect(self.page.locator("#verdictLine")).to_contain_text(f"최신 전체 점검 #{fleet}")
        await expect(self.page.locator("#verdictMeta")).to_contain_text(f"이전 결과 #{self.latest}")
        await self.assert_transition(self.latest, fleet)
        await expect(self.page.locator("#retryRun")).to_have_text("다시 불러오기")
        await expect(self.page.locator("#chooseLatestRun")).to_be_hidden()
        devices = self.engine.store.get_run(fleet)["devices"]
        verdict = await self.page.locator("#verdict").inner_text()
        self.assertFalse([d["name"] for d in devices.values() if d["name"] in verdict])
        self.assertNotIn("%", verdict)
        await expect(self.page.locator("#verdictStats [data-status]")).to_have_count(0)
        await self.show_tab("devices")
        row = self.page.locator('#deviceList [data-dev="bb1"]')
        old_cpu = self.engine.store.get_run(self.latest)["devices"]["bb1"]["metrics"]["cpu"]
        await expect(self.page.locator("#deviceList")).to_contain_text(f"이전 결과 #{self.latest}")
        await expect(row.locator(".meter-top b").first).to_have_text(f"{old_cpu:g}%")
        self.assertGreaterEqual(failure["injected"], 1)
        failure["failing"] = False
        await self.page.locator("#retryRun").click()
        await self.drain()
        await expect(row.locator(".meter-top b").first).to_have_text("97%")
        await expect(self.page.locator("#deviceList")).not_to_contain_text(f"이전 결과 #{self.latest}")
        await self.show_tab("history")
        await self.assert_selected(fleet)
        await expect(self.page.locator("#runtimeNotice")).to_be_hidden()
        await expect(self.page.locator("#verdictState")).to_have_text("장애 발생")
        await expect(self.page.locator("#verdictLine")).to_contain_text(devices["bb1"]["name"])
        await expect(self.page.locator('#verdictStats [data-status="crit"]')).to_be_visible()
        await expect(self.page.locator("#verdictMeta")).not_to_contain_text("이전 결과")
        self.assertEqual(self.requests[f"/api/run?id={single}"], 0)

    async def test_wrong_fleet_summary_id_cannot_supply_the_latest_verdict(self):
        await self.open_page()
        fleet, single = await asyncio.to_thread(self.save_critical_fleet_then_healthy_recheck)

        async def wrong_summary(route):
            response = await route.fetch()
            state = await response.json()
            state["latest_fleet_summary"] = {"id": single, "started": state["latest_history"]["started"],
                                             "overall": "ok"}
            await route.fulfill(response=response, json=state)
            await response.dispose()

        await self.page.route(self.base_url + "/api/state*", wrong_summary)
        failure = await self.fail_requests("/api/run", run_id=fleet)
        await self.refresh()
        await expect(self.page.locator("#runtimeNotice")).to_contain_text("장비별 상세 조회 실패")
        await expect(self.page.locator("#verdictState")).to_have_text("최신 결과 확인 불가")
        await self.assert_transition(self.latest, fleet)
        self.assertGreaterEqual(failure["injected"], 1)
        failure["failing"] = False
        await self.page.unroute(self.base_url + "/api/state*", wrong_summary)
        await self.refresh()
        await self.assert_selected(fleet)
        await expect(self.page.locator("#runtimeNotice")).to_be_hidden()
        await expect(self.page.locator("#verdictState")).to_have_text("장애 발생")

    async def test_failed_latest_refresh_keeps_old_data_then_recovers(self):
        await self.open_page()
        await self.assert_selected(self.latest)
        newest = await asyncio.to_thread(self.add_run)
        failure = await self.fail_requests("/api/run", run_id=newest)
        await self.refresh()
        await expect(self.page.locator("#runtimeNotice")).to_contain_text("최신 점검 결과")
        self.assertGreaterEqual(failure["injected"], 1)
        await self.assert_transition(self.latest, newest)
        reads = self.requests[f"/api/run?id={newest}"]
        failure["failing"] = False
        await self.refresh()
        await self.assert_selected(newest)
        await expect(self.page.locator("#runtimeNotice")).to_be_hidden()
        self.assertGreater(self.requests[f"/api/run?id={newest}"], reads)

    async def select_history(self, run_id, *, ignored=None):
        await self.page.locator(f'#tab-history .cell[data-run="{run_id}"]').first.click()
        await self.drain(ignored)
        await self.assert_selected(run_id, historical=run_id != self.latest)

    async def fail_history_selection(self, displayed, requested):
        meta = await self.page.locator("#verdictMeta").inner_text()
        failure = await self.fail_requests("/api/run", run_id=requested)
        await self.page.locator(f'#tab-history .cell[data-run="{requested}"]').first.click()
        await self.drain()
        await expect(self.page.locator("#runtimeNotice")).to_contain_text("선택한 점검 결과를 불러오지 못했습니다")
        await self.assert_transition(displayed, requested, meta)
        await expect(self.page.locator("#retryRun")).to_contain_text(f"#{requested} 다시 시도")
        await expect(self.page.locator("#chooseLatestRun")).to_have_text("최신 전체 결과 보기")
        await expect(self.page.locator("#retryRun")).to_be_in_viewport(ratio=1)
        await expect(self.page.locator("#chooseLatestRun")).to_be_in_viewport(ratio=1)
        await expect(self.page.locator("#backLatest")).to_be_hidden()
        self.assertEqual(failure["injected"], 1)
        failure["failing"] = False

    async def test_failed_history_selection_preserves_displayed_run(self):
        await self.open_page()
        requested = self.runs[0]
        await self.fail_history_selection(self.latest, requested)
        await self.page.locator("#retryRun").click()
        await self.drain()
        await self.assert_selected(requested, historical=True)
        await expect(self.page.locator("#runtimeNotice")).to_be_hidden()
        self.assertEqual(self.requests[f"/api/run?id={requested}"], 2)

    async def test_failed_history_selection_can_return_to_latest(self):
        await self.open_page()
        requested, displayed, latest = self.runs
        await self.select_history(displayed)
        await self.fail_history_selection(displayed, requested)
        await self.page.set_viewport_size({"width": 390, "height": 844})
        await self.assert_transition(displayed, requested)
        await expect(self.page.locator("#chooseLatestRun")).to_be_in_viewport(ratio=1)
        await self.page.locator("#chooseLatestRun").click()
        await self.drain()
        await self.assert_selected(latest)
        await expect(self.page.locator("#runtimeNotice")).to_be_hidden()
        self.assertEqual(self.requests[f"/api/run?id={requested}"], 1)

    async def check_late_history_response(self, *, fail):
        await self.open_page()
        requested, displayed, latest = self.runs
        await self.select_history(displayed)
        meta = await self.page.locator("#verdictMeta").inner_text()
        held = await self.hold_next("/api/run", run_id=requested, fail=fail)
        await self.page.locator(f'#tab-history .cell[data-run="{requested}"]').first.click()
        await self.wait_held(held)
        self.assertEqual(held.payload["id"], requested)
        await self.assert_transition(displayed, requested, meta)
        await expect(self.page.locator("#runtimeText")).to_contain_text("불러오는 중")
        await expect(self.page.locator("#retryRun")).to_be_hidden()
        await expect(self.page.locator("#chooseLatestRun")).to_be_hidden()
        await self.select_history(latest, ignored=held.request)
        await expect(self.page.locator("#runtimeNotice")).to_be_hidden()
        await self.release_held(held)
        await self.assert_selected(latest)
        await expect(self.page.locator("#runtimeNotice")).to_be_hidden()
        self.assertEqual(self.requests[f"/api/run?id={requested}"], 1)
        self.assertEqual(self.requests[f"/api/run?id={displayed}"], 1)

    async def test_out_of_order_history_response_cannot_replace_newer_selection(self):
        await self.check_late_history_response(fail=False)

    async def test_out_of_order_history_failure_cannot_block_newer_selection(self):
        await self.check_late_history_response(fail=True)

    async def test_out_of_order_state_response_cannot_roll_back_latest(self):
        await self.open_page()
        held = await self.hold_next("/api/state")
        await self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        await self.wait_held(held)
        self.assertEqual(held.payload["latest_run_id"], self.latest)
        newest = await asyncio.to_thread(self.add_run)
        await self.refresh(held.request)
        await self.assert_selected(newest)
        old_reads = self.requests[f"/api/run?id={self.latest}"]
        await self.release_held(held)
        await self.assert_selected(newest)
        self.assertEqual(self.requests[f"/api/run?id={self.latest}"], old_reads)

    async def test_background_refresh_respects_pending_history_selection(self):
        await self.open_page()
        held = await self.hold_next("/api/run", run_id=self.runs[0])
        await self.page.locator(f'.cell[data-run="{self.runs[0]}"]').first.click()
        await self.wait_held(held)
        newest = await asyncio.to_thread(self.add_run)
        await self.refresh(held.request)
        self.assertEqual(self.requests[f"/api/run?id={newest}"], 0,
                         "background poll fetched the latest run over a pending history selection")
        await self.release_held(held)
        await self.assert_selected(self.runs[0], historical=True)
        await self.page.locator("#backLatest").click()
        await self.drain()
        await self.assert_selected(newest)

    async def test_recovered_events_redraw_without_a_new_run(self):
        marker = "브라우저 보조 데이터 복구 검증"
        self.engine.store.add_events([(time.time(), self.latest, "bb1", "warn", "new", marker, None, None)])
        failure = await self.fail_requests("/api/events", network_error=True)
        await self.open_page()
        await self.assert_selected(self.latest)
        self.assertGreaterEqual(failure["injected"], 1)
        await expect(self.page.locator("#tab-history")).not_to_contain_text(marker)
        reads = self.requests[f"/api/run?id={self.latest}"]
        event_reads = self.requests["/api/events"]
        failure["failing"] = False
        await self.refresh()
        await expect(self.page.locator("#tab-history .events")).to_contain_text(marker)
        await expect(self.page.locator("#verdictRecent")).to_contain_text(marker)
        self.assertGreater(self.requests["/api/events"], event_reads)
        self.assertEqual(self.requests[f"/api/run?id={self.latest}"], reads)

    async def test_report_write_failure_stays_visible_across_refresh_and_reload(self):
        blocked = self.temp / "report-target-is-a-file"
        blocked.write_text("synthetic report write failure", encoding="utf-8")
        cfg = self.engine.cfg.get()
        cfg["report"].update(excel_auto=True, folder=str(blocked))
        self.engine.cfg.save(cfg)
        newest = await asyncio.to_thread(self.add_run)
        self.assertIn("엑셀 보고서를 저장하지 못했습니다", self.engine.last_error)
        await self.open_page()
        await self.assert_selected(newest)
        notice = self.page.locator("#runtimeNotice")
        await expect(notice).to_contain_text("엑셀 보고서를 저장하지 못했습니다")
        await self.refresh()
        await self.show_tab("devices")
        await self.refresh()
        await expect(notice).to_be_visible()
        await expect(notice).to_contain_text("report-target-is-a-file")
        await self.page.reload(wait_until="domcontentloaded")
        await self.drain()
        await expect(notice).to_be_visible()
        await expect(notice).to_contain_text("엑셀 보고서를 저장하지 못했습니다")

    async def test_mobile_layout_and_unsaved_settings_survive_refresh(self):
        await self.open_page()
        await self.page.set_viewport_size({"width": 390, "height": 844})
        drawer = self.page.locator("#drawer")
        await expect(drawer).to_be_hidden()
        self.assertFalse(await self.page.evaluate("""() => {
            const previous = document.activeElement;
            const close = document.querySelector('.drawer-head [data-close]');
            close.focus();
            const focused = document.activeElement === close;
            previous?.focus();
            return focused;
        }"""), "a closed drawer must not accept keyboard focus")

        async def check_width(tab):
            await self.drain()
            dimensions = await self.page.evaluate("""() => ({
                viewport: innerWidth, document: document.documentElement.scrollWidth,
                body: document.body.scrollWidth})""")
            self.layout[tab] = dimensions
            self.assertLessEqual(dimensions["document"], dimensions["viewport"], f"horizontal page overflow in {tab}: {dimensions}")
            self.assertLessEqual(dimensions["body"], dimensions["viewport"], f"clipped body content in {tab}: {dimensions}")
            return dimensions

        tabs = ["devices", "cluster", "admin", "history", "settings"]
        self.assertEqual(await self.page.locator(".tabs [data-tab]").evaluate_all(
            "tabs => tabs.map(tab => tab.dataset.tab)"), tabs)
        for tab in tabs:
            await self.show_tab(tab)
            dimensions = await check_width(tab)
            if tab == "devices":
                await self.page.locator('#tab-devices .row[data-dev="bb1"]').click()
                await expect(drawer).to_have_attribute("aria-hidden", "false")
                await expect(self.page.locator(".drawer-body")).to_be_visible()
                await drawer.locator('[data-dtab="console"]').click()
                await expect(drawer.locator("#cCmd")).to_be_visible()
                await check_width("console")
                close = self.page.locator(".drawer-head [data-close]")
                await expect(close).to_be_in_viewport(ratio=1)
                await close.click()
                await expect(drawer).to_be_hidden()
                await expect(drawer).to_have_attribute("aria-hidden", "true")
                self.assertFalse(await close.evaluate("el => { el.focus(); return document.activeElement === el; }"),
                                 "the closed drawer must release its controls from keyboard focus")
            if tab == "cluster":
                await self.assert_local_table_scroll(
                    '#tab-cluster .table-scroll', 'tbody tr:first-child td:last-child .cbar', dimensions)
            if tab == "history":
                await expect(self.page.locator("#historyRuns")).to_be_visible()
                await self.page.locator("#historyVrrpBtn").click()
                await expect(self.page.locator("#tab-history #tab-vrrp")).to_be_visible()
                await check_width("vrrp")

        await expect(self.page.locator("#sCtrlCmd")).to_be_hidden()
        await self.page.locator("#advancedSettings > summary").click()
        await check_width("settings")
        cards = await self.page.locator("#tab-settings .card").evaluate_all("""els => els.map(el => {
            const r = el.getBoundingClientRect(); return {left: r.left, right: r.right, width: r.width};
        })""")
        self.layout["settings"]["card_bounds"] = cards
        self.assertTrue(cards)
        for bounds in cards:
            self.assertGreaterEqual(bounds["left"], 0, bounds)
            self.assertLessEqual(bounds["right"], 390, bounds)
        await self.assert_local_table_scroll(
            '#tab-settings .table-scroll[aria-label="점검 장비 설정 표"]',
            '#devBody tr[data-id="bb1"] td:last-child [data-account-state]', self.layout["settings"])
        await self.assert_local_table_scroll(
            '#tab-settings .table-scroll[aria-label="접속 대기 시간 설정 표"]',
            '#sCtrlCmd', self.layout["settings"], require_overflow=False)
        await expect(self.page.locator('#importOld, #importFile, input[accept*="yaml"], [data-excel]')).to_have_count(0)
        await expect(self.page.locator('#portableConfig')).to_be_visible()
        await expect(self.page.locator('#excelBtn')).to_have_count(1)
        # Check the actual mobile hit target with an unsaved manual setting.
        # A clean form deliberately disables the save action.
        site = self.page.locator("#sSite")
        save = self.page.locator("#saveCfg")
        await expect(save).to_have_text("변경사항 저장")
        await expect(save).to_be_disabled()
        await site.fill("입력 중인 사업장 이름")
        await expect(save).to_be_enabled()
        for selector in ('#sSite', '.cred input[name="username"]', '.cred input[name="password"]',
                         '.cred button[type="submit"], .cred button:not([type])', '#rFolder', '#mPw',
                         '#mPwSave', '#addDev', '#deleteDevices', '#resetAll', '#saveCfg',
                         '#addDeviceDialog #addManual', '#addDeviceDialog #bulkDev'):
            if selector == '#addDeviceDialog #addManual':
                await self.page.locator('#addDev').click()
                await expect(self.page.locator('dialog#addDeviceDialog')).to_be_visible()
            control = self.page.locator(selector).first
            await control.scroll_into_view_if_needed()
            before_center = await self.mobile_control_geometry(control)
            # A nearest-edge scroll can leave a fractional pixel outside the
            # viewport. Center vertically before requiring complete visibility;
            # keep horizontal clipping and the intersection threshold strict.
            await control.evaluate("el => el.scrollIntoView({block: 'center', inline: 'nearest', behavior: 'auto'})")
            await self.paint()
            await control.click(trial=True)  # Check real hit-testing without saving/changing anything.
            geometry = await self.mobile_control_geometry(control)
            self.layout["settings"].setdefault("control_geometry", {})[selector] = {
                "before_center": before_center, "checked": geometry}
            await expect(control).to_be_in_viewport(ratio=1)
            bounds = geometry["bounds"]
            self.assertGreaterEqual(bounds["left"], 0, selector)
            self.assertLessEqual(bounds["right"], 390, selector)
            self.assertGreaterEqual(bounds["top"], 0, selector)
            self.assertLessEqual(bounds["bottom"], geometry["viewport"]["height"], selector)
        await self.page.keyboard.press("Escape")
        await expect(self.page.locator('dialog#addDeviceDialog')).to_be_hidden()
        await expect(self.page.locator('#addDev')).to_be_focused()
        username = self.page.locator('.cred input[name="username"]').first
        await username.fill("unsaved_browser_operator")
        old_meta = await self.page.locator("#verdictMeta").inner_text()
        newest = await asyncio.to_thread(self.add_run)
        await self.refresh()
        # The state response and two paints do not guarantee that the
        # asynchronous follow-up run request has started. Keep the existing
        # UI readiness condition and exact request assertion; check the
        # request after the visible result has actually advanced.
        await expect(self.page.locator("#verdictMeta")).not_to_have_text(old_meta)
        self.assertGreater(self.requests[f"/api/run?id={newest}"], 0)
        await expect(site).to_have_value("입력 중인 사업장 이름")
        await expect(save).to_be_enabled()
        await expect(username).to_have_value("unsaved_browser_operator")
        await expect(username).to_be_focused()
        self.assertEqual(self.engine.cfg.get()["site_name"], "Browser regression demo")
        await self.assert_mobile_screenshot("mobile-settings.png", full_page=True)
        await self.page.locator(".cred").first.evaluate("""el => {
            const top = el.closest('.card').getBoundingClientRect().top;
            const bar = document.querySelector('.bar').getBoundingClientRect().height;
            window.scrollBy(0, top - bar - 12);
        }""")
        await self.assert_mobile_screenshot("mobile-account-viewport.png", full_page=False)

    async def mobile_control_geometry(self, control):
        return await control.evaluate("""async el => {
            const rect = r => ({left: r.left, top: r.top, right: r.right,
                               bottom: r.bottom, width: r.width, height: r.height});
            const clipping = [];
            for (let parent = el.parentElement; parent; parent = parent.parentElement) {
                const style = getComputedStyle(parent);
                if (/(auto|scroll|hidden|clip)/.test(style.overflowX + ' ' + style.overflowY)) {
                    clipping.push({tag: parent.tagName, id: parent.id,
                        overflowX: style.overflowX, overflowY: style.overflowY,
                        bounds: rect(parent.getBoundingClientRect()),
                        clientWidth: parent.clientWidth, clientHeight: parent.clientHeight,
                        scrollLeft: parent.scrollLeft, scrollTop: parent.scrollTop});
                }
            }
            const intersection = await new Promise(resolve => {
                const observer = new IntersectionObserver(([entry]) => {
                    observer.disconnect();
                    resolve({ratio: entry.intersectionRatio, bounds: rect(entry.intersectionRect),
                             root: entry.rootBounds ? rect(entry.rootBounds) : null});
                });
                observer.observe(el);
            });
            return {bounds: rect(el.getBoundingClientRect()),
                    viewport: {width: innerWidth, height: innerHeight, scrollX, scrollY},
                    intersection, clipping_ancestors: clipping};
        }""")

    async def assert_local_table_scroll(self, selector, rightmost_selector, dimensions, require_overflow=True):
        region = self.page.locator(selector).first
        await region.evaluate("el => { el.scrollLeft = el.scrollWidth; }")
        await self.paint()
        metrics = await region.evaluate("""el => {
            const r = el.getBoundingClientRect();
            return {left: r.left, right: r.right, client: el.clientWidth,
                    content: el.scrollWidth, scroll: el.scrollLeft};
        }""")
        dimensions.setdefault("table_scroll", []).append(metrics)
        self.assertGreaterEqual(metrics["left"], 0, selector)
        self.assertLessEqual(metrics["right"], 390, selector)
        if require_overflow:
            self.assertGreater(metrics["content"], metrics["client"], selector)
            self.assertGreater(metrics["scroll"], 0, selector)
        self.assertGreaterEqual(metrics["scroll"] + metrics["client"], metrics["content"] - 1, selector)
        target = region.locator(rightmost_selector).first
        await target.scroll_into_view_if_needed()
        await expect(target).to_be_in_viewport(ratio=1)
        if await target.evaluate("el => el.matches('button, input, select')"):
            await target.click(trial=True)
        bounds = await target.bounding_box()
        self.assertIsNotNone(bounds, rightmost_selector)
        self.assertGreaterEqual(bounds["x"], metrics["left"] - 1, rightmost_selector)
        self.assertLessEqual(bounds["x"] + bounds["width"], metrics["right"] + 1, rightmost_selector)
        await region.evaluate("el => { el.scrollLeft = 0; }")

    async def assert_mobile_screenshot(self, name, *, full_page):
        screenshot = await self.page.screenshot(path=str(ARTIFACTS / name), full_page=full_page, scale="css")
        # PNG IHDR width catches off-screen painted layers that a clipped root can hide.
        self.assertEqual(screenshot[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(int.from_bytes(screenshot[16:20], "big"), 390, name)


class BrowserResults(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cases = []
        self.started = {}
        self.status = {}

    def startTest(self, test):
        self.started[test.id()] = time.monotonic()
        super().startTest(test)

    def addSuccess(self, test):
        self.status[test.id()] = "passed"
        super().addSuccess(test)

    def addFailure(self, test, err):
        test._browser_failed = True
        self.status[test.id()] = "failed"
        super().addFailure(test, err)

    def addError(self, test, err):
        test._browser_failed = True
        self.status[test.id()] = "error"
        super().addError(test, err)

    def stopTest(self, test):
        self.cases.append({
            "name": test.id().rsplit(".", 1)[-1], "status": self.status.get(test.id(), "not completed"),
            "seconds": round(time.monotonic() - self.started[test.id()], 3),
            "browser": getattr(test, "browser_version", ""),
            "requests": dict(getattr(test, "requests", {})),
            "page_errors": getattr(test, "page_errors", []),
            "route_errors": getattr(test, "route_errors", []),
            "layout": getattr(test, "layout", {}),
            "diagnostics": getattr(test, "diagnostics", []),
        })
        super().stopTest(test)


if __name__ == "__main__":
    if sys.platform != "win32" and not LOCAL_CHROMIUM:
        raise SystemExit("Use Windows Edge or set NC_TEST_CHROMIUM for a local browser check.")
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(BrowserRecovery)
    result = unittest.TextTestRunner(verbosity=2, resultclass=BrowserResults).run(suite)
    report = {"result": "PASS" if result.wasSuccessful() else "FAIL", "source_commit": BUILD_COMMIT,
              "browser_channel": "local-chromium" if LOCAL_CHROMIUM else "msedge",
              "tests": result.testsRun, "cases": result.cases}
    (ARTIFACTS / "results.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Browser integration: {report['result']} ({result.testsRun} cases); report: browser-artifacts/results.json")
    raise SystemExit(0 if result.wasSuccessful() else 1)
