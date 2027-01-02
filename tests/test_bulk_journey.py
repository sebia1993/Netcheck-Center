"""Bulk counter work uses only the in-process demo driver and temporary state."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from urllib.parse import urlsplit

from nc.remote import RemoteAccess, make_remote_handler
from nc.server import App, _Server, serve
from tests.product_browser import BROWSER_SELECTED, launch_options
from tests.test_vrrp_stability import make

ENDPOINT = "/api/admin/clear_all"
RESET = "reset counters interface"
RADIUS = "clear aaa authentication-server radius statistics"
PORT = "clear port link-event"


@unittest.skipUnless(BROWSER_SELECTED, "Select Edge or a Chromium executable")
class BulkJourney(unittest.TestCase):
    def setUp(self):
        from playwright.sync_api import sync_playwright

        def select(config):
            config["devices"] = [d for d in config["devices"] if d["id"] in ("bb1", "mm1", "wlc1")]
            config["schedule"].update(enabled=False, background=False)

        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.engine, self.world = make(self.root, select)
        self.store = self.engine.store
        self.addCleanup(self.store._db.close)
        self.addCleanup(self.engine.stop)
        self.old = self.engine.run_blocking("auto", now=time.time() - 180)
        self.latest = self.engine.run_blocking("auto", now=time.time() - 90)
        self.assertGreater(self.latest, self.old)
        self.commands = []
        self.uncertain = set()
        output = self.world.output

        def record(device, command):
            if command.startswith(("clear ", "reset ")):
                self.commands.append((device["id"], command))
                if command in self.uncertain:
                    raise TimeoutError("synthetic device did not respond")
            return output(device, command)

        self.world.output = record
        self.app = App(self.engine, Path(__file__).resolve().parents[1] / "web")
        self.errors, self.dialogs, self.requests = [], [], []
        pw = self.enterContext(sync_playwright())
        self.browser = self.enterContext(pw.chromium.launch(**launch_options()))
        self.page = self._open()
        self.addCleanup(self.assertEqual, self.errors, [])
        self.addCleanup(self.assertEqual, self.dialogs, [])

    def _open(self, remote=False):
        from playwright.sync_api import expect

        if remote:
            access = RemoteAccess(self.app, self.root / "remote.json")
            access.set_password("synthetic-only")
            server = _Server(("127.0.0.1", 0), make_remote_handler(access))
        else:
            server = serve(self.app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        page = self.browser.new_page(viewport={"width": 390, "height": 844}, reduced_motion="reduce")
        self.addCleanup(page.close)

        def dismiss(dialog):
            self.dialogs.append(dialog.message)
            dialog.dismiss()

        page.on("dialog", dismiss)
        page.on("pageerror", lambda e: self.errors.append(str(e)))
        page.on("request", lambda r: self.requests.append(r.post_data_json)
                if urlsplit(r.url).path == ENDPOINT else None)
        page.goto(f"http://127.0.0.1:{server.server_port}")
        if remote:
            page.get_by_placeholder("비밀번호").fill("synthetic-only")
            page.get_by_role("button", name="로그인").click()
        expect(page.locator("#tab-devices .row[data-dev]").first).to_be_visible()
        page.locator('.tabs [data-tab="admin"]').click()
        expect(page.locator("#tab-admin")).to_be_visible()
        return page

    def test_duplicate_manual_entry_marks_both_rows_until_corrected(self):
        from playwright.sync_api import expect

        page = self.page
        page.locator('.tabs [data-tab="settings"]').click()
        page.locator("#addDev").click()
        page.locator("#addManual").click()
        row = page.locator("#devBody tr[data-id='']:not([data-slot])").last
        row.locator("[data-f=name]").fill("백본 2호기")
        row.locator("[data-f=host]").fill("192.0.2.1")
        expect(page.locator("#devAutoNote")).to_contain_text("전체 저장 보류")
        expect(page.locator("#devAutoNote")).to_contain_text("중복 IP")
        expect(page.locator("#devAutoNote")).to_contain_text("구분 선택")
        row.locator("[data-f=role]").select_option("BB")
        expect(page.locator("#devAutoNote")).not_to_contain_text("구분 선택")
        expect(page.locator("#devAutoNote")).to_contain_text("중복 IP")
        expect(page.locator("#devBody .row-err [data-f=host][aria-invalid=true]")).to_have_count(2)
        expect(page.locator("#devBody .row-err [data-address-note]:visible")).to_have_count(2)
        expect(page.locator("#applyAddresses")).to_be_hidden()
        self.assertEqual(len(self.engine.cfg.get()["devices"]), 3)
        row.locator("[data-f=host]").fill("192.0.2.20")
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        expect(page.locator("#devBody .row-err")).to_have_count(0)
        self.assertEqual(self.engine.cfg.get()["devices"][-1]["host"], "192.0.2.20")
        existing = page.locator("#devBody [data-id=bb1]")
        existing.locator("[data-f=host]").fill("192.0.2.20")
        expect(page.locator("#devAutoNote")).to_contain_text("중복 IP")
        expect(page.locator("#applyAddresses")).to_be_hidden()
        existing.get_by_role("button", name="기존 주소 복원").click()
        expect(existing.locator("[data-f=host]")).to_have_value("192.0.2.1")
        expect(page.locator("#devBody .row-err")).to_have_count(0)

    def test_legacy_duplicates_hold_resets_but_allow_unrelated_edits_and_commands(self):
        import json
        from nc.config import ConfigStore
        from nc.demo import DEMO_CONFIG
        from playwright.sync_api import expect

        cfg = self.engine.cfg.get()
        cfg["devices"] = [dict(d, host="192.0.2.1" if d["role"] == "BB" else d["host"])
                          for d in DEMO_CONFIG["devices"] if d["id"] in ("bb1", "bb2", "wlc1")]
        path = self.engine.cfg.path
        path.write_text(json.dumps(cfg), encoding="utf-8")
        self.engine.cfg = ConfigStore(path)
        self.world.devices_provider = lambda: self.engine.cfg.get()["devices"]
        self.world.index = 19
        self.engine.run_blocking("manual", now=time.time()-60)
        self.engine.run_blocking("manual", now=time.time()-30)
        page = self._open()
        page.set_viewport_size({"width": 1366, "height": 920})
        expect(page.locator("#adminAddressConflict")).to_contain_text("중복 IP")
        expect(page.locator("#adminList .admin-table")).to_contain_text("주소 중복")
        expect(page.locator("#adminList [data-clear]")).to_have_count(0)
        page.locator("#showAddressConflicts").click()
        expect(page.locator("#addressConflicts")).to_contain_text("2대")
        expect(page.locator("#devBody .row-err")).to_have_count(2)
        page.locator("#addDev").click()
        page.locator("#bulkDev").click()
        page.locator("#bulkText").fill("BB ambiguous 192.0.2.1")
        page.locator("#bulkApply").click()
        expect(page.locator("#bulkNote")).to_contain_text("중복 IP")
        page.locator("#pasteClose").click()
        page.locator("#devBody [data-id=wlc1] [data-f=name]").fill("unrelated")
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        expect(page.locator("#addressConflicts")).to_be_visible()
        page.locator('.tabs [data-tab="admin"]').click()
        page.locator("#adminClearAll").click()
        expect(page.locator("#bulkPanel")).to_contain_text("중복 IP")
        expect(page.locator("#bulkPanel")).to_contain_text("초기화 1대 · 명령 2건")
        page.locator("#bulkExecute").click()
        expect(page.locator("#bulkResult")).to_be_visible()
        self.assertEqual(self.commands, [("wlc1", RADIUS), ("wlc1", PORT)])

    def _individual_reset_and_reload(self, history_failure):
        from contextlib import nullcontext
        from unittest.mock import patch
        from nc.demo import DEMO_CONFIG
        from playwright.sync_api import expect
        cfg = self.engine.cfg.get()
        cfg["devices"] = [d.copy() for d in DEMO_CONFIG["devices"] if d["id"] == "bb2"]
        self.engine.cfg.save(cfg)
        self.world.index = 19
        self.engine.run_blocking("manual", now=time.time()-60)
        run = self.engine.run_blocking("manual", now=time.time()-30)
        page = self._open()
        page.locator("#adminList [data-clear]").first.click()
        failure = patch.object(self.store, "add_events", side_effect=OSError("fixture")) if history_failure else nullcontext()
        with failure, page.expect_response(lambda r: r.url.endswith("/api/admin/clear")
                                           and "review" in r.request.post_data_json) as resp:
            page.get_by_role("button", name="초기화만", exact=True).click()
        self.assertEqual(resp.value.status, 500 if history_failure else 200)
        for reload in (False, True):
            if reload:
                page.reload()
                page.locator('.tabs [data-tab="admin"]').click()
            expect(page.locator("#adminList")).to_contain_text(
                "장비 초기화 성공 · 이력 저장 실패" if history_failure else "처리 완료")
            expect(page.locator("#adminList [data-clear]")).to_have_count(0)
            expect(page.locator("#adminSummary")).to_contain_text(
                "확인할 항목 1건" if history_failure else "확인할 항목 0건")
            expect(page.locator("#adminRecheck")).to_be_visible()
            self.assertEqual(self.store.latest_fleet_run_id(), run)
            self.assertEqual(len(self.commands), 1)

    def test_individual_reset_survives_reload(self):
        self._individual_reset_and_reload(False)

    def test_individual_history_error_survives_reload(self):
        self._individual_reset_and_reload(True)

    def test_individual_keyboard_cancel_survives_admin_poll_and_never_dispatches(self):
        from nc.demo import DEMO_CONFIG
        from playwright.sync_api import expect

        cfg = self.engine.cfg.get()
        cfg["devices"] = [d.copy() for d in DEMO_CONFIG["devices"] if d["id"] == "bb2"]
        self.engine.cfg.save(cfg)
        self.world.index = 19
        self.engine.run_blocking("manual", now=time.time()-60)
        self.engine.run_blocking("manual", now=time.time()-30)
        page = self._open()
        opener = page.locator("#adminList [data-clear]").first
        opener.press("Enter")
        modal = page.locator(".choose-wrap")
        cancel = modal.get_by_role("button", name="취소")
        expect(cancel).to_be_focused()
        for keys, text in (("Tab", "초기화 후 활성 1대 재점검"), ("Shift+Tab", "취소"),
                           ("Shift+Tab", "초기화만"), ("Tab", "취소")):
            page.keyboard.press(keys)
            expect(modal.get_by_role("button", name=text, exact=True)).to_be_focused()
        old = opener.element_handle()
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        page.wait_for_function("button => !button.isConnected", arg=old)
        expect(cancel).to_be_focused()
        page.keyboard.press("Escape")
        expect(modal).to_have_count(0)
        expect(opener).to_be_focused()
        opener.press("Enter")
        expect(cancel).to_be_focused()
        page.keyboard.press("Enter")
        expect(opener).to_be_focused()
        self.assertEqual(self.commands, [])

    def _bulk_reset_and_reload(self, timeout):
        from nc.demo import DEMO_CONFIG
        from playwright.sync_api import expect

        cfg = self.engine.cfg.get()
        cfg["devices"] = [d.copy() for d in DEMO_CONFIG["devices"] if d["id"] == "bb2"]
        self.engine.cfg.save(cfg)
        self.world.index = 19
        self.engine.run_blocking("manual", now=time.time()-60)
        run = self.engine.run_blocking("manual", now=time.time()-30)
        if timeout:
            self.uncertain = {RESET}
        page = self._open()
        page.locator("#adminClearAll").click()
        page.locator("#bulkExecute").click()
        expect(page.locator("#bulkResult")).to_contain_text(
            "응답 미확정" if timeout else "초기화 성공 명령 1건")
        page.locator("#bulkClose").click()
        for step in ("closed", "reloaded", "another window"):
            if step == "reloaded":
                page.reload()
                page.locator('.tabs [data-tab="admin"]').click()
            elif step == "another window":
                page = self._open()
            expect(page.locator("#adminSummary")).to_contain_text(
                "확인할 항목 1건" if timeout else "확인할 항목 0건")
            expect(page.locator("#adminOutcome")).to_contain_text("점검 당시 카운터 경고 1건")
            expect(page.locator("#adminOutcome")).to_contain_text(
                "응답 미확정 1건" if timeout else "처리 완료 1건")
            expect(page.locator("#adminList [data-clear], #bulkExecute")).to_have_count(0)
            expect(page.locator("#adminClearAll")).to_be_disabled()
            expect(page.locator("#adminRecheck")).to_be_enabled()
            self.assertEqual(self.store.latest_fleet_run_id(), run)
            self.assertEqual(self.commands, [("bb2", RESET)])

    def test_bulk_timeout_survives_reload(self):
        self._bulk_reset_and_reload(True)

    def test_bulk_success_survives_reload(self):
        self._bulk_reset_and_reload(False)

    def test_preview_lists_disconnected_device_before_any_reset(self):
        from nc.demo import DEMO_CONFIG
        from playwright.sync_api import expect
        config = self.engine.cfg.get()
        config["devices"] = [d.copy() for d in DEMO_CONFIG["devices"] if d["id"] in ("bb1", "wlc1", "wlc2")]
        self.engine.cfg.save(config)
        self.world.index = 14
        self.engine.run_blocking("manual", now=time.time() - 30)
        page = self._open()
        page.locator("#adminClearAll").click()
        panel = page.locator("#bulkPanel")
        expect(panel).to_contain_text("초기화 2대 · 명령 3건")
        expect(panel).to_contain_text("제외 1대")
        expect(panel).to_contain_text("WLC-IN-02 · 접속 실패")
        expect(panel.locator("#bulkRecheckLabel")).to_contain_text("활성 3대 재점검")
        expect(panel.locator("#bulkExecute")).to_be_enabled()
        self.assertEqual(self.commands, [])

    def _preview(self):
        from playwright.sync_api import expect

        page = self.page
        button = page.locator("#adminClearAll")
        expect(button).to_have_text("일괄 작업")
        with page.expect_response("**" + ENDPOINT) as response:
            button.click()
        self.assertEqual(response.value.status, 200)
        self.assertIs(response.value.request.post_data_json["preview"], True)
        review = response.value.json()["review"]
        self.assertEqual(review["run_id"], self.latest)
        self.assertEqual({d["id"]: d["commands"] for d in review["devices"]},
                         {"bb1": [RESET], "wlc1": [RADIUS, PORT]})
        panel = page.locator("#bulkPanel")
        expect(panel).to_be_visible()
        expect(panel.locator("#bulkHeading")).to_contain_text(f"점검 #{self.latest}")
        targets = panel.locator(".bulk-targets li")
        expect(targets).to_have_count(2)
        for d in review["devices"]:
            row = targets.filter(has_text=d["name"])
            for field in (f"{d['host']}:{d['port']}", "경고 없음", *d["commands"]):
                expect(row).to_contain_text(field)
        expect(panel).to_contain_text("경고가 없는 장비도 포함")
        expect(panel.locator("#bulkClose")).to_have_text("닫기")
        recheck = panel.locator("#bulkRecheck")
        # Only two devices have reset commands. Rechecking also covers the active MM.
        expect(recheck).to_have_accessible_name("초기화 후 활성 3대 재점검")
        expect(recheck).not_to_be_checked()
        execute = panel.locator("#bulkExecute")
        expect(execute).to_have_text("2대 카운터 초기화")
        expect(execute).to_be_enabled()
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 390)
        self.assertEqual(self.commands, [])
        return review

    def _execute(self, review, *, recheck=False, history_failed=False):
        from playwright.sync_api import expect

        page = self.page
        if recheck:
            page.locator("#bulkRecheck").check()
        execute = page.locator("#bulkExecute")
        # Inject a second activation while the first HTTP request is outstanding.
        # No Javascript confirmation, secondary dialog, or second POST is needed.
        with page.expect_response(lambda r: urlsplit(r.url).path == "/api/events") as history:
            with page.expect_response("**" + ENDPOINT) as response:
                if recheck or history_failed:
                    execute.click()
                else:
                    execute.evaluate("button => { button.click(); button.click(); }")
        self.assertEqual([body for body in self.requests if not body.get("preview")], [
            {"run_id": self.latest, "review": review, "recheck": recheck}])
        if history_failed:
            self.assertEqual(response.value.status, 500)
        expect(page.locator(".choose-wrap, dialog[open]")).to_have_count(0)
        expect(page.locator("#bulkResult")).to_be_visible()
        expect(page.locator("#bulkExecute")).to_be_hidden()
        events = [row for row in history.value.json() if row["kind"] == "admin"]
        self.assertCountEqual([(row["device_id"], row["run_id"]) for row in events],
                              [] if history_failed else [("bb1", self.latest), ("wlc1", self.latest)])
        self.assertEqual([row for row in self.store.list_events() if row["kind"] == "admin"], events)
        return response.value.json(), events

    def test_other_window_refreshes_admin_events_without_resetting_search_or_target(self):
        from playwright.sync_api import expect

        other = self._open()
        other.set_viewport_size({"width": 1400, "height": 900})
        other.locator('.tabs [data-tab="history"]').click()
        events = other.locator("#historyRuns .events")
        expect(events).to_contain_text("기록된 변화가 없습니다")
        other.locator(f'.cell[data-run="{self.old}"]').first.click()
        expect(other.locator(".report-run")).to_contain_text(f"회차 #{self.old}")
        other.locator("[data-find-history]").click()
        field = other.locator('[data-search-history] input[name="run"]')
        field.fill("123")
        other.route("**/api/events?*", lambda r: r.fulfill(status=503, json={"error": "조회 실패"}))
        result, rows = self._execute(self._preview())
        self.assertEqual(result["commands"], 3)
        other.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(events).to_contain_text("상태 변화 기록을 불러오지 못했습니다")
        expect(events).not_to_contain_text("기록된 변화가 없습니다")
        other.unroute("**/api/events?*")
        other.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        for row in rows:
            expect(events).to_contain_text(row["text"])
        expect(events).to_contain_text("장비별 작업 기록 2건")
        expect(field).to_have_value("123")
        expect(field).to_be_focused()
        expect(other.locator(".report-run")).to_contain_text(f"회차 #{self.old}")
        other.locator("#backLatest").click()
        other.locator('.tabs [data-tab="admin"]').click()
        expect(other.locator("#adminOutcome")).to_contain_text("처리 완료 3건 (장비 2대)")

    def test_close_reopen_and_double_click_resets_healthy_targets_once_and_refreshes_history(self):
        from playwright.sync_api import expect

        page = self.page
        run = self.store.get_run(self.latest)
        for d in run["devices"].values():
            for check in d["checks"]:
                if check["key"] in ("radius", "port", "crc"):
                    self.assertFalse(check.get("items"))
        first = self._preview()
        page.locator("#bulkRecheck").check()
        page.locator("#bulkClose").click()
        expect(page.locator("#bulkPanel")).to_be_hidden()
        self.assertFalse(self.commands)
        self.assertFalse([row for row in self.store.list_events() if row["kind"] == "admin"])
        review = self._preview()
        self.assertNotEqual(first["approval"], review["approval"])
        result, events = self._execute(review)
        self.assertTrue(result["ok"])
        self.assertEqual(result["commands"], 3)
        expect(page.locator("#bulkResult")).to_contain_text("초기화 성공 명령 3건")
        self.assertCountEqual(self.commands, [("bb1", RESET), ("wlc1", RADIUS), ("wlc1", PORT)])
        self.assertEqual(self.world.index, 2)
        self.assertEqual(self.store.latest_fleet_run_id(), self.latest)
        page.locator("#bulkClose").click()
        expect(page.locator("#adminClearAll")).to_be_disabled()
        expect(page.locator("#adminOutcome")).to_contain_text("점검 당시 카운터 경고 0건")
        expect(page.locator("#adminRecheck")).to_be_enabled()
        page.locator('.tabs [data-tab="history"]').click()
        for row in events:
            expect(page.locator("#historyRuns .events")).to_contain_text(row["text"])

    def test_uncertain_commands_are_not_retried_and_recheck_runs_only_when_selected(self):
        from playwright.sync_api import expect

        self.uncertain = {RESET, RADIUS}
        result, events = self._execute(self._preview(), recheck=True)
        self.assertFalse(result["ok"])
        self.assertTrue(result["uncertain"])
        self.assertTrue(result["recheck"])
        self.assertEqual(result["cleared"], [])
        self.assertTrue(all(row["level"] == "warn" for row in events))
        expect(self.page.locator("#bulkResult")).to_contain_text("응답 미확정")
        expect(self.page.locator("#bulkResult")).to_contain_text("재점검을 시작했습니다")
        deadline = time.monotonic() + 15
        while self.engine.status()["running"] and time.monotonic() < deadline:
            self.page.wait_for_timeout(25)
        self.assertFalse(self.engine.status()["running"])
        self.assertGreater(self.store.latest_fleet_run_id(), self.latest)
        self.assertEqual(self.store.get_run()["trigger"], "manual")
        self.assertEqual(set(self.store.get_run()["devices"]), {"bb1", "mm1", "wlc1"})
        self.assertEqual(self.world.index, 3)
        self.assertCountEqual(self.commands, [("bb1", RESET), ("wlc1", RADIUS)])

    def test_history_failure_preserves_wire_outcome_and_warns_against_resending(self):
        from playwright.sync_api import expect

        review = self._preview()
        before = self.store.baselines()
        # Reject the history insert in this fixture's real SQLite transaction,
        # after the demo devices have already completed the three commands.
        self.store._db.execute("""CREATE TEMP TRIGGER reject_history BEFORE INSERT ON events
            WHEN NEW.kind = 'admin' BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END""")
        with self.assertLogs("netcheck", level="ERROR"):
            result, _ = self._execute(review, history_failed=True)
        self.assertFalse(result["ok"])
        self.assertTrue(result["history_failed"])
        self.assertEqual(result["commands"], 3)
        self.assertEqual(self.store.baselines(), before)
        message = self.page.locator("#bulkResult")
        for text in ("초기화 성공 명령 3건", "이력 저장 실패", "재전송하지 말고"):
            expect(message).to_contain_text(text)
        expect(message).not_to_contain_text("처리 기록은 이력·보고서에서 볼 수 있습니다")
        self.assertEqual(self.world.index, 2)
        self.assertCountEqual(self.commands, [("bb1", RESET), ("wlc1", RADIUS), ("wlc1", PORT)])

    def _failed_history_with_preview(self):
        from playwright.sync_api import expect

        page = self.page
        self.original_approval = self._preview()["approval"]
        page.locator("#bulkRecheck").check()
        # Retain the original control to simulate a queued activation after navigation.
        execute = page.locator("#bulkExecute").element_handle()
        self.writes = []
        def record_write(request):
            path = urlsplit(request.url).path
            if request.method == "POST" and path in (ENDPOINT, "/api/admin/clear", "/api/check"):
                self.writes.append(path)

        page.on("request", record_write)
        page.locator('.tabs [data-tab="history"]').click()
        held = []
        old = f"**/api/run?overview=1&id={self.old}"
        page.route(old, lambda route: held.append(route), times=1)
        with page.expect_request(old):
            page.locator(f'#historyRuns .cell[data-run="{self.old}"]').first.click()
        page.locator('.tabs [data-tab="admin"]').click()
        self._assert_bulk_locked(execute)
        self.assertEqual(len(held), 1)
        held.pop().fulfill(status=503, json={"error": "synthetic history unavailable"})
        expect(page.locator("#retryRun")).to_be_visible()
        expect(page.locator("#chooseLatestRun")).to_be_visible()
        self._assert_bulk_locked(execute)
        return execute

    def _assert_bulk_locked(self, execute):
        from playwright.sync_api import expect

        expect(self.page.locator("#tab-admin")).to_be_visible()
        expect(self.page.locator("#adminClearAll:visible:enabled, #bulkExecute:visible:enabled")).to_have_count(0)
        execute.evaluate("button => button.click()")
        self.assertEqual(self.writes, [])
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.commands, [])
        self.assertEqual(self.world.index, 2)

    def test_failed_history_requires_latest_result_before_reopening_bulk(self):
        from playwright.sync_api import expect

        page = self.page
        execute = self._failed_history_with_preview()
        with page.expect_response("**/api/state") as poll:
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        self.assertEqual(poll.value.json()["latest_run_id"], self.latest)
        expect(page.locator("#chooseLatestRun")).to_be_visible()
        self._assert_bulk_locked(execute)

        held = []
        latest = f"**/api/run?overview=1&id={self.latest}"
        page.route(latest, lambda route: held.append(route), times=1)
        with page.expect_request(latest):
            page.locator("#chooseLatestRun").click()
        self._assert_bulk_locked(execute)
        self.assertEqual(len(held), 1)
        held.pop().continue_()
        expect(page.locator("#adminClearAll")).to_be_visible()
        expect(page.locator("#bulkExecute")).to_be_hidden()
        execute.evaluate("button => button.click()")
        self.assertEqual(self.writes, [])
        review = self._preview()
        self.assertNotEqual(self.original_approval, review["approval"])
        self.assertEqual(self.writes, [ENDPOINT])
        self.assertEqual(len(self.requests), 2)
        self.assertTrue(all(request.get("preview") for request in self.requests))
        self.assertEqual(self.world.index, 2)

    def test_retried_historical_result_keeps_bulk_locked(self):
        from playwright.sync_api import expect

        page = self.page
        execute = self._failed_history_with_preview()
        with page.expect_response(f"**/api/run?overview=1&id={self.old}") as retry:
            page.locator("#retryRun").click()
        self.assertEqual(retry.value.json()["id"], self.old)
        expect(page.locator("#historyBanner")).to_be_visible()
        expect(page.locator("#retryRun")).to_be_hidden()
        self._assert_bulk_locked(execute)

    def test_remote_history_and_superseded_preview_cannot_execute(self):
        from playwright.sync_api import expect

        remote = self._open(remote=True)
        expect(remote.locator("#adminClearAll, #bulkExecute")).to_have_count(0)
        page = self.page
        page.locator('.tabs [data-tab="history"]').click()
        page.locator(f'#historyRuns .cell[data-run="{self.old}"]').first.click()
        expect(page.locator("#historyBanner")).to_be_visible()
        page.locator('.tabs [data-tab="admin"]').click()
        expect(page.locator("#adminClearAll, #bulkExecute")).to_have_count(0)
        page.locator("#backLatest").click()
        self._preview()
        new_run = self.engine.run_blocking("auto")
        self.assertGreater(new_run, self.latest)
        with page.expect_response(lambda r: urlsplit(r.url).path == "/api/run"):
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator("#bulkExecute:visible:enabled")).to_have_count(0)
        expect(page.locator("#bulkResult")).to_contain_text("일괄 작업을 다시")
        self.assertEqual(len(self.requests), 1)
        page.locator("#bulkClose").click()
        self.latest = new_run
        self._preview()
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.commands, [])
