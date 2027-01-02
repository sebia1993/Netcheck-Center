"""Browser check of actual local UI using exclusively synthetic devices."""
from tests.product_browser import BROWSER_SELECTED, launch_options
from pathlib import Path
from threading import Event, Thread
import sys
import unittest
from unittest.mock import patch

from nc.server import App, serve
from tests import test_device_account_commit


@unittest.skipUnless(BROWSER_SELECTED, "Select Edge or a Chromium executable for browser verification")
class DeviceAccountBrowser(unittest.TestCase):
    def test_guidance_uses_saved_reason_and_waits_for_an_explicit_action(self):
        from playwright.sync_api import expect, sync_playwright
        from tests.product_browser import acceptance_screen

        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        app = App(case.engine, Path(__file__).resolve().parents[1] / "web")
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        result = case.engine.store.get_run(case.run)
        slow = result["devices"]["slow"]
        diagnoses = []

        def diagnose(route):
            diagnoses.append(route.request.post_data_json["device"])
            route.fulfill(json={"ok": False, "summary": "합성 진단 결과", "steps": []})

        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page(viewport={"width": 390, "height": 844})
            page.route("**/api/diagnose", diagnose)
            page.route("**/api/run?*", lambda route: route.fulfill(json=result))
            page.goto(origin)
            page.locator('#tab-devices .row[data-dev="reject"]').click()
            drawer = page.locator("#drawerContent")
            advice = drawer.locator(".failure-guidance")
            expect(advice).to_contain_text("공통 계정")
            drawer.get_by_role("button", name="이 장비 계정 확인").click()
            dialog = page.get_by_role("dialog", name="장비별 예외 계정")
            expect(dialog).to_contain_text("192.0.2.1")
            expect(dialog).not_to_contain_text("192.0.2.2")
            dialog.get_by_role("button", name="취소", exact=True).click()
            for source, caption, hint in [
                ("refused", "연결 거부", "포트 번호"),
                ("connection", "연결 실패", "네트워크 연결"),
                ("ssh_banner", "SSH 응답 없음", "SSH 서비스"),
                ("ssh_algo", "SSH 협상 실패", "암호 방식"),
                ("ssh", "SSH 협상 실패", "호환"),
                ("driver_mismatch", "드라이버 불일치", "드라이버 조합"),
                ("blocked", "접속 설정 확인 필요", "계정 지정"),
                ("exception_required", "장비별 계정 재입력 필요", "다시 입력"),
                ("exception_auth", "장비별 계정 인증 실패", "예외 계정"),
                ("unrecognized", "그 외 접속 실패", "접속 오류"),
                ("credential", "계정 미입력", "접속 계정"),
                ("partial", "일부 항목 미수집", "저장된 원본"),
                ("timeout", "접속 시간 초과", "관리망 경로"),
            ]:
                with self.subTest(source=source):
                    slow["connected"] = source == "partial"
                    slow["checks"][0].update(key="cpu" if slow["connected"] else "ssh", source=source)
                    page.reload()
                    expect(page.locator("#verdictLine")).to_contain_text(caption)
                    page.locator('#tab-devices .row[data-dev="slow"]').click()
                    expect(advice).to_contain_text(hint)
                    # A saved reason cannot authorize an account edit for another device.
                    expect(drawer.locator("[data-goaccount]")).to_be_hidden()
                    if source == "credential":
                        drawer.get_by_role("button", name="계정 입력하기").click()
                        expect(page.locator("#accessSettings")).to_be_visible()
                    elif source == "partial":
                        expect(drawer.locator("[data-godiag], [data-gocred]")).to_have_count(0)
            self.assertEqual(diagnoses, [])
            self.assertEqual(case.driver.calls, [])
            acceptance_screen(page, "failure-timeout.png")
            drawer.get_by_role("button", name="접속 진단 실행").click()
            expect(drawer).to_contain_text("합성 진단 결과")
            self.assertEqual(diagnoses, ["slow"])

    def test_stopped_device_account_recovery_is_visible_and_does_not_resume(self):
        from playwright.sync_api import expect, sync_playwright
        case = test_device_account_commit.AccountCommit()
        case.setUp();self.addCleanup(case.doCleanups)
        e=case.engine
        target=e.cfg.get()["devices"][0]
        revision=e.cfg.account_target_revision(target)
        self.assertTrue(e.store.require_session_device_account(target,revision))
        cfg=e.cfg.get();cfg["devices"][0]["enabled"]=False;e.cfg.save(cfg)
        app=App(e,Path(__file__).resolve().parents[1]/"web")
        server=serve(app,"127.0.0.1",0);self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={"width":900,"height":800})
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정").click()
            row=page.locator('tr[data-id="reject"]')
            switch=row.locator('input[data-f=enabled][role=switch][data-device-enabled]')
            expect(switch).to_be_visible()
            expect(switch).not_to_be_checked()
            expect(row.get_by_role("button",name="계정 설정")).to_be_visible()
            row.get_by_role("button",name="계정 설정").click()
            dialog=page.get_by_role("dialog",name="장비별 예외 계정")
            expect(dialog).to_be_visible()
            dialog.get_by_label("사용자 이름").fill("replacement")
            dialog.get_by_label("비밀번호").fill("synthetic")
            dialog.get_by_role("button",name="접속 확인 후 적용").click()
            expect(dialog).not_to_be_visible()
            self.assertFalse(e.cfg.get()["devices"][0]["enabled"])
            expect(row.get_by_role("button",name="계정 설정")).to_be_visible()
            row.get_by_role("button",name="계정 설정").click()
            common=dialog.get_by_role("button",name="공통 계정으로 복귀")
            page.once("dialog",lambda d:d.accept());common.click()
            expect(dialog).not_to_be_visible()
            expect(switch).to_be_visible()
            expect(switch).not_to_be_checked()
            self.assertFalse(e.cfg.get()["devices"][0]["enabled"])
            self.assertEqual([c[0:3] for c in case.driver.calls],[
                ("reject","192.0.2.1","replacement"),("reject","192.0.2.1","fixture")])

    def test_active_rejected_exception_can_be_reentered_in_same_ui(self):
        from playwright.sync_api import expect, sync_playwright
        case = test_device_account_commit.AccountCommit();case.setUp();self.addCleanup(case.doCleanups)
        self.assertEqual(case.apply(case.prepare()),"applied")
        e=case.engine
        run=e.run_blocking()
        self.assertEqual(e.store.get_run(run)["devices"]["reject"]["checks"][0]["source"],"exception_auth")
        app=App(e,Path(__file__).resolve().parents[1]/"web")
        server=serve(app,"127.0.0.1",0);self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={"width":900,"height":800})
            page.goto(f"http://127.0.0.1:{server.server_port}")
            roster = page.locator("#nextRoster")
            expect(roster.locator("summary")).to_contain_text("계정 확인 필요 1대")
            roster.locator("summary").click()
            item = roster.locator("li", has_text="192.0.2.1")
            expect(item).to_contain_text("계정 확인 필요")
            page.get_by_role("tab",name="포트·RADIUS").click()
            expect(page.locator("#adminCoverage")).to_contain_text("확인 불가 2대",timeout=2500)
            expect(page.locator("#adminList .vrrp-ack.ok")).to_have_count(0)
            from tests.product_browser import acceptance_screen
            page.locator("#adminCoverage").scroll_into_view_if_needed()
            acceptance_screen(page, "reliability-unreachable.png")
            page.locator('[data-admin-gap="reject"]').click()
            expect(page.locator("#drawerTitle")).to_contain_text("192.0.2.1")
            page.locator(".drawer-head [data-close]").click()
            page.get_by_role("tab",name="설정").click()
            hint = page.locator("#firstCheckHint")
            expect(hint).to_contain_text("다음 점검 전에 계정과 연결 상태를 확인하세요.")
            hint.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
            acceptance_screen(page, "observation-schedule.png")
            row=page.locator('tr[data-id="reject"]')
            status_filter = page.locator("#accountFilter")
            status_filter.select_option("needs_account")
            expect(row).to_be_visible(timeout=2500)
            expect(row.locator("[data-account-state]")).to_contain_text("예외 · 이번 실행 · 인증 실패")
            expect(page.locator('tr[data-id="slow"]')).to_be_hidden()
            row.scroll_into_view_if_needed()
            page.locator("#drawer").evaluate("el => Promise.all(el.getAnimations().map(a => a.finished))")
            acceptance_screen(page, "reliability-account.png")
            status_filter.select_option("exception")
            expect(row).to_be_visible()
            row.get_by_role("button",name="계정 설정").click()
            dialog=page.get_by_role("dialog",name="장비별 예외 계정")
            expect(dialog.get_by_label("비밀번호")).to_be_visible()
            dialog.get_by_label("사용자 이름").fill("replacement")
            dialog.get_by_label("비밀번호").fill("synthetic")
            case.driver.outcome="rejected"
            dialog.get_by_role("button",name="접속 확인 후 적용").click()
            expect(dialog.get_by_role("status")).to_contain_text("새 계정이 거부됐습니다")
            self.assertEqual(e.resolve_device_account(e.cfg.get()["devices"][0])[1].username,"alternate")
            dialog.get_by_label("비밀번호").fill("synthetic")
            case.driver.outcome="success"
            page.once("dialog",lambda d:d.dismiss())  # optional recheck deliberately refused
            dialog.get_by_role("button",name="접속 확인 후 적용").click()
            expect(dialog).not_to_be_visible()
            self.assertEqual(e.resolve_device_account(e.cfg.get()["devices"][0])[1].username,"replacement")
            expect(row.locator("[data-account-state]")).to_have_text("예외 · 이번 실행")
            status_filter.select_option("needs_account")
            expect(row).to_be_hidden()
            expect(page.locator("#accountFilterEmpty")).to_be_visible()
            page.get_by_role("tab", name="장비 현황").click()
            expect(item).to_contain_text("점검 준비 완료")
            expect(page.locator("#deviceList .recheck-success")).to_have_count(0)
            self.assertEqual([c[0:3] for c in case.driver.calls],[
                ("reject","192.0.2.1","alternate"),("reject","192.0.2.1","replacement"),("reject","192.0.2.1","replacement")])
            self.assertTrue(e.cfg.get()["devices"][0]["enabled"])

    def _open_account_recheck(self, *, both_refused=False):
        from playwright.sync_api import sync_playwright
        from nc.collector import ConnectFailure

        case = test_device_account_commit.AccountCommit()
        case.setUp()
        self.addCleanup(case.doCleanups)
        engine = case.engine
        self.addCleanup(engine.stop)
        if both_refused:
            with patch.object(case.driver, "open", side_effect=ConnectFailure("auth", "synthetic")):
                case.run = engine.run_blocking("manual")
            self.assertTrue(case.run)
        server = serve(App(engine, Path(__file__).resolve().parents[1] / "web"), "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        page = browser.new_page(viewport={"width": 390, "height": 844})
        page.goto(f"http://127.0.0.1:{server.server_port}")
        page.get_by_role("button", name="인증 실패 장비 계정 확인").click()
        dialog = page.get_by_role("dialog", name="장비별 예외 계정")
        dialog.get_by_label("사용자 이름").fill("replacement")
        dialog.get_by_label("비밀번호").fill("synthetic")
        page.once("dialog", lambda d: d.accept())

        return case, page, dialog

    def _account_recheck(self, connected, *, both_refused=False):
        from time import monotonic
        from playwright.sync_api import expect
        from tests.test_e2e_ssh import comware

        case, page, dialog = self._open_account_recheck(both_refused=both_refused)
        engine = case.engine

        class Session:
            def run(self, command, timeout):
                return comware({})(command)

            def close(self):
                pass

        opened = []
        original_open = case.driver.open

        def connect(device, credential, ssh):
            opened.append((device["id"], credential.username))
            return Session() if connected else original_open(device, credential, ssh)

        with patch.object(case.driver, "open", side_effect=connect):
            with page.expect_response(lambda r: r.url.endswith("/api/device-account")
                                      and r.request.post_data_json.get("action") == "recheck") as request:
                dialog.get_by_role("button", name="접속 확인 후 적용").click()
            self.assertEqual(request.value.status, 202)
            deadline = monotonic() + 10
            while engine.running and monotonic() < deadline:
                page.wait_for_timeout(25)
            self.assertFalse(engine.running)
        self.assertEqual(opened, [("reject", "replacement")])
        single = engine.store.get_run(engine.store.list_runs(1)[0]["id"])
        self.assertEqual(single["trigger"], "device-recheck")
        self.assertEqual(set(single["devices"]), {"reject"})
        self.assertIs(single["devices"]["reject"]["connected"], connected)
        self.assertEqual(engine.store.latest_fleet_run_id(), case.run)
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator("#recheckComplete")).to_contain_text(f"단독 재점검 완료 · #{single['id']}")
        expect(page.locator("#fleetScope")).to_contain_text(f"최근 점검 #{case.run} · 2대")
        verdict = "인증 실패 2대" if both_refused else "인증 실패 1대 · 접속 시간 초과 1대"
        expect(page.locator("#verdictLine")).to_have_text(verdict)
        expect(page.locator("#verdictStats .s-unknown dd")).to_have_text("2")
        return page, engine, single

    def _assert_account_and_recheck_notice(self, case, page, outcome):
        from playwright.sync_api import expect

        toast = page.locator("#toast.show")
        expect(toast).to_contain_text(outcome)
        message = toast.inner_text()
        self.assertIn("이번 실행에만 적용했습니다", message)
        self.assertIn(outcome, message)
        self.assertEqual(case.engine.device_account_states()["reject"], "exception_session")
        self.assertEqual(case.engine.creds.get("shared").username, "fixture")
        self.assertEqual([call[0] for call in case.driver.calls], ["reject"])

    def test_recheck_denial_and_applied_account_share_one_notice(self):
        case, page, dialog = self._open_account_recheck()
        with patch.object(case.engine, "start_device_recheck", return_value=False):
            with page.expect_response(lambda r: r.url.endswith("/api/device-account")
                                      and r.request.post_data_json.get("action") == "recheck") as reply:
                dialog.get_by_role("button", name="접속 확인 후 적용").click()
            self.assertEqual(reply.value.status, 409)
        self._assert_account_and_recheck_notice(case, page, "재점검을 시작하지 못했습니다")
        self.assertEqual(len(case.engine.store.list_runs()), 1)

    def test_lost_recheck_response_and_applied_account_share_one_notice(self):
        case, page, dialog = self._open_account_recheck()
        sent = []

        def lose_reply(route):
            if route.request.post_data_json.get("action") != "recheck":
                return route.continue_()
            # The server accepted the recheck, but the browser cannot know that.
            sent.append(route.fetch().status)
            route.abort()

        page.route("**/api/device-account", lose_reply)
        dialog.get_by_role("button", name="접속 확인 후 적용").click()
        self._assert_account_and_recheck_notice(case, page, "재점검 시작 여부를 확인하지 못했습니다")
        self.assertEqual(sent, [202])

    def test_other_auth_failure_requires_fresh_fleet_check_after_single_success(self):
        from playwright.sync_api import expect

        page, engine, single = self._account_recheck(True, both_refused=True)
        expect(page.locator("#nextRoster summary")).to_contain_text("계정 확인 필요 1대")
        expect(page.locator("#deviceAccountBanner")).to_be_visible()
        expect(page.locator("#deviceAccountHeading")).to_contain_text("인증 실패 1대")
        expect(page.locator("#deviceAccountBanner")).to_contain_text("지금 점검")
        page.locator('#deviceList .row[data-dev="slow"]').click()
        expect(page.locator("#drawerContent .failure-guidance")).to_be_visible()
        expect(page.locator("#drawerContent .failure-guidance")).to_contain_text("지금 점검")
        expect(page.locator("#drawerContent [data-goaccount]")).to_be_hidden()
        self.assertNotIn("slow", [row["id"] for row in engine.device_account_actions()])
        self.assertIsNone(engine.prepare_exception_account(
            engine.store.latest_fleet_run_id(), "slow", owner="fixture", authorized=lambda: True))
        devices = {d["id"]: d for d in engine.cfg.get()["devices"]}
        self.assertEqual(engine.resolve_device_account(devices["slow"])[0], "shared")
        self.assertEqual(engine.resolve_device_account(devices["reject"])[0], "exception")
        self.assertIsNone(engine.resolve_device_account(devices["reject"], readonly=False)[1])
        self.assertEqual(engine.store.list_runs(1)[0]["id"], single["id"])

    def test_successful_account_recheck_is_separate_until_next_fleet_run(self):
        from playwright.sync_api import expect

        page, engine, single = self._account_recheck(True)
        expect(page.locator("#deviceAccountBanner")).to_be_visible()
        expect(page.locator("#deviceAccountBanner")).to_have_attribute("data-mode", "info")
        expect(page.locator("#deviceAccountHeading")).to_have_text("장비별 계정 사용 중")
        expect(page.locator("#nextRoster summary")).to_have_text("다음 점검 2대")
        row = page.locator('#deviceList .row[data-dev="reject"]')
        label = row.locator(".recheck-success")
        stamp = page.evaluate("ts => new Date(ts * 1000).toTimeString().slice(0, 5)", single["started"])
        message = f"{stamp} 재점검 · 접속 성공"
        expect(label).to_have_text(message)
        expect(label).to_be_visible()
        expect(page.locator("#deviceList .recheck-success")).to_have_count(1)
        self.assertTrue(label.evaluate("""el => {
            const line = parseFloat(getComputedStyle(el).lineHeight);
            return el.scrollHeight <= Math.ceil(line) && el.scrollWidth <= el.clientWidth;
        }"""))
        page.locator("#showRecheck").click()
        expect(page.locator("#historyBanner")).to_contain_text(f"단독 재점검 #{single['id']}")
        expect(page.locator("#deviceList .recheck-success")).to_have_count(0)
        page.locator("#backLatest").click()
        expect(page.locator("#historyBanner")).to_be_hidden()
        expect(page.locator("#verdictLine")).to_have_text("인증 실패 1대 · 접속 시간 초과 1대")
        expect(label).to_have_text(message)
        latest = engine.run_blocking("auto")
        self.assertGreater(latest, single["id"])
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(page.locator("#fleetScope")).to_contain_text(f"최근 점검 #{latest} · 2대")
        expect(page.locator("#deviceList .recheck-success")).to_have_count(0)

    def test_failed_account_recheck_has_no_success_message(self):
        from playwright.sync_api import expect

        page, _, _ = self._account_recheck(False)
        expect(page.locator("#deviceAccountBanner")).to_be_visible()
        expect(page.locator("#deviceList .recheck-success")).to_have_count(0)
        expect(page.locator("#deviceAccountBanner")).to_have_attribute("data-mode", "review")
        expect(page.locator("#deviceAccountHeading")).to_have_text("장비별 계정 확인")
        expect(page.locator("#nextRoster summary")).to_contain_text("계정 확인 필요 1대")

    def test_existing_overview_distinguishes_refusal_and_timeout_without_probing(self):
        from playwright.sync_api import expect, sync_playwright

        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        app = App(case.engine, Path(__file__).resolve().parents[1] / "web")
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(**launch_options())
            try:
                page = browser.new_page()
                page.goto(origin)
                expect(page.locator("#verdictLine")).to_have_text("인증 실패 1대 · 접속 시간 초과 1대")
                expect(page.locator("#verdictStats .s-unknown dd")).to_have_text("2")
                action = page.evaluate("""async () => {
                    const result = await fetch("/api/device-account", {method:"POST",
                        headers:{"X-NC-Token":window.NC_TOKEN, "Content-Type":"application/json"},
                        body:JSON.stringify({action:"status"})});
                    return await result.json();
                }""")
                self.assertEqual(action, {"status":"ready","pc_storage":False,
                    "account_states":{"reject":"needs_account","slow":"common"},"targets":[
                    {"id":"reject","action":"enroll","run_id":case.run}]})
                opener = page.get_by_role("button",name="인증 실패 장비 계정 확인")
                expect(opener).to_be_visible()
                opener.click()
                dialog = page.get_by_role("dialog",name="장비별 예외 계정")
                expect(dialog).to_be_visible()
                expect(dialog.get_by_label("계정 보관")).to_have_value("session")
                from tests.product_browser import acceptance_screen
                acceptance_screen(page,"04-account-review.png")
                expect(dialog.locator('option[value="pc"]')).to_be_disabled()
                expect(dialog).to_contain_text("Windows 사용자 보관함을 사용할 수 없어")
                expect(dialog).to_contain_text("192.0.2.1")
                expect(dialog).not_to_contain_text("192.0.2.2")
                expect(dialog.get_by_role("button",name="접속 확인 후 적용")).to_be_disabled()
                dialog.get_by_label("사용자 이름").fill("test-user")
                dialog.get_by_label("비밀번호").fill("fixture-credential")
                dialog.get_by_role("button",name="취소",exact=True).click()
                expect(dialog).not_to_be_visible()
                self.assertEqual(case.driver.calls,[])
                opener.click()
                expect(dialog.get_by_label("비밀번호")).to_have_value("")
                dialog.get_by_label("사용자 이름").fill("test-user")
                dialog.get_by_label("비밀번호").fill("fixture-credential")
                case.driver.outcome = "rejected"
                dialog.get_by_role("button",name="접속 확인 후 적용").click()
                expect(dialog.get_by_role("status")).to_contain_text("새 계정이 거부됐습니다")
                self.assertEqual(len(case.driver.calls),1)
                expect(dialog.get_by_label("비밀번호")).to_have_value("")
                case.driver.outcome = "success"
                dialog.get_by_label("비밀번호").fill("fixture-credential")
                dialog.get_by_role("button",name="접속 확인 후 적용").click()
                expect(dialog).not_to_be_visible()
                expect(opener).not_to_be_visible()
                expect(page.locator("#verdictLine")).to_have_text("인증 실패 1대 · 접속 시간 초과 1대")
                page.get_by_role("button",name="장비 계정 관리").click()
                common=dialog.get_by_role("button",name="공통 계정으로 복귀")
                expect(common).to_be_focused()
                expect(dialog.get_by_label("비밀번호")).to_be_visible()
                page.once("dialog",lambda d:d.dismiss())
                common.click()
                self.assertEqual(len(case.driver.calls),2)
                page.once("dialog",lambda d:d.accept())
                case.driver.outcome="rejected"
                common.click()
                expect(dialog.get_by_role("status")).to_contain_text("기존 개별 계정은 그대로")
                self.assertEqual(case.engine.resolve_device_account(case.engine.cfg.get()["devices"][0])[1].username,
                                 "test-user")
                page.once("dialog",lambda d:d.accept())
                case.driver.outcome="success"
                common.click()
                expect(dialog).not_to_be_visible()
                expect(page.locator("#toast")).to_contain_text("이 장비만 공통 계정으로 복귀")
                expect(page.locator("#verdictLine")).to_have_text("인증 실패 1대 · 접속 시간 초과 1대")
                # T03: a new timeout-only or healthy run must clear the old
                # account banner after an actual local status refresh.
                from unittest.mock import patch
                from nc.collector import ConnectFailure
                from tests.test_e2e_ssh import comware

                class HealthySession:
                    def run(self, command, timeout):
                        output = comware({})(command)
                        if command == "show memory summary":
                            output = output.replace("5503612    2514828", "1503612    6514828").replace("31.4%", "81.2%")
                        elif command == "display link-aggregation summary":
                            output = output.replace("1         1           0", "2         0           0")
                        return output
                    def close(self):
                        pass

                for timeout_only in (True, False):
                    def connect(device, credential, ssh):
                        if timeout_only:
                            raise ConnectFailure("timeout", "synthetic timeout")
                        return HealthySession()
                    with patch.object(case.driver, "open", side_effect=connect), patch("nc.collector.time.sleep"):
                        run_id = case.engine.run_blocking()
                    run = case.engine.store.get_run(run_id)
                    self.assertTrue(run and run_id != case.run)
                    self.assertTrue(all(
                        d["connected"] is (not timeout_only) for d in run["devices"].values()))
                    self.assertEqual(run["summary"]["counts"], {
                        "ok": 0 if timeout_only else 2, "unknown": 2 if timeout_only else 0,
                        "warn": 0, "crit": 0})
                    with page.expect_response(lambda response:
                            response.url.endswith("/api/device-account") and
                            response.request.method == "POST" and
                            response.request.post_data_json.get("action") == "status") as current:
                        page.reload()
                    self.assertEqual(current.value.json()["targets"], [])
                    expect(page.locator("#deviceAccountBanner")).to_be_hidden()

                # T16/demo parity: the same local dialog must handle the
                # multiple-target case by keyboard in a narrow dark viewport.
                def refuse(device, credential, ssh):
                    raise ConnectFailure("auth", "synthetic auth rejection")
                with patch.object(case.driver, "open", side_effect=refuse), patch("nc.collector.time.sleep"):
                    case.engine.run_blocking()
                narrow = browser.new_page(viewport={"width":375,"height":690},color_scheme="dark")
                narrow.goto(origin)
                narrow_opener=narrow.get_by_role("button",name="인증 실패 장비 계정 확인")
                expect(narrow_opener).to_be_visible()
                expect(narrow.locator("#deviceAccountMessage")).to_contain_text("2대")
                expect(narrow.get_by_role("tab")).to_have_count(5)
                narrow_opener.focus()
                narrow.keyboard.press("Enter")
                chooser=narrow.get_by_role("dialog",name="장비별 예외 계정")
                expect(chooser).to_be_visible()
                targets=chooser.get_by_label("계정을 확인할 장비")
                expect(targets.locator("option")).to_have_count(2)
                expect(targets).to_be_focused()
                expect(targets).to_have_value("192.0.2.1")
                if sys.platform == "darwin":
                    # Headless macOS Chrome does not expose its native selection popup.
                    targets.select_option("192.0.2.2")
                else:
                    narrow.keyboard.press("ArrowDown")
                expect(targets).to_have_value("192.0.2.2")
                expect(chooser.locator("#deviceAccountEndpoint")).to_contain_text("192.0.2.2")
                narrow.keyboard.press("Tab")
                expect(chooser.get_by_label("사용자 이름")).to_be_focused()
                self.assertTrue(chooser.evaluate(
                    "(d) => d.getBoundingClientRect().left >= 0 && d.getBoundingClientRect().right <= innerWidth"))
                narrow.keyboard.press("Escape")
                expect(chooser).not_to_be_visible()
                expect(narrow_opener).to_be_focused()
                narrow.close()

            finally:
                browser.close()
        self.assertEqual([(c[0],c[2]) for c in case.driver.calls],
                         [("reject","test-user"),("reject","test-user"),("reject","fixture"),("reject","fixture")])
        self.assertEqual(case.engine.resolve_device_account(case.engine.cfg.get()["devices"][0])[0],"shared")

    def test_failed_or_stale_account_save_keeps_existing_binding_and_history(self):
        """T06: verify the real UI and HTTP admission on failed local persistence."""
        from unittest.mock import patch
        from playwright.sync_api import expect, sync_playwright

        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        history = case.engine.store.get_run(case.run)
        app = App(case.engine, Path(__file__).resolve().parents[1] / "web")
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(**launch_options())
            try:
                page = browser.new_page()
                page.goto(origin)
                opener = page.get_by_role("button", name="인증 실패 장비 계정 확인")
                expect(opener).to_be_visible()
                opener.click()
                dialog = page.get_by_role("dialog", name="장비별 예외 계정")
                password = dialog.get_by_label("비밀번호")
                apply = dialog.get_by_role("button", name="접속 확인 후 적용")
                dialog.get_by_label("사용자 이름").fill("synthetic-alternate")
                password.fill("synthetic-credential")
                with patch.object(case.engine.store, "replace_device_account_attachment", return_value=False):
                    with page.expect_response(lambda r: r.url.endswith("/api/device-account") and
                            r.request.post_data_json.get("action") == "apply") as result:
                        apply.click()
                    self.assertEqual(result.value.json(), {"status":"storage_failed"})
                    expect(dialog.get_by_role("status")).to_contain_text("기존 계정은 그대로입니다")
                expect(dialog).to_be_visible()
                expect(password).to_have_value("")
                expect(password).to_be_enabled()
                expect(apply).to_be_disabled()
                password.fill("synthetic-credential")
                case.driver.on_verify = lambda: case.engine.cfg.save(case.engine.cfg.get())
                with page.expect_response(lambda r: r.url.endswith("/api/device-account") and
                        r.request.post_data_json.get("action") == "apply") as stale:
                    apply.click()
                self.assertEqual(stale.value.json(), {"status":"stale"})
                expect(dialog.get_by_role("status")).to_contain_text("점검 결과나 장비 설정이 바뀌었습니다")
                expect(password).to_have_value("")
                expect(password).to_be_focused()
                expect(apply).to_be_disabled()
                dialog.get_by_role("button", name="취소", exact=True).click()
                expect(dialog).not_to_be_visible()
                self.assertEqual(case.engine.store.get_run(case.run), history)
                self.assertEqual(case.engine.store.get_run()["id"], case.run)
                for row in case.engine.cfg.get()["devices"]:
                    mode, credential, _ = case.engine.resolve_device_account(row)
                    self.assertEqual((mode, credential.username), ("shared", "fixture"))
                self.assertEqual([(c[0],c[2]) for c in case.driver.calls],
                                 [("reject","synthetic-alternate")]*2)
            finally:
                browser.close()

    def test_account_action_unavailable_in_history_offline_and_remote_view(self):
        """T14: actual local historical/offline UI and authenticated remote listener."""
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        import time
        from nc.remote import RemoteAccess, make_remote_handler
        from nc.server import _Server
        from playwright.sync_api import expect, sync_playwright

        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        before = case.engine.store.get_run(case.run)
        with patch("nc.collector.time.sleep"):
            latest = case.engine.run_blocking(now=time.time()+120)
        self.assertNotEqual(latest, case.run)
        current = case.engine.store.get_run(latest)
        app = App(case.engine, Path(__file__).resolve().parents[1] / "web")
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        ra = RemoteAccess(app, Path(self.enterContext(TemporaryDirectory()))/"remote-auth.json")
        ra.set_password("fixture-view-only")
        remote = _Server(("127.0.0.1",0), make_remote_handler(ra))
        self.addCleanup(remote.server_close)
        Thread(target=remote.serve_forever, daemon=True).start()
        self.addCleanup(remote.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        remote_origin = f"http://127.0.0.1:{remote.server_port}"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(**launch_options())
            try:
                page = browser.new_page()
                page.goto(origin)
                opener = page.get_by_role("button",name="인증 실패 장비 계정 확인")
                expect(opener).to_be_visible()
                page.get_by_role("tab",name="이력·보고서",exact=True).click()
                page.locator(f'.cell[data-run="{case.run}"]').first.click()
                expect(page.locator("#historyBanner")).to_be_visible()
                expect(page.locator("#deviceAccountBanner")).to_be_hidden()
                expect(opener).to_be_hidden()
                page.get_by_role("tab", name="장비 현황").click()
                page.locator('#tab-devices .row[data-dev="reject"]').click()
                expect(page.locator("#drawerContent .failure-guidance")).to_contain_text("인증 실패")
                expect(page.locator("#drawerContent :is([data-goaccount], [data-gocred], [data-godiag])")).to_have_count(0)
                page.locator("#drawer button[data-close]").click()
                page.locator("#backLatest").click()
                expect(page.locator("#historyBanner")).to_be_hidden()
                expect(opener).to_be_visible()
                page.route("**/api/state", lambda route: route.abort())
                page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
                expect(page.locator("#deviceAccountBanner")).to_be_hidden()
                page.unroute("**/api/state")
                page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
                expect(opener).to_be_visible()
                view = browser.new_page()
                view.goto(remote_origin)
                view.get_by_placeholder("비밀번호").fill("fixture-view-only")
                view.get_by_role("button", name="로그인").click()
                expect(view.locator("#deviceAccountMessage")).to_contain_text("점검 PC에서 계정을 확인하세요")
                expect(view.locator("#deviceAccountOpen")).to_be_hidden()
                view.locator('#tab-devices .row[data-dev="reject"]').click()
                expect(view.locator("#drawerContent .failure-guidance")).to_contain_text("인증 실패")
                expect(view.locator("#drawerContent :is([data-goaccount], [data-gocred], [data-godiag])")).to_have_count(0)
                status = view.evaluate("""async () => (await fetch('/api/device-account', {
                     method:'POST', headers:{'X-NC-Token':window.NC_TOKEN,'Content-Type':'application/json'},
                     body:JSON.stringify({action:'status'})})).status""")
                self.assertEqual(status,403)
                self.assertEqual(case.driver.calls,[])
                self.assertEqual(case.engine.store.get_run(case.run),before)
                self.assertEqual(case.engine.store.get_run(latest),current)
            finally:
                browser.close()

    def test_switch_review_cancels_or_confirms_one_explicit_synthetic_endpoint(self):
        from unittest.mock import Mock
        from nc.switch_identity import SwitchIdentity
        from playwright.sync_api import expect, sync_playwright

        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        app = App(case.engine, Path(__file__).resolve().parents[1] / "web")
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        roster = case.engine.cfg.get()["devices"]
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(**launch_options())
            page = browser.new_page()
            page.goto(origin)
            page.get_by_role("tab",name="설정").click()
            button = page.locator("#addDev")
            chooser = page.locator("dialog#addDeviceDialog")
            button.click()
            expect(chooser).to_be_visible()
            expect(chooser.locator("#lookupDev")).to_be_hidden()
            page.keyboard.press("Escape")
            expect(button).to_be_focused()

            app.switch_inspector = Mock(return_value=SwitchIdentity(
                "aos-s","LAB-SW","Aruba 3810M JL075A","JL075A",None,"verified"))
            page.reload()
            page.get_by_role("tab",name="설정").click()
            def open_single_lookup():
                button.click()
                lookup = chooser.locator("#lookupDev")
                expect(lookup).to_have_accessible_name("IP 조회 후 등록")
                lookup.click()
                single = chooser.locator("#switchReviewOpen")
                expect(single).to_have_accessible_name("한 대 조회")
                expect(single).not_to_contain_text("자동 접속")
                single.click()
                expect(chooser).to_be_hidden()
            open_single_lookup()
            dialog = page.get_by_role("dialog",name="IP로 장비 등록")
            address = dialog.get_by_label("관리 IP")
            expect(dialog).to_contain_text("관리 IP를 입력하고 조회 버튼 또는 Enter를 누르세요.")
            expect(dialog.get_by_label("SSH 포트")).to_have_count(0)
            expect(address).to_be_focused()
            address.fill("192.0.2.77")
            address.press("Enter")
            expect(dialog.get_by_label("표시 호스트명")).to_have_value("LAB-SW")
            self.assertEqual(case.engine.cfg.get()["devices"],roster)
            with page.expect_response(lambda r:r.url.endswith("/api/switch-registration")) as cancelled:
                page.keyboard.press("Escape")
            self.assertEqual(cancelled.value.json()["status"],"cancelled")
            expect(button).to_be_focused()
            self.assertEqual(case.engine.cfg.get()["devices"],roster)

            open_single_lookup()
            address.fill("192.0.2.77")
            address.press("Enter")
            expect(dialog.get_by_label("표시 모델명")).to_have_value("Aruba 3810M JL075A")
            with page.expect_response(lambda r:r.url.endswith("/api/switch-registration")) as edited:
                dialog.get_by_role("button",name="IP 다시 입력",exact=True).click()
            self.assertEqual(edited.value.json()["status"],"cancelled")
            expect(dialog.get_by_role("button",name="이 장비 등록")).to_be_hidden()
            address.fill("192.0.2.78")
            self.assertEqual(case.engine.cfg.get()["devices"],roster)
            address.press("Enter")
            expect(dialog.get_by_label("표시 모델명")).to_have_value("Aruba 3810M JL075A")
            dialog.get_by_label("표시 모델명").fill("Fixture name only")
            dialog.get_by_label("표시 모델명").press("Enter")
            self.assertEqual(case.engine.cfg.get()["devices"],roster)
            dialog.get_by_role("button",name="이 장비 등록").click()
            expect(dialog).not_to_be_visible()
            added = page.locator("#devBody tr").filter(has_text="최근 조회 호스트명: LAB-SW")
            added.locator("summary").click()
            expect(page.get_by_text("최근 조회 모델: Aruba 3810M JL075A")).to_be_visible()
            saved = next(d for d in case.engine.cfg.get()["devices"] if d["host"]=="192.0.2.78")
            self.assertEqual((saved["platform"],saved["model_label"]),("aos-s","Fixture name only"))
            self.assertEqual([c.args[0].host for c in app.switch_inspector.call_args_list],
                             ["192.0.2.77","192.0.2.77","192.0.2.78"])
            # No automatic probe on settings open, focus, or dialog cancellation.
            from dataclasses import replace
            confirmed = app.switch_inspector.return_value
            app.switch_inspector.return_value = replace(confirmed,hostname="LAB-NEW")
            row = page.locator("#devBody tr").filter(has_text="최근 조회 호스트명: LAB-SW")
            reread = row.get_by_role("button",name="이 장비 정보 다시 조회")
            expect(reread).to_have_count(1,timeout=2500)
            row.locator("[data-f=name]").fill("미저장 편집")
            reread.click()
            refresh = page.get_by_role("dialog",name="등록 장비 정보 다시 조회")
            expect(refresh).to_be_hidden()
            row.locator("[data-f=name]").fill("LAB-SW")
            page.reload()
            page.get_by_role("tab",name="설정").click()
            row.locator("summary").click()
            reread.click()
            expect(refresh.get_by_text("192.0.2.78:22",exact=False)).to_be_visible()
            expect(refresh.get_by_role("button",name="취소",exact=True)).to_be_focused()
            page.keyboard.press("Escape")
            expect(reread).to_be_focused()
            self.assertEqual(app.switch_inspector.call_count,3)
            reread.click()
            with page.expect_response(lambda r:r.url.endswith("/api/switch-registration")) as done:
                refresh.get_by_role("button",name="이 장비만 조회",exact=True).click()
            self.assertEqual(done.value.json()["status"],"updated")
            expect(refresh).to_be_hidden()
            expect(page.get_by_text("최근 조회 호스트명: LAB-NEW",exact=True)).to_be_visible()
            new = next(d for d in case.engine.cfg.get()["devices"] if d["id"]==saved["id"])
            self.assertEqual((new["name"],new["model_label"],new["platform"]),
                             (saved["name"],saved["model_label"],saved["platform"]))
            # Both operations compare the exact saved row, even before a tab change or reload.
            current = page.locator(f'#devBody tr[data-id="{saved["id"]}"]')
            switch = current.locator("[data-device-enabled]")
            with page.expect_response("**/api/config") as changed:
                switch.click()
            self.assertEqual(changed.value.status, 200)
            self.assertEqual(changed.value.request.post_data_json["row"], new)
            expect(switch).not_to_be_checked()
            page.locator("#deleteDevices").click()
            current.locator("[data-select-delete]").check()
            page.once("dialog", lambda prompt: prompt.accept())
            with page.expect_response("**/api/config") as deleted:
                page.locator("#bulkDelete").click()
            self.assertEqual(deleted.value.status, 200)
            self.assertEqual(deleted.value.request.post_data_json["rows"], [dict(new, enabled=False)])
            expect(current).to_have_count(0)
            self.assertEqual(case.engine.cfg.get()["devices"], roster)
            self.assertEqual(app.switch_inspector.call_count,4)
            self.assertEqual(app.switch_inspector.call_args.args[0].host,"192.0.2.78")
            self.assertFalse(case.driver.calls)
            browser.close()

    def test_existing_session_required_can_be_reentered_after_restart_without_new_run(self):
        from nc.credentials import CredentialStore
        from nc.engine import Engine
        from nc.store import Store
        from playwright.sync_api import expect, sync_playwright

        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        target = case.engine.cfg.get()["devices"][0]
        self.assertTrue(case.engine.store.require_session_device_account(target,case.engine.cfg.account_target_revision(target)))
        fresh_store = Store(case.engine.store.path)
        self.addCleanup(fresh_store._db.close)
        fresh = Engine(case.engine.cfg,fresh_store,CredentialStore(persistent=False),case.driver)
        app = App(fresh,Path(__file__).resolve().parents[1] / "web")
        # A rare native-runner startup failure hid the re-entry opener. Trace
        # the real request chain without prewarming status or changing waits.
        import os
        from collections import Counter, deque
        from tests.browser_telemetry import error_class
        from time import monotonic
        from urllib.parse import urlsplit
        from unittest.mock import patch
        trace = deque(maxlen=64)
        started = monotonic()
        def record(*fields):
            trace.append((round(monotonic()-started,3),*fields))
        original = app.handle_device_account
        def observe(body, **kwargs):
            if body.get("action") != "status":
                return original(body,**kwargs)
            record("server-account-status-start")
            try:
                code, data = original(body,**kwargs)
            except Exception as exc:
                record("server-account-status-error",error_class(exc))
                raise
            record("server-account-status-result",code,
                   dict(Counter(row.get("action") if row.get("action") in ("restore","override","replace","reenter") else "other" for row in data.get("targets",[]))),
                   len(data.get("common_targets",[])))
            return code, data
        self.enterContext(patch.object(app,"handle_device_account",side_effect=observe))
        server = serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(**launch_options())
            try:
                page = browser.new_page(viewport={"width":375,"height":700},color_scheme="dark")
                paths = {"/", "/app.js", "/api/state", "/api/run", "/api/trends",
                         "/api/events", "/api/vrrp", "/api/device-account"}
                def request_event(kind,request,status=None):
                    path=urlsplit(request.url).path
                    if path in paths:
                        record(kind,request.method,path,status)
                page.on("request",lambda r:request_event("request",r))
                page.on("response",lambda r:request_event("response",r.request,r.status))
                page.on("requestfinished",lambda r:request_event("finished",r))
                page.on("requestfailed",lambda r:request_event("failed",r))
                page.on("pageerror",lambda e:record("pageerror",error_class(e)))
                def capture_shape():
                    try:
                        shape=page.evaluate("""() => {const b=document.querySelector('#deviceAccountBanner'),
                          o=document.querySelector('#deviceAccountOpen');return {
                            ready:document.readyState, bannerPresent:!!b,bannerHidden:b?.hidden,
                            openerPresent:!!o,openerHidden:o?.hidden,
                            restoreLabel:o?.textContent==='재입력할 장비 보기'};}""")
                        record("dom",shape)
                    except Exception as exc:
                        record("dom-error",error_class(exc))
                record("before-goto")
                page.goto(f"http://127.0.0.1:{server.server_port}")
                record("after-goto")
                opener = page.get_by_role("button",name="재입력할 장비 보기")
                try:
                    opener.click()
                except Exception:
                    capture_shape()
                    print("session-reentry-startup-evidence failure",list(trace),flush=True)
                    raise
                record("after-opener-click")
                capture_shape()
                if os.environ.get("NC_BROWSER_TELEMETRY_ALL")=="1":
                    print("session-reentry-startup-evidence success",list(trace),flush=True)
                dialog = page.get_by_role("dialog",name="장비별 예외 계정")
                expect(dialog).to_contain_text("192.0.2.1")
                expect(dialog.get_by_label("사용자 이름")).to_be_focused()
                dialog.get_by_label("사용자 이름").fill("restored-fixture")
                dialog.get_by_label("비밀번호").fill("fixture-credential")
                dialog.get_by_role("button",name="접속 확인 후 적용").click()
                expect(dialog).not_to_be_visible()
                expect(opener).not_to_be_visible()
            finally:
                browser.close()
        self.assertEqual(len(case.driver.calls),1)
        self.assertIsNone(fresh.current_common_refusal(case.run,"reject"))
        self.assertEqual(fresh_store.list_runs(1)[0]["id"],case.run)
        self.assertEqual(fresh.resolve_device_account(target)[1].username,"restored-fixture")

    def test_pc_storage_requires_selection_and_persists_only_the_chosen_device(self):
        from playwright.sync_api import expect, sync_playwright
        from tests.test_device_account_vault import DeviceAccountVaultTests

        vault = DeviceAccountVaultTests()
        self.addCleanup(vault.doCleanups)
        vault.setUp()
        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.engine.creds._persistent = True  # fake user vault for the full HTTP route
        app = App(case.engine, Path(__file__).resolve().parents[1] / "web")
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, kwargs={"poll_interval":0.02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(**launch_options())
            try:
                page = browser.new_page(viewport={"width":375,"height":740},color_scheme="dark")
                page.goto(f"http://127.0.0.1:{server.server_port}")
                opener = page.get_by_role("button",name="인증 실패 장비 계정 확인")
                opener.click()
                dialog = page.get_by_role("dialog",name="장비별 예외 계정")
                storage = dialog.get_by_label("계정 보관")
                expect(storage).to_have_value("session")
                storage.select_option("pc")
                expect(dialog).to_contain_text("현재 Windows 사용자 보관함에 저장합니다")
                dialog.get_by_role("button",name="취소",exact=True).click()
                self.assertFalse(vault.vault.records)
                self.assertFalse(case.driver.calls)
                opener.click()
                expect(storage).to_have_value("session")
                storage.focus()
                if sys.platform == "darwin":
                    storage.select_option("pc")
                else:
                    storage.press("End")
                expect(storage).to_have_value("pc")
                dialog.get_by_label("사용자 이름").fill("fixture-pc-user")
                dialog.get_by_label("비밀번호").fill("fixture-pc-secret")
                dialog.get_by_role("button",name="접속 확인 후 적용").click()
                expect(dialog).not_to_be_visible()
                expect(page.locator("#toast")).to_contain_text("이 PC에 저장했습니다")
                expect(page.locator("#verdictLine")).to_have_text("인증 실패 1대 · 접속 시간 초과 1대")
            finally:
                browser.close()
        self.assertEqual([c[0] for c in case.driver.calls],["reject"])
        target, other = case.engine.cfg.get()["devices"]
        self.assertEqual(case.engine.resolve_device_account(target)[1].username,"fixture-pc-user")
        self.assertEqual(case.engine.resolve_device_account(other)[0],"shared")

    def test_unavailable_switch_lookup_preserves_manual_registration_without_reads(self):
        from playwright.sync_api import expect, sync_playwright

        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        before = case.engine.cfg.get()["devices"]
        app = App(case.engine, Path(__file__).resolve().parents[1] / "web")
        self.assertIsNone(app.switch_inspector)
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page()
            requests = []
            page.on("request", lambda request: requests.append(request.url) if "/api/switch-registration" in request.url else None)
            # Click Settings while the first accepted server state is still in flight.
            held_state = []
            page.route("**/api/state", lambda route: held_state.append(route))
            with page.expect_request("**/api/state"):
                page.goto(f"http://127.0.0.1:{server.server_port}")
            settings = page.get_by_role("tab", name="설정", exact=True)
            settings.click()
            expect(settings).to_have_attribute("aria-selected", "true")
            expect(page.locator("#switchLookupUnavailable")).to_be_hidden()
            self.assertTrue(held_state, "first state must still be held when Settings opens")
            for route in held_state:
                route.continue_()
            page.unroute("**/api/state")
            manual = page.get_by_role("button",name="장비 추가",exact=True)
            expect(manual).to_be_enabled()
            rows = page.locator("#devBody tr")
            visible_rows = rows.count()
            manual.focus()
            manual.press("Enter")
            chooser = page.locator("dialog#addDeviceDialog")
            expect(chooser).to_be_visible()
            expect(chooser.locator("#lookupDev")).to_be_hidden()
            expect(chooser.locator("#switchLookupUnavailable")).to_contain_text(
                "자동 조회를 사용할 수 없습니다. ‘장비 추가’에서 직접 입력하세요.")
            direct = chooser.locator("#addManual")
            expect(direct).to_have_accessible_name("직접 입력")
            direct.focus()
            direct.press("Enter")
            expect(chooser).to_be_hidden()
            expect(rows).to_have_count(visible_rows+1)
            draft = rows.last
            summary = draft.locator("summary")
            expect(summary).to_contain_text("SSH 22")
            expect(draft.locator("[data-f=port]")).to_be_hidden()
            expect(draft.locator("[data-f=role]")).to_have_value("")
            expect(draft.locator("[data-f=cluster]")).to_be_hidden()
            expect(draft.locator("[data-f=name]")).to_have_attribute("placeholder", "장비 이름")
            draft.locator("[data-f=role]").select_option("BB")
            expect(draft.locator("[data-f=name]")).to_have_attribute("placeholder", "예: 백본 3호기")
            expect(draft.locator("[data-f=cluster]")).to_be_hidden()
            expect(draft.locator("[data-f=cluster_primary]")).to_be_hidden()
            summary.press("Enter")
            expect(draft.locator("[data-baseline]")).to_contain_text("첫 점검 후 생성")
            draft.locator("[data-f=protocol]").select_option("telnet")
            expect(summary).to_contain_text("Telnet 23")
            draft.locator("[data-f=role]").select_option("MM")
            expect(summary).to_contain_text("SSH 22")
            expect(draft.locator("[data-f=cluster]")).to_be_hidden()
            draft.locator("[data-f=role]").select_option("WLC")
            expect(draft.locator("[data-f=name]")).to_have_attribute("placeholder", "예: WLC-IN-01")
            expect(draft.locator("[data-f=cluster_primary]")).to_be_enabled()
            self.assertFalse(requests)
        self.assertEqual(case.engine.cfg.get()["devices"],before)
        self.assertFalse(case.driver.calls)

    def test_model_display_edit_preserves_saved_platform_without_running_checks(self):
        from playwright.sync_api import expect, sync_playwright

        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        from nc.switch_identity import SwitchDisplay, SwitchIdentity
        from nc.switch_registration_review import checked_switch_endpoint

        cfg, revision = case.engine.cfg.review_snapshot()
        endpoint = checked_switch_endpoint("192.0.2.70",None,cfg["devices"])
        reviewed = case.engine.cfg.add_reviewed_switch(endpoint, SwitchDisplay(
            SwitchIdentity("aos-s","LAB-70","Aruba 3810M JL075A","JL075A",None,"verified")).edit(
                label="회의실 별칭", model_label="<표시 전용>"),expected_revision=revision)
        app = App(case.engine, Path(__file__).resolve().parents[1] / "web")
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page()
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab", name="설정", exact=True).click()
            row = page.locator(f'#devBody [data-id="{reviewed["id"]}"]')
            expect(row.locator("[data-f=model_label]")).to_be_hidden()
            row.locator("summary").click()
            label = row.get_by_role("textbox", name="표시용 모델명", exact=True)
            expect(label).to_have_value("<표시 전용>")
            expect(label).to_have_attribute("placeholder", "Aruba 3810M JL075A")
            expect(row.locator("[data-detected-model-label]")).to_have_text("최근 조회 모델: Aruba 3810M JL075A")
            identifier = case.engine.cfg.account_target_revision(reviewed)

            def submitted(response):
                if not response.url.endswith("/api/config") or response.request.method != "POST":
                    return None
                devices = response.request.post_data_json.get("after", {}).get("devices", [])
                return next((d for d in devices if d["id"] == reviewed["id"]), None)

            def check_saved(response, expected):
                self.assertEqual(response.status, 200)
                self.assertEqual(set(response.request.post_data_json["after"]), {"devices"})
                saved = next(d for d in response.json()["config"]["devices"] if d["id"] == reviewed["id"])
                self.assertEqual((saved.get("model_label", ""), saved["platform"]), (expected, "aos-s"))
                self.assertEqual(case.engine.cfg.account_target_revision(saved), identifier)
                expect(label).to_have_attribute("placeholder", "Aruba 3810M JL075A")
                expect(page.locator("#saveCfg")).to_be_disabled()

            original_field = label.element_handle()
            with page.expect_response(lambda r: submitted(r) is not None) as result:
                label.fill("JL074A 별칭")
            check_saved(result.value, "JL074A 별칭")
            expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
            expect(label).to_have_value("JL074A 별칭")

            # The autosave acknowledges rows in place. Delay its real response
            # after commit and type a newer draft before that response arrives.
            entered, release = Event(), Event()
            post = app.handle_post

            def hold_restore(path, body):
                response = post(path, body)
                if path == "/api/config" and not entered.is_set():
                    entered.set()
                    if not release.wait(20):
                        raise AssertionError("model restoration response was not released")
                return response

            with patch.object(app, "handle_post", hold_restore):
                try:
                    with page.expect_response(lambda r: (submitted(r) or {}).get("model_label") == "남길 모델 별칭") as newer:
                        with page.expect_response(lambda r: (submitted(r) or {}).get("model_label") == "") as restored:
                            row.get_by_role("button", name="모델명 자동값 복원", exact=True).click()
                            expect(label).to_be_focused()
                            expect(label).to_have_value("")
                            expect(row.locator("[data-f=name]")).to_have_value("회의실 별칭")
                            self.assertTrue(entered.wait(8), "model restoration did not autosave")
                            label.fill("남길 모델 별칭")
                            release.set()
                        check_saved(restored.value, "")
                        expect(label).to_have_value("남길 모델 별칭")
                    check_saved(newer.value, "남길 모델 별칭")
                finally:
                    release.set()
            expect(label).to_have_value("남길 모델 별칭")
            expect(row.locator("[data-restore-hostname]")).to_have_attribute("data-restore-hostname", "LAB-70")
            self.assertTrue(original_field.evaluate("field => field.isConnected"))
            name = row.locator("[data-f=name]")
            expect(name).to_have_value("회의실 별칭")
            with page.expect_response(lambda r: (submitted(r) or {}).get("name") == "LAB-70") as result:
                row.get_by_role("button", name="호스트명 자동값 복원").click()
                expect(name).to_have_value("LAB-70")
            check_saved(result.value, "남길 모델 별칭")
            self.assertNotIn("detected_hostname", submitted(result.value))
            self.assertNotIn("detected_model_label", submitted(result.value))
            saved = next(d for d in result.value.json()["config"]["devices"] if d["id"] == reviewed["id"])
            self.assertEqual((saved["name"], saved["model_label"], saved["platform"]),
                             ("LAB-70", "남길 모델 별칭", "aos-s"))
            self.assertEqual(case.engine.cfg.account_target_revision(saved), identifier)
            self.assertEqual(len(case.engine.store.list_runs(10)), 1)
            self.assertFalse(case.driver.calls)
