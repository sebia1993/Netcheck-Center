"""Installed web exit must finish autosaves and protect manual drafts."""
import os
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from nc.config import ConfigStore
from tests.product_browser import BROWSER_SELECTED, acceptance_screen, launch_options
from tests.test_installed_web import LocalFixture


@unittest.skipUnless(BROWSER_SELECTED, "Select a local Chromium browser or Edge")
class SettingsExitBrowser(LocalFixture):
    def setUp(self):
        super().setUp()
        from playwright.sync_api import sync_playwright, expect
        self.expect = expect
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        self.page = page = browser.new_page(viewport={"width": 1440, "height": 980}, locale="ko-KR")
        self.errors, self.posts, self.dialogs = [], [], []
        page.on("pageerror", lambda err: self.errors.append(str(err)))
        page.goto(f"{self.origin}/#ticket={self.session.issue()}&window=1234567812345678")
        page.locator('[data-tab="settings"]').click()
        self.row = page.locator('#devBody tr[data-id="bb1"]')
        self.name = self.row.locator('[data-f="name"]')
        expect(self.name).to_have_value("백본 1호기")
        page.on("request", self.record_post)
        page.on("dialog", self.confirm)

    def record_post(self, request):
        if request.method == "POST":
            self.posts.append(urlsplit(request.url).path)

    def confirm(self, dialog):
        self.dialogs.append(dialog.message)
        if self.accept:
            dialog.accept()
        else:
            dialog.dismiss()

    def quit(self, accept=True):
        self.accept = accept
        self.dialogs.clear()
        self.page.locator("#quitBtn").click()

    def assert_stopped(self):
        self.expect(self.page.get_by_role("heading", name="프로그램을 종료했습니다.")).to_be_visible()
        self.assertTrue(self.session.stopped.is_set())

    def test_controller_display_labels_survive_unrelated_autosave_and_explicit_edits(self):
        cfg = self.engine.cfg
        settings = cfg.get()
        settings["devices"] = [
            dict(name="CORE-01", role="BB", host="192.0.2.10"),
            dict(name="MM-01", role="MM", host="192.0.2.11", model_label="MM-기존"),
            dict(name="WLC-IN-01", role="WLC", host="192.0.2.12", cluster="IN", model_label="WLC-기존"),
        ]
        original = cfg.save(settings)["devices"]
        page = self.page
        page.reload()
        page.locator('[data-tab="settings"]').click()

        def row(role):
            return page.locator(f'#devBody tr[data-role="{role}"]:visible')

        def save(edit, labels):
            with page.expect_response("**/api/config") as response:
                edit()
            self.assertEqual(response.value.status, 200)
            self.expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
            saved = ConfigStore(cfg.path).get()["devices"]
            self.assertEqual([d.get("model_label") for d in saved[1:]], labels)
            self.assertEqual([d["id"] for d in saved], [d["id"] for d in original])
            for before, after in zip(original[1:], saved[1:]):
                self.assertEqual({**after, "model_label":before["model_label"]}, before)

        save(lambda: row("BB").locator('[data-f="name"]').fill("CORE-02"), ["MM-기존", "WLC-기존"])
        page.locator('[data-tab="devices"]').click()
        page.locator('[data-tab="settings"]').click()
        for role in ("MM", "WLC"):
            row(role).locator("summary").click()
            self.expect(row(role).locator('[data-f="model_label"]')).to_have_value(role + "-기존")
        save(lambda: row("MM").locator('[data-f="model_label"]').fill("MM-수정"), ["MM-수정", "WLC-기존"])
        save(lambda: row("WLC").locator("[data-restore-model]").click(), ["MM-수정", None])
        self.assertEqual(self.errors, [])

    def test_refresh_guard_spans_pending_sending_and_failed_edits_until_ack(self):
        page = self.page
        note = page.locator("#devAutoNote")
        self.accept = False
        held = []
        page.route("**/api/config", lambda route: held.append(route), times=1)

        def cancel_refresh():
            with page.expect_event("dialog", timeout=5000) as prompt:
                page.evaluate("() => { setTimeout(() => location.reload(), 0); }")
            self.assertEqual(prompt.value.type, "beforeunload")
            self.expect(self.name).to_have_value("유선망 3호기")

        self.name.click()  # Browsers only allow beforeunload prompts after user interaction.
        self.name.fill("유선망 3호기")
        self.expect(note).to_contain_text("자동 저장 대기")
        cancel_refresh()
        self.expect(note).to_contain_text("자동 저장 중")
        cancel_refresh()
        self.assertEqual(len(held), 1)
        held[0].fulfill(status=500, json={"error": "저장 실패"})
        self.expect(note).to_contain_text("저장 실패")
        cancel_refresh()
        page.locator("#retryDeviceSave").click()
        self.expect(note).to_contain_text("자동 저장됨")
        page.reload()
        page.locator('[data-tab="settings"]').click()
        self.expect(self.name).to_have_value("유선망 3호기")
        self.assertEqual(len(self.dialogs), 3)
        self.assertEqual(self.posts.count("/api/config"), 2)
        self.assertEqual(self.errors, [])

    def test_group_rename_saves_on_first_click_and_guards_edits(self):
        page = self.page
        self.accept = False
        page.locator('[data-tab="devices"]').click()
        topo = page.locator("#topo")
        def edit():
            topo.get_by_role("button", name="구성도 관리").click()
            topo.get_by_role("button", name="그룹·소속 편집").click()
        edit()
        field = topo.get_by_label("백본 이름", exact=True)
        field.click()
        field.fill("연구팀")
        # No Tab or blur between editing the text and clicking Save.
        topo.get_by_role("button", name="구성도 저장").click()
        self.expect(topo.get_by_role("status")).to_contain_text("저장했습니다")
        self.assertEqual(self.posts.count("/api/config"), 1)
        page.reload()
        edit()
        field = topo.get_by_label("연구팀 이름", exact=True)
        field.click()
        field.fill("MM")
        topo.get_by_role("button", name="구성도 저장").click()
        self.expect(topo.get_by_role("status")).to_contain_text("중복")
        self.assertEqual(self.posts.count("/api/config"), 1)
        field = topo.locator('input[aria-invalid="true"]').first
        field.fill("다른 그룹")
        self.expect(topo.get_by_role("status")).to_contain_text("저장되지")
        with page.expect_event("dialog", timeout=4000) as prompt:
            page.evaluate("() => { setTimeout(() => location.reload(), 0); }")
        self.assertEqual(prompt.value.type, "beforeunload")
        self.assertIn("다른 그룹", topo.locator("input").evaluate_all("nodes=>nodes.map(n=>n.value)"))
        topo.get_by_role("button", name="취소", exact=True).click()
        page.reload()
        edit()
        self.expect(topo.get_by_label("연구팀 이름", exact=True)).to_have_value("연구팀")
        self.assertEqual(len(self.dialogs), 1)
        self.assertEqual(self.errors, [])

    def test_manual_edits_guard_reload_until_saved_or_reverted(self):
        page = self.page
        self.accept = False
        title, notify = page.locator("#sSite"), page.locator("#rNotify")
        saved = title.input_value()
        title.fill("연구센터")
        notify.click()
        self.expect(page.locator("#settingsPending")).to_contain_text("2개")
        page.get_by_role("tab", name="장비 현황").click()
        with page.expect_event("dialog", timeout=4000) as prompt:
            page.evaluate("() => { setTimeout(() => location.reload(), 0); }")
        self.assertEqual(prompt.value.type, "beforeunload")
        page.locator('[data-tab="settings"]').click()
        self.expect(title).to_have_value("연구센터")
        self.expect(page.locator("#settingsPending")).to_contain_text("2개")
        title.fill(saved)
        self.expect(page.locator("#settingsPending")).to_contain_text("1개")
        notify.click()
        self.expect(page.locator("#settingsPending")).to_be_hidden()
        page.reload()
        page.locator('[data-tab="settings"]').click()
        title.fill("새 센터")
        page.locator("#saveCfg").click()
        self.expect(page.locator("#siteName")).to_have_text("새 센터")
        self.expect(page.locator("#settingsPending")).to_be_hidden()
        page.reload()
        self.expect(page.locator("#siteName")).to_have_text("새 센터")
        self.assertEqual(len(self.dialogs), 1)
        self.assertEqual(self.errors, [])

    def test_quit_flushes_pending_name_and_stops_refresh(self):
        self.name.fill("수정한 백본")
        self.expect(self.page.locator("#devAutoNote")).to_contain_text("자동 저장 대기")
        self.quit()
        self.assert_stopped()
        writes = [p for p in self.posts if p in ("/api/config", "/api/quit")]
        self.assertEqual(writes, ["/api/config", "/api/quit"])
        saved = ConfigStore(self.root / "config.json").get()
        self.assertEqual(next(d["name"] for d in saved["devices"] if d["id"] == "bb1"), "수정한 백본")
        self.posts.clear()
        self.page.evaluate("""() => {
            window.dispatchEvent(new Event("focus"));
            document.dispatchEvent(new Event("visibilitychange"));
        }""")
        self.page.wait_for_timeout(5100)  # Cross both the autosave and refresh deadlines.
        self.assertEqual(self.posts, [])
        self.assertEqual(self.errors, [])

    def test_invalid_address_and_failed_save_keep_edits_open(self):
        ip = self.row.locator('[data-f="host"]')
        original = ip.input_value()
        ip.fill("192.0.2.999")
        self.quit()
        self.expect(self.page.locator("#devAutoNote")).to_contain_text("저장 보류")
        self.expect(ip).to_have_value("192.0.2.999")
        self.assertNotIn("/api/config", self.posts)
        self.assertNotIn("/api/quit", self.posts)
        self.assertFalse(self.session.stopped.is_set())

        self.page.route("**/api/config", lambda route: route.fulfill(status=500, json={"error": "저장 실패"}))
        ip.fill(original)
        self.name.fill("재시도할 백본")
        self.quit()
        self.expect(self.page.locator("#devAutoNote")).to_contain_text("저장 실패")
        self.expect(self.name).to_have_value("재시도할 백본")
        self.assertIn("/api/config", self.posts)
        self.assertNotIn("/api/quit", self.posts)
        self.assertFalse(self.session.stopped.is_set())
        self.assertEqual(self.errors, [])

    def test_copy_failure_during_quit_keeps_original_and_allows_retry(self):
        self.enterContext(patch.dict(os.environ, NC_STATE_DIR=str(self.root / "pc")))
        cfg = self.engine.cfg
        cfg.backup = True
        cfg.save(cfg.get())
        previous = cfg.backup_path().read_bytes()
        self.name.fill("백본 원본 저장")
        with patch("nc.secure.protect_text", side_effect=OSError("copy failure")):
            self.quit()
            self.expect(self.page.locator("#backupBanner")).to_be_visible()
        self.assertNotIn("/api/quit", self.posts)
        self.assertEqual(cfg.backup_path().read_bytes(), previous)
        self.assertEqual(ConfigStore(cfg.path).get()["devices"][0]["name"], "백본 원본 저장")
        self.page.locator("#sSite").fill("아직 저장하지 않은 이름")
        retry = self.page.locator("#retryBackup")
        retry.scroll_into_view_if_needed()
        acceptance_screen(self.page, "backup-retry.png")
        retry.click()
        self.expect(self.page.locator("#backupBanner")).to_be_hidden()
        restored = ConfigStore(self.root / "recovered.json", backup=True)
        self.assertEqual(restored.get()["devices"][0]["name"], "백본 원본 저장")
        self.assertNotEqual(restored.get()["site_name"], "아직 저장하지 않은 이름")
        self.expect(self.page.locator("#sSite")).to_have_value("아직 저장하지 않은 이름")
        self.assertEqual(self.errors, [])

    def test_manual_settings_and_credentials_require_explicit_discard(self):
        site = self.page.locator("#sSite")
        user = self.page.locator("#user-shared")
        previous = site.input_value()
        for field, draft in ((site, "변경한 사업장"), (user, "draft-user")):
            field.fill(draft)
            self.quit(accept=False)
            self.assertEqual(len(self.dialogs), 1)
            self.assertIn("저장하지 않은", self.dialogs[0])
            self.assertIn("버리고", self.dialogs[0])
            self.expect(field).to_have_value(draft)
            self.assertFalse(self.session.stopped.is_set())
            self.assertNotIn("/api/quit", self.posts)
            site.fill(previous)  # Also exercise an account-only draft.
        site.fill("변경한 사업장")
        self.quit()
        self.assert_stopped()
        self.assertEqual(len(self.dialogs), 1)
        self.assertIn("버리고", self.dialogs[0])
        self.assertNotIn("/api/config", self.posts)
        self.assertNotIn("/api/credentials", self.posts)
        self.assertEqual(self.engine.cfg.get()["site_name"], previous)
        self.assertEqual(self.engine.creds.get("shared").username, "u")
        self.assertEqual(self.errors, [])
