from unittest import TestCase
from nc.switch_registration_review import SwitchEndpoint, SwitchRegistrationReview


class TemporarySwitchAccountTests(TestCase):
    def test_retry_requires_bound_explicit_rejection_and_consumes_once(self):
        review=SwitchRegistrationReview()
        endpoint=SwitchEndpoint("192.0.2.22",22)
        scope=dict(owner="a",config_revision=1,account_revision=2)
        token=review.begin(endpoint,**scope)
        self.assertIsNone(review.retry(token,endpoint,**scope))
        self.assertTrue(review.offer_retry(token,endpoint,**scope))
        self.assertIsNone(review.retry(token,SwitchEndpoint(endpoint.host,2222),**scope))
        replacement=review.retry(token,endpoint,**scope)
        self.assertNotEqual(token,replacement)
        self.assertIsNone(review.retry(token,endpoint,**scope))
        self.assertFalse(review.offer_retry(replacement,endpoint,**scope))

    def test_engine_retry_and_confirm_never_persist_temporary_credentials(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from nc.config import ConfigStore
        from nc.credentials import Credential, CredentialStore
        from nc.engine import Engine
        from nc.store import Store
        from nc.switch_identity import SwitchIdentity
        from nc.server import App

        root=Path(self.enterContext(TemporaryDirectory()))
        cfg=ConfigStore(root/"cfg.json")
        creds=CredentialStore(persistent=False)
        creds.set("shared",Credential("common","original secret"),False)
        engine=Engine(cfg,Store(root/"obs.db"),creds,object())
        self.addCleanup(engine.store._db.close)
        app=App(engine,root)
        evidence=SwitchIdentity("comware","fixture","HPE FF 5940",None,"7.1", "verified")
        calls=[]
        def inspect(endpoint,account,ssh):
            calls.append((endpoint,account.username,account.password))
            return evidence if account.username=="temporary" else "auth_rejected"
        app.switch_inspector=inspect
        body={"window":"a"*32,"host":"192.0.2.22","port":22}
        def action(action,**values):
            return app.handle_switch_registration({"action":action,**body,**values},owner="fixture",authorized=lambda:True)
        original=cfg.review_snapshot()
        status,preview=action("preview",allow_temporary=True)
        self.assertEqual(status,422)
        retry={"receipt":preview["retry_receipt"],"username":"temporary","password":"ephemeral only"}
        self.assertEqual(action("retry_temporary",**{**retry,"port":2222})[0],409)
        status,second=action("retry_temporary",**retry)
        self.assertEqual(status,200)
        self.assertEqual(cfg.review_snapshot(),original)
        self.assertNotIn("ephemeral only",str(second))
        self.assertEqual(action("retry_temporary",**retry)[0],409)
        self.assertEqual(action("confirm",receipt=second["receipt"])[0],200)
        self.assertEqual(len(calls),2)
        self.assertEqual(calls[-1],(SwitchEndpoint(body["host"],22),"temporary","ephemeral only"))
        self.assertEqual(creds.review_shared()[0].username,"common")
        saved=[d for d in cfg.get()["devices"] if d["host"]==body["host"]]
        self.assertEqual(len(saved),1)
        self.assertFalse(saved[0]["enabled"])
        self.assertEqual(saved[0]["registration_hold"],"account")
        self.assertIsNone(engine.reviewed_command_model(saved[0]["id"]))
        self.assertNotIn("ephemeral only",(root/"cfg.json").read_text())
        from types import SimpleNamespace
        engine.driver=SimpleNamespace(verify_account_only=lambda device,account,ssh:"success")
        identifier=saved[0]["id"]
        self.assertIn({"id":identifier,"action":"restore"},engine.device_account_actions())
        receipt=engine.prepare_exception_account(None,identifier,owner="fixture",authorized=lambda:True)
        self.assertIsNotNone(receipt)
        self.assertEqual(engine.apply_exception_account(None,identifier,receipt,Credential("local","fixture"),
            owner="fixture",authorized=lambda:True,storage="session"),"applied")
        current=next(d for d in cfg.get()["devices"] if d["id"]==identifier)
        self.assertFalse(current["enabled"])
        self.assertNotIn("registration_hold",current)


    def test_browser_temporary_flow(self):
        from tests.product_browser import BROWSER_SELECTED, launch_options
        from pathlib import Path
        from threading import Thread
        from tests.test_device_account_commit import AccountCommit
        from tests.test_switch_bulk_browser import open_ip_lookup
        from nc.server import App, serve
        from nc.switch_identity import SwitchIdentity
        if not BROWSER_SELECTED:self.skipTest("Select Edge or a Chromium executable")
        from playwright.sync_api import expect,sync_playwright
        case=AccountCommit()
        case.setUp()
        self.addCleanup(case.doCleanups)
        app=App(case.engine,Path(__file__).resolve().parents[1]/"web")
        calls=[]
        def observe(endpoint,account,_):
            calls.append((endpoint,account.username))
            return (SwitchIdentity("comware","fixture","HPE FF 5940",None,"7.1","verified")
                    if account.username=="temporary" else "auth_rejected")
        app.switch_inspector=observe
        server=serve(app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        with sync_playwright() as p,p.chromium.launch(**launch_options()) as browser:
            page=browser.new_page()
            page.goto(f"http://127.0.0.1:{server.server_port}")
            page.get_by_role("tab",name="설정",exact=True).click()
            dialog=open_ip_lookup(page)
            dialog.get_by_label("관리 IP").fill("192.0.2.78")
            page.wait_for_timeout(650)
            self.assertEqual(calls, [])
            dialog.get_by_label("관리 IP").press("Enter")
            expect(dialog.locator("#switchTemporaryForm")).to_be_visible()
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], SwitchEndpoint("192.0.2.78", 22))
            dialog.get_by_label("임시 조회 계정").fill("temporary")
            dialog.get_by_label("임시 비밀번호").fill("nothing persists")
            dialog.get_by_role("button",name="이 장비만 다시 조회").click()
            expect(dialog.locator("#switchConfirmForm")).to_be_visible()
            expect(dialog.locator("#switchTemporaryPassword")).to_have_value("")
            expect(dialog.locator("#switchOpenAccountAfter")).to_be_visible()
            expect(dialog.locator("#switchOpenAccountAfter")).not_to_be_checked()
            assert len(calls)==2 and calls[-1]==(SwitchEndpoint("192.0.2.78",22),"temporary")
            original=case.engine.cfg.get()["devices"]
            self.assertFalse(any(d["host"]=="192.0.2.78" for d in original))
            dialog.get_by_role("button",name="취소",exact=True).click()
            expect(dialog).not_to_be_visible()
            expect(page.locator("#addDev")).to_be_focused()
            self.assertEqual(case.engine.cfg.get()["devices"],original)
            dialog=open_ip_lookup(page)
            expect(dialog.get_by_label("관리 IP")).to_have_value("")
            expect(dialog.locator("#switchTemporaryForm")).to_be_hidden()
            expect(dialog.locator("#switchTemporaryPassword")).to_have_value("")
            dialog.get_by_label("관리 IP").fill("192.0.2.78")
            dialog.get_by_role("button",name="조회",exact=True).click()
            expect(dialog.locator("#switchTemporaryForm")).to_be_visible()
            dialog.get_by_label("임시 조회 계정").fill("temporary")
            dialog.get_by_label("임시 비밀번호").fill("nothing persists")
            dialog.get_by_role("button",name="이 장비만 다시 조회").click()
            expect(dialog.locator("#switchOpenAccountAfter")).not_to_be_checked()
            dialog.locator("#switchOpenAccountAfter").check()
            dialog.get_by_role("button",name="이 장비 등록").click()
            account=page.locator("#deviceAccountDialog")
            expect(account).to_be_visible()
            expect(account.get_by_label("계정 보관")).to_have_value("session")
            expect(account.get_by_label("비밀번호")).to_have_value("")
            added=next(d for d in case.engine.cfg.get()["devices"] if d["host"]=="192.0.2.78")
            self.assertFalse(added["enabled"])
            self.assertEqual(added["registration_hold"],"account")
            self.assertEqual(len(calls),4)
