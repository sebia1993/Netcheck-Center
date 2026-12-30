"""T13: an administrator preview cannot authorize a changed account."""
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock

from nc.credentials import Credential, CredentialStore
from nc.server import App
from tests.test_stability_followup_admin import FIRST, setup


class AdminAccountFreshness(TestCase):
    def fixture(self):
        engine, store, session=setup({}, "reset counters interface {target}")
        credentials=CredentialStore(persistent=False)
        credentials.set("shared",Credential("fixture-old","synthetic-old"),False)
        engine.creds=credentials
        store.run["devices"]["bb"].update(connected=True,host="192.0.2.1",port=22,protocol="ssh")
        engine.driver.open=Mock(side_effect=AssertionError("Stale authorization must not open transport"))
        return App(engine,Path("web")),store,session,credentials

    def test_account_change_between_preview_and_confirmation_is_rejected_without_transport(self):
        for bulk in (False,True):
            with self.subTest(bulk=bulk):
                app,store,session,credentials=self.fixture()
                path="/api/admin/clear_all" if bulk else "/api/admin/clear"
                body={"run_id":7} if bulk else {"run_id":7,"device":"bb","key":"crc","target":FIRST}
                code,preview=app.handle_post(path,dict(body,preview=True))
                self.assertEqual(code,200)
                self.assertNotIn("synthetic-old", repr(preview))
                credentials.set("shared",Credential("fixture-new","synthetic-new"),False)
                code,result=app.handle_post(path,dict(body,review=preview["review"]))
                self.assertEqual(code,409,result)
                app.engine.driver.open.assert_not_called()
                self.assertEqual(session.commands,[])
                self.assertEqual(store.events,[])

    def test_account_change_while_synthetic_transport_opens_prevents_dispatch(self):
        for bulk in (False,True):
            with self.subTest(bulk=bulk):
                app,store,session,credentials=self.fixture()
                path="/api/admin/clear_all" if bulk else "/api/admin/clear"
                body={"run_id":7} if bulk else {"run_id":7,"device":"bb","key":"crc","target":FIRST}
                _,preview=app.handle_post(path,dict(body,preview=True))
                def open_fixture(*unused):
                    credentials.set("shared",Credential("fixture-new","synthetic-new"),False)
                    return session
                app.engine.driver.open.side_effect=open_fixture
                code,result=app.handle_post(path,dict(body,review=preview["review"]))
                self.assertEqual(code,409,result)
                self.assertEqual(session.commands,[])
                self.assertTrue(session.closed)
                self.assertEqual(store.events,[])
