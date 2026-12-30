"""Real loopback HTTP admission with a synthetic one-attempt account driver."""
import http.client
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Thread
import unittest

from nc.server import App, serve
from tests import test_device_account_commit


class AccountHttp(unittest.TestCase):
    def setUp(self):
        case = test_device_account_commit.AccountCommit()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.eng, self.driver, self.run = case.engine, case.driver, case.run
        self.app = App(self.eng, Path("."))
        self.server = serve(self.app, "127.0.0.1", 0)
        self.addCleanup(self.server.server_close)
        Thread(target=self.server.serve_forever, kwargs={"poll_interval":0.02},
               daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port
        self.origin = f"http://127.0.0.1:{self.port}"
        self.prepare = {"action":"prepare", "run_id":self.run, "device_id":"reject"}

    def post(self, body, headers=None, path="/api/device-account"):
        default = {"Origin":self.origin, "X-NC-Token":self.app.token,
                   "Content-Type":"application/json"}
        if headers is not None:
            for k, v in headers.items():
                if v is None:
                    default.pop(k, None)
                else:
                    default[k] = v
        con = http.client.HTTPConnection("127.0.0.1", self.port, timeout=4)
        try:
            con.request("POST", path, json.dumps(body), default)
            reply = con.getresponse()
            self.assertEqual(reply.getheader("Cache-Control"), "no-store")
            return reply.status, json.loads(reply.read())
        finally:
            con.close()

    def test_paused_session_reentry_and_common_return_preserve_pause(self):
        from nc.device_account_session import SessionExceptions
        from unittest.mock import patch
        target = next(d for d in self.eng.cfg.get()["devices"] if d["id"]=="reject")
        receipt = self.post(self.prepare)[1]["receipt"]
        applied = dict(self.prepare,action="apply",receipt=receipt,username="first",password="synthetic",storage="session")
        self.assertEqual(self.post(applied),(200,{"status":"applied"}))
        self.assertEqual(self.post({"action":"device_enabled","row":target,"enabled":False},path="/api/config")[0],200)
        stopped = next(d for d in self.eng.cfg.get()["devices"] if d["id"]=="reject")
        rev = self.eng.cfg.account_target_revision(stopped)
        self.eng._session_exceptions = SessionExceptions()  # exact process-local state after restart
        self.assertEqual(self.eng.store.device_account_requirement(dict(stopped,enabled=True),rev),"session_required")
        status = self.post({"action":"status"})[1]
        self.assertIn({"id":"reject","action":"restore"},status["targets"])
        self.assertIn("reject",status["common_targets"])
        prepare = {"action":"prepare_restore","device_id":"reject"}
        self.assertEqual(self.post(prepare,{"Origin":"https://example.invalid"})[0],403)
        code,data=self.post(prepare);self.assertEqual(code,200)
        restore = dict(prepare,action="apply_restore",receipt=data["receipt"],username="second",password="synthetic",storage="session")
        self.assertEqual(self.post(restore),(200,{"status":"applied"}))
        self.assertEqual(self.post(restore)[0],409)
        self.assertEqual(self.eng.cfg.get()["devices"][0],stopped)
        self.assertEqual(self.eng.resolve_device_account(stopped),( "blocked",None,None))
        with patch.object(self.driver,"open",wraps=self.driver.open) as actual:
            self.eng.run_blocking("auto")
            self.assertEqual([c.args[0]["id"] for c in actual.call_args_list],["slow"])
        code,data=self.post({"action":"prepare_common","device_id":"reject"});self.assertEqual(code,200)
        common={"action":"apply_common","device_id":"reject","receipt":data["receipt"]}
        self.driver.outcome="rejected"
        self.assertEqual(self.post(common)[1]["status"],"rejected")
        self.assertEqual(self.eng._session_exceptions.resolve(dict(stopped,enabled=True),rev)[1].username,"second")
        self.driver.outcome="success"
        common["receipt"]=self.post({"action":"prepare_common","device_id":"reject"})[1]["receipt"]
        self.assertEqual(self.post(common),(200,{"status":"applied"}))
        self.assertEqual(self.eng.cfg.get()["devices"][0],stopped)
        self.assertEqual(self.eng.store.device_account_requirement(dict(stopped,enabled=True),rev),"shared")
        self.assertEqual([x[0:3] for x in self.driver.calls],[
            ("reject","192.0.2.1","first"),("reject","192.0.2.1","second"),
            ("reject","192.0.2.1","fixture"),("reject","192.0.2.1","fixture")])

    def test_rejected_active_session_can_be_replaced_without_common_fallback(self):
        target,other=self.eng.cfg.get()["devices"]
        initial=dict(self.prepare,action="apply",receipt=self.post(self.prepare)[1]["receipt"],
                     username="old",password="synthetic",storage="session")
        self.assertEqual(self.post(initial)[0],200)
        run=self.eng.run_blocking()
        self.assertEqual(self.eng.store.get_run(run)["devices"]["reject"]["checks"][0]["source"],"exception_auth")
        self.assertIn({"id":"reject","action":"replace"},self.post({"action":"status"})[1]["targets"])
        prepare={"action":"prepare_restore","device_id":"reject"}
        self.assertEqual(self.post(dict(prepare,device_id="slow"))[0],409)
        req=dict(prepare,action="apply_restore",receipt=self.post(prepare)[1]["receipt"],
                 username="new",password="synthetic",storage="session")
        self.driver.outcome="rejected"
        self.assertEqual(self.post(req),(422,{"status":"rejected"}))
        self.assertEqual(self.eng.resolve_device_account(target)[1].username,"old")
        self.assertEqual(self.post(req)[0],409)
        self.driver.outcome="success";req["receipt"]=self.post(prepare)[1]["receipt"]
        self.assertEqual(self.post(req),(200,{"status":"applied"}))
        self.assertEqual(self.eng.resolve_device_account(target)[1].username,"new")
        self.assertEqual(self.eng.resolve_device_account(other)[1].username,"fixture")
        self.assertEqual(self.eng.cfg.get()["devices"],[target,other])
        self.assertEqual([c[:3] for c in self.driver.calls],[("reject","192.0.2.1","old"),
            ("reject","192.0.2.1","new"),("reject","192.0.2.1","new")])

    def test_active_vault_replacement_is_compare_swap_and_old_slot_retired_only_on_success(self):
        from tests.test_device_account_vault import _DEVICE_SERVICE
        from unittest.mock import patch
        for vault in self.pc_case():
            target,other=self.eng.cfg.get()["devices"];reg=self.eng.cfg.account_target_revision(target)
            initial=dict(self.prepare,action="apply",receipt=self.post(self.prepare)[1]["receipt"],
                         username="old",password="synthetic",storage="pc")
            self.assertEqual(self.post(initial)[0],200)
            old=self.eng.store.device_account_attachment(target,reg)
            self.assertIn({"id":"reject","action":"replace"},self.post({"action":"status"})[1]["targets"])
            prepare={"action":"prepare_restore","device_id":"reject"}
            def req(storage):
                return dict(prepare,action="apply_restore",receipt=self.post(prepare)[1]["receipt"],
                            username="replacement",password="synthetic",storage=storage)
            self.driver.outcome="rejected"
            self.assertEqual(self.post(req("pc"))[0],422)
            self.driver.outcome="success"
            with patch.object(self.eng.store,"replace_device_account_attachment",return_value=False):
                self.assertEqual(self.post(req("pc")),(409,{"status":"storage_failed"}))
            self.assertEqual(self.eng.store.device_account_attachment(target,reg),old)
            self.assertEqual(set(vault.vault.records),{(_DEVICE_SERVICE,old.reference)})
            self.assertEqual(self.eng.resolve_device_account(target)[1].username,"old")
            self.assertEqual(self.post(req("pc")),(200,{"status":"applied"}))
            current=self.eng.store.device_account_attachment(target,reg)
            self.assertNotEqual(current.reference,old.reference)
            self.assertEqual(set(vault.vault.records),{(_DEVICE_SERVICE,current.reference)})
            self.assertEqual(self.eng.resolve_device_account(target)[1].username,"replacement")
            self.assertEqual(self.post(req("session")),(200,{"status":"applied"}))
            self.assertEqual(self.eng.store.device_account_requirement(target,reg),"session_required")
            self.assertEqual(vault.vault.records,{})
            self.assertEqual(self.eng.resolve_device_account(target)[1].username,"replacement")
            self.assertEqual(self.eng.resolve_device_account(other)[1].username,"fixture")
            self.assertEqual(self.eng.cfg.get()["devices"],[target,other])

    def test_switch_confirmation_uses_local_window_and_exact_review_without_live_io(self):
        from nc.switch_identity import SwitchIdentity
        from nc.switch_registration_review import checked_switch_endpoint

        path = "/api/switch-registration"
        window = "a"*32
        cfg, revision = self.eng.cfg.review_snapshot()
        endpoint = checked_switch_endpoint("192.0.2.70",2222,cfg["devices"])
        owner = self.app.token+":"+window
        versions = dict(owner=owner,config_revision=revision,account_revision=self.eng.creds.review_shared()[1])
        receipt = self.eng._switch_review.begin(endpoint,**versions)
        self.assertTrue(self.eng._switch_review.complete(receipt,endpoint,
            SwitchIdentity("aos-s","LAB-70","Aruba 3810M JL075A","JL075A",None,"verified"),**versions))
        submitted = dict(action="confirm",window=window,receipt=receipt,host=endpoint.host,port=endpoint.port,
                         label="목록에 표시",model_label="표시용")
        self.assertEqual(self.post(submitted,{"Origin":"https://example.invalid"},path)[0],403)
        self.assertEqual(self.post(submitted,{"X-NC-Token":None},path)[0],403)
        self.assertEqual(self.app.handle_post(path,submitted)[0],404)
        self.assertEqual(self.post(dict(submitted,platform="comware"),path=path)[0],400)
        self.assertEqual(self.post(dict(submitted,window="b"*32),path=path)[0],409)
        self.assertEqual(self.eng.cfg.get()["devices"],cfg["devices"])
        with ThreadPoolExecutor(max_workers=2) as pool:
            answers = list(pool.map(lambda body:self.post(body,path=path),(submitted,submitted)))
        self.assertEqual(sorted(code for code,_ in answers),[200,409])
        result = next(body for code,body in answers if code==200)
        self.assertEqual(set(result),{"status","device_id"})
        saved = next(d for d in self.eng.cfg.get()["devices"] if d["id"]==result["device_id"])
        self.assertEqual((saved["name"],saved["platform"],saved["model_label"],saved["port"]),
                         ("목록에 표시","aos-s","표시용",2222))
        self.assertFalse(self.driver.calls)
        self.assertEqual(len(self.eng.store.list_runs(10)),1)

    def test_switch_preview_is_local_opt_in_and_cancel_does_not_save(self):
        from unittest.mock import Mock
        from nc.switch_identity import SwitchIdentity

        path="/api/switch-registration"
        request=dict(action="preview",window="d"*32,host="192.0.2.71",port=22)
        self.assertEqual(self.post(request,path=path),(409,{"status":"unavailable"}))
        inspector=Mock(return_value=SwitchIdentity("aos-s","LAB-71","Aruba 3810M JL075A","JL075A",None,"verified"))
        self.app.switch_inspector=inspector
        before=self.eng.cfg.get()
        self.assertEqual(self.post(request,{"Origin":"https://example.invalid"},path)[0],403)
        self.assertEqual(self.app.handle_post(path,request)[0],404)
        self.assertEqual(self.post(dict(request,host=before["devices"][0]["host"]),path=path)[0],400)
        self.assertEqual(self.post(dict(request,port=2222),path=path)[0],400)
        inspector.assert_not_called()
        code, preview=self.post(request,path=path)
        self.assertEqual((code,preview["status"],preview["detected_hostname"]),(200,"review","LAB-71"))
        inspector.assert_called_once()
        self.assertEqual(inspector.call_args.args[0].host,"192.0.2.71")
        self.assertEqual(self.eng.cfg.get(),before)
        cancel=dict(action="cancel",window=request["window"],receipt=preview["receipt"])
        self.assertEqual(self.post(dict(cancel,window="e"*32),path=path)[0],409)
        self.assertEqual(self.post(cancel,path=path),(200,{"status":"cancelled"}))
        self.assertEqual(self.post(dict(request,action="confirm",receipt=preview["receipt"]),path=path)[0],409)
        self.assertEqual(self.eng.cfg.get(),before)
        self.assertFalse(self.driver.calls)

    def test_switch_preview_keeps_identity_read_denial_separate_from_login_and_timeout(self):
        from unittest.mock import Mock

        before = self.eng.cfg.get()
        self.app.switch_inspector = Mock(side_effect=["permission_denied","auth_rejected","timeout"])
        req = dict(action="preview",window="d"*32,host="192.0.2.71",port=22)
        path = "/api/switch-registration"
        for code, status in ((403,"permission_denied"),(422,"auth_rejected"),(504,"timeout")):
            self.assertEqual(self.post(req,path=path),(code,{"status":status}))
        self.assertEqual(self.eng.cfg.get(),before)
        self.assertFalse(self.driver.calls)

    def test_switch_refresh_is_explicit_local_exact_and_changes_only_verified_display_evidence(self):
        from unittest.mock import Mock
        from nc.switch_identity import SwitchDisplay, SwitchIdentity
        from nc.switch_registration_review import checked_switch_endpoint

        path = "/api/switch-registration"
        cfg, revision = self.eng.cfg.review_snapshot()
        endpoint = checked_switch_endpoint("192.0.2.81", 2222, cfg["devices"])
        old = SwitchIdentity("aos-s", "LAB-OLD", "Aruba 3810M JL075A", "JL075A", None, "verified")
        display = SwitchDisplay(old).edit(label="표시 이름", model_label="표시 모델")
        target = self.eng.cfg.add_reviewed_switch(endpoint, display, expected_revision=revision)
        before = self.eng.cfg.get()
        req = dict(action="refresh_display", window="f"*32, device_id=target["id"],
                   host=endpoint.host, port=endpoint.port)
        self.assertEqual(self.post(req,path=path),(409,{"status":"unavailable"}))
        adapter = Mock(return_value=SwitchIdentity(
            "aos-s","LAB-NEW","Aruba 3810M JL075A","JL075A",None,"verified"))
        self.app.switch_inspector = adapter
        self.assertEqual(self.app.handle_post(path,req)[0],404)
        self.assertEqual(self.post(req,{"Origin":"https://example.invalid"},path)[0],403)
        for bad in (dict(req, host="192.0.2.82"),dict(req, port=22),dict(req, device_id="unknown")):
            self.assertEqual(self.post(bad,path=path),(409,{"status":"stale"}))
        self.assertEqual(self.post(dict(req, command="unused"),path=path)[0],400)
        adapter.assert_not_called()
        self.assertEqual(self.eng.cfg.get(),before)
        self.assertEqual(self.post(req,path=path),(200,{"status":"updated",
            "device_id":target["id"],"detected_hostname":"LAB-NEW",
            "detected_model_label":"Aruba 3810M JL075A"}))
        adapter.assert_called_once()
        self.assertEqual(adapter.call_args.args[0],endpoint)
        after=self.eng.cfg.get()["devices"]
        self.assertEqual(after[:-1],before["devices"][:-1])
        self.assertEqual((after[-1]["name"],after[-1]["model_label"],after[-1]["platform"]),
                         ("표시 이름","표시 모델","aos-s"))
        self.assertFalse(self.driver.calls)

    def test_only_same_origin_bound_local_token_and_known_target(self):
        for headers in ({"Origin":None}, {"Origin":"null"}, {"Origin":"https://example.invalid"},
                        {"Host":f"localhost:{self.port}"}, {"X-NC-Token":"invalid"}):
            self.assertEqual(self.post(self.prepare, headers)[0], 403)
        self.assertEqual(self.post(dict(self.prepare, host="192.0.2.9"))[0], 400)
        self.assertEqual(self.post(dict(self.prepare, device_id="slow"))[0], 409)
        self.assertEqual(self.post(dict(self.prepare, run_id=self.run+1))[0], 409)
        self.assertEqual(self.driver.calls, [])

    def test_local_status_enumerates_only_current_actionable_devices_without_login(self):
        action = {"action":"status"}
        self.assertEqual(self.post(action, {"Origin":None})[0], 403)
        self.assertEqual(self.app.handle_post("/api/device-account",action)[0], 404)
        self.assertEqual(self.post(dict(action,run_id=self.run))[0], 400)
        self.assertEqual(self.post(action),(200,{"status":"ready","pc_storage":False,"account_states":{"reject":"needs_account","slow":"common"},"targets":[
            {"id":"reject","action":"enroll","run_id":self.run}]}))
        target, _ = self.eng.cfg.get()["devices"]
        self.assertTrue(self.eng.store.require_session_device_account(target,self.eng.cfg.account_target_revision(target)))
        self.assertEqual(self.post(action),(200,{"status":"ready","pc_storage":False,"account_states":{"reject":"needs_account","slow":"common"},"targets":[
            {"id":"reject","action":"restore"}],"common_targets":["reject"]}))
        self.eng.cfg.save({"devices":[dict(target,port=2022)]})
        self.assertEqual(self.post(action),(200,{"status":"ready","pc_storage":False,"account_states":{"reject":"needs_account"},"targets":[]}))
        self.assertEqual(self.driver.calls, [])

    def test_same_receipt_one_attempt_and_no_secrets_in_http_or_history(self):
        status, review = self.post(self.prepare)
        self.assertEqual(status, 200)
        data = dict(self.prepare, action="apply", receipt=review["receipt"],
                    username="fixture-alternate", password="fixture-secret", storage="session")
        self.assertEqual(self.post(dict(data, storage="other"))[0], 400)
        with ThreadPoolExecutor(max_workers=2) as pool:
            status = list(pool.map(self.post, (data, data)))
        self.assertEqual(sorted(code for code, _ in status), [200, 409])
        self.assertIn({"status":"applied"}, [p for _,p in status])
        self.assertEqual(len(self.driver.calls), 1)
        text = json.dumps([status, review, self.eng.store.get_run(self.run), self.app.state()])
        self.assertNotIn("fixture-alternate", text)
        self.assertNotIn("fixture-secret", text)

    def test_late_success_after_session_change_does_not_apply(self):
        _, review = self.post(self.prepare)
        data = dict(self.prepare, action="apply", receipt=review["receipt"],
                    username="fixture-alternate", password="fixture-secret", storage="session")
        def superseded():
            self.assertFalse(self.eng.start_check())
            self.app.token = "fixture-replaced-session"
        self.driver.on_verify = superseded
        self.assertEqual(self.post(data), (409, {"status":"stale"}))
        self.assertEqual(self.eng._session_exceptions.resolve(self.eng.cfg.get()["devices"][0])[0], "shared")

    def test_shared_dispatch_cannot_access_the_local_account_route(self):
        # The remote listener delegates to the shared App dispatcher.
        self.assertEqual(self.app.handle_post("/api/device-account", self.prepare)[0], 404)
        self.assertEqual(self.driver.calls, [])

    def test_verifier_exception_is_sanitized_and_does_not_commit(self):
        _, review = self.post(self.prepare)
        data = dict(self.prepare, action="apply", receipt=review["receipt"],
                    username="fixture-alternate", password="fixture-secret", storage="session")
        def fail():
            raise RuntimeError("fixture-secret should not be logged or returned")
        self.driver.on_verify = fail
        with self.assertLogs("netcheck", level="WARNING") as captured:
            self.assertEqual(self.post(data), (500, {"status":"unverified"}))
        self.assertNotIn("fixture-secret", str(captured.output))
        self.assertEqual(self.eng._session_exceptions.resolve(self.eng.cfg.get()["devices"][0])[0], "shared")

    def test_applied_session_marks_only_its_target_and_restart_has_no_secret(self):
        from nc.credentials import CredentialStore
        from nc.engine import Engine
        from nc.store import Store
        _, review = self.post(self.prepare)
        self.assertEqual(self.post(dict(self.prepare, action="apply", receipt=review["receipt"],
                    username="fixture-alternate", password="fixture-secret", storage="session")),
                         (200, {"status":"applied"}))
        selected, neighbor = self.eng.cfg.get()["devices"]
        self.assertEqual(self.eng.resolve_device_account(selected)[0], "exception")
        self.assertEqual(self.eng.resolve_device_account(neighbor)[0], "shared")
        reopened = Store(self.eng.store.path)
        self.addCleanup(reopened._db.close)
        fresh = Engine(self.eng.cfg, reopened, CredentialStore(persistent=False), self.driver)
        self.assertEqual(fresh.resolve_device_account(selected), ("exception_required",None,None))

    def test_restart_reentry_requires_exact_marker_and_fresh_local_consent(self):
        from nc.credentials import CredentialStore
        from nc.engine import Engine
        from nc.store import Store

        # First-use authorization is still based on the actual refusal, not a marker
        # supplied by the request. Restore must not work before initial enrollment.
        prepare = {"action":"prepare_restore", "device_id":"reject"}
        self.assertEqual(self.post(prepare), (409, {"status":"stale"}))
        _, enroll = self.post(self.prepare)
        self.assertEqual(self.post(dict(self.prepare, action="apply",
                    receipt=enroll["receipt"], username="initial", password="fixture-old",
                    storage="session")), (200, {"status":"applied"}))
        self.assertEqual(self.post(prepare)[0],200)  # explicit refresh of attached exception is allowed

        database = Store(self.eng.store.path)
        self.addCleanup(database._db.close)
        self.eng = self.app.engine = Engine(self.eng.cfg, database,
                            CredentialStore(persistent=False), self.driver)
        self.assertIsNone(self.eng.current_common_refusal(self.run,"reject"))
        self.assertEqual(self.post(prepare, {"Origin":None})[0], 403)
        self.assertEqual(self.post(dict(prepare,device_id="slow"))[0], 409)
        self.assertEqual(self.post(dict(prepare,run_id=self.run))[0], 400)
        self.assertEqual(self.post(self.prepare)[0], 409)
        status, review = self.post(prepare)
        self.assertEqual(status, 200)
        action = dict(prepare, action="apply_restore", receipt=review["receipt"],
                      username="restored", password="fixture-new", storage="session")
        self.assertEqual(self.post(dict(action,storage="other"))[0], 400)
        self.assertEqual(self.post(action), (200, {"status":"applied"}))
        self.assertEqual(self.post(action)[0], 409)
        self.assertEqual(self.post(prepare)[0],200)  # no verify until explicit apply
        self.assertEqual([call[2] for call in self.driver.calls], ["initial","restored"])
        target, neighbor = self.eng.cfg.get()["devices"]
        self.assertEqual(self.eng.resolve_device_account(target)[1].username, "restored")
        self.assertEqual(self.eng.resolve_device_account(neighbor)[0], "shared")
        self.assertEqual(self.eng.resolve_device_account(target, readonly=False)[0], "blocked")

    def test_restore_during_target_change_cannot_apply(self):
        target, _ = self.eng.cfg.get()["devices"]
        self.assertTrue(self.eng.store.require_session_device_account(target,self.eng.cfg.account_target_revision(target)))
        prepare = {"action":"prepare_restore", "device_id":"reject"}
        status, review = self.post(prepare)
        self.assertEqual(status, 200)
        action = dict(prepare, action="apply_restore", receipt=review["receipt"],
                      username="restored", password="fixture-new", storage="session")
        self.driver.on_verify = lambda: self.eng.cfg.save({"devices":[
            dict(target, port=2222)]})
        self.assertEqual(self.post(action), (409, {"status":"stale"}))
        self.assertEqual(self.post(prepare), (409, {"status":"stale"}))
        self.assertEqual(len(self.driver.calls),1)
        self.assertIsNone(self.eng.resolve_device_account(self.eng.cfg.get()["devices"][0])[1])

    def test_store_failure_does_not_switch_to_the_verified_replacement(self):
        from unittest.mock import patch
        _, review = self.post(self.prepare)
        with patch.object(self.eng.store,"replace_device_account_attachment",return_value=False):
            result = self.post(dict(self.prepare, action="apply", receipt=review["receipt"],
                    username="fixture-alternate", password="fixture-secret", storage="session"))
        self.assertEqual(result,(409, {"status":"storage_failed"}))
        self.assertEqual(len(self.driver.calls),1)
        self.assertEqual(self.eng._session_exceptions.resolve(self.eng.cfg.get()["devices"][0])[0],"shared")

    def pc_case(self):
        from unittest.mock import patch
        from tests.test_device_account_vault import DeviceAccountVaultTests
        vault = DeviceAccountVaultTests()
        self.addCleanup(vault.doCleanups)
        vault.setUp()
        with patch.object(self.eng.creds, "_persistent", True):
            yield vault

    def test_pc_storage_commit_survives_reopen_without_session_or_shared_fallback(self):
        from nc.credentials import CredentialStore
        from nc.engine import Engine
        from nc.store import Store
        from tests.test_device_account_vault import _DEVICE_SERVICE

        for vault in self.pc_case():
            _, review = self.post(self.prepare)
            request = dict(self.prepare, action="apply", receipt=review["receipt"],
                           username="fixture-alternate", password="fixture-secret", storage="pc")
            self.assertEqual(self.post(request),(200, {"status":"applied"}))
            self.assertEqual(self.post(request)[0],409)
            selected, adjacent = self.eng.cfg.get()["devices"]
            registration = self.eng.cfg.account_target_revision(selected)
            self.assertEqual(self.eng._session_exceptions.resolve(selected,registration), ("shared",None))
            attachment = self.eng.store.device_account_attachment(selected,registration)
            self.assertEqual(attachment.mode,"vault")
            self.assertIn((_DEVICE_SERVICE,attachment.reference),vault.vault.records)
            self.assertNotIn("fixture-secret",repr(vault.vault.records))
            self.assertNotIn(attachment.reference,json.dumps([self.app.state(),self.eng.store.get_run(self.run)]))
            reopened = Store(self.eng.store.path)
            self.addCleanup(reopened._db.close)
            fresh = Engine(self.eng.cfg,reopened,CredentialStore(),self.driver)
            self.assertEqual(fresh.resolve_device_account(selected)[1].username,"fixture-alternate")
            self.assertEqual(fresh.resolve_device_account(selected,readonly=False),("blocked",None,None))
            self.assertEqual(fresh.resolve_device_account(adjacent)[0],"shared")
            self.assertEqual(len(self.driver.calls),1)

    def test_pc_unavailable_prevents_login_and_refuses_silent_session_downgrade(self):
        _, review = self.post(self.prepare)
        request = dict(self.prepare, action="apply", receipt=review["receipt"],
                       username="fixture-alternate", password="fixture-secret", storage="pc")
        self.assertEqual(self.post(request),(409, {"status":"storage_unavailable"}))
        self.assertEqual(self.driver.calls,[])
        selected = self.eng.cfg.get()["devices"][0]
        self.assertEqual(self.eng.resolve_device_account(selected)[0],"shared")

    def test_pc_storage_rechecks_owner_after_staging_and_drops_unattached_secret(self):
        from unittest.mock import patch

        for vault in self.pc_case():
            _, review = self.post(self.prepare)
            real_stage = self.eng.creds.stage_device_vault
            def stage(*args):
                saved = real_stage(*args)
                self.app.token = "synthetic-replaced-local-owner"
                return saved
            with patch.object(self.eng.creds,"stage_device_vault",side_effect=stage) as staged:
                request = dict(self.prepare, action="apply", receipt=review["receipt"],
                               username="fixture-alternate", password="fixture-secret", storage="pc")
                self.assertEqual(self.post(request),(409, {"status":"stale"}))
            staged.assert_called_once()
            self.assertEqual(vault.vault.records,{})
            selected = self.eng.cfg.get()["devices"][0]
            self.assertEqual(self.eng.resolve_device_account(selected)[0],"shared")

    def test_pc_compare_and_swap_failure_drops_new_slot_preserves_shared(self):
        from unittest.mock import patch

        for vault in self.pc_case():
            _, review = self.post(self.prepare)
            request = dict(self.prepare, action="apply", receipt=review["receipt"],
                           username="fixture-alternate", password="fixture-secret", storage="pc")
            with patch.object(self.eng.store,"replace_device_account_attachment",return_value=False) as swap:
                self.assertEqual(self.post(request),(409, {"status":"storage_failed"}))
            swap.assert_called_once()
            self.assertEqual(vault.vault.records,{})
            self.assertEqual(len(self.driver.calls),1)
            target = self.eng.cfg.get()["devices"][0]
            self.assertEqual(self.eng.resolve_device_account(target)[0],"shared")

    def test_common_revert_is_one_bound_shared_auth_and_preserves_exception_on_refusal(self):
        _, enroll = self.post(self.prepare)
        self.assertEqual(self.post(dict(self.prepare, action="apply",receipt=enroll["receipt"],
                         username="fixture-alternate",password="fixture-secret",storage="session"))[0],200)
        target, neighbor = self.eng.cfg.get()["devices"]
        request = {"action":"prepare_common","device_id":target["id"]}
        self.assertEqual(self.post(dict(request,device_id=neighbor["id"]))[0],409)
        self.assertEqual(self.post(request,{"Origin":None})[0],403)
        _, review = self.post(request)
        apply = dict(request,action="apply_common",receipt=review["receipt"])
        self.assertEqual(self.post(dict(apply,password="untrusted"))[0],400)
        self.driver.outcome="rejected"
        self.assertEqual(self.post(apply),(422,{"status":"rejected"}))
        self.assertEqual(self.eng.resolve_device_account(target)[1].username,"fixture-alternate")
        self.assertEqual(self.post(apply)[0],409)
        self.driver.outcome="success"
        _, retry = self.post(request)
        self.assertEqual(self.post(dict(apply,receipt=retry["receipt"])),(200,{"status":"applied"}))
        self.assertEqual(self.eng.resolve_device_account(target)[1].username,"fixture")
        self.assertEqual(self.eng.resolve_device_account(neighbor)[1].username,"fixture")
        self.assertEqual([(target,user) for target,_,user,_ in self.driver.calls],
                         [("reject","fixture-alternate"),("reject","fixture"),("reject","fixture")])
        stored=self.eng.store.get_run(self.run)
        self.assertNotIn("fixture-alternate",json.dumps(stored))

    def test_common_revert_discards_detached_pc_vault_only_after_valid_success(self):
        from unittest.mock import patch

        for vault in self.pc_case():
            _, review = self.post(self.prepare)
            self.assertEqual(self.post(dict(self.prepare,action="apply",receipt=review["receipt"],
                username="fixture-alternate",password="fixture-secret",storage="pc"))[0],200)
            target = self.eng.cfg.get()["devices"][0]
            revision = self.eng.cfg.account_target_revision(target)
            original = self.eng.store.device_account_attachment(target,revision)
            request={"action":"prepare_common","device_id":target["id"]}
            _, reviewed=self.post(request)
            apply=dict(request,action="apply_common",receipt=reviewed["receipt"])
            def stale():
                self.app.token="fixture-clock-out"
            self.driver.on_verify=stale
            self.assertEqual(self.post(apply),(409,{"status":"stale"}))
            self.assertEqual(self.eng.store.device_account_attachment(target,revision),original)
            self.assertEqual(len(vault.vault.records),1)
            self.driver.on_verify=lambda:None
            _, reviewed=self.post(request)
            real=self.eng.creds.discard_device_vault
            def discard(binding,reference):
                self.assertEqual(self.eng.store.device_account_attachment(target,revision).mode,"shared")
                return real(binding,reference)
            with patch.object(self.eng.creds,"discard_device_vault",side_effect=discard) as retire:
                self.assertEqual(self.post(dict(apply,receipt=reviewed["receipt"])),(200,{"status":"applied"}))
            retire.assert_called_once_with(original.binding,original.reference)
            self.assertEqual(vault.vault.records,{})
