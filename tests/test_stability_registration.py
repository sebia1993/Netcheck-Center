"""Synthetic actual-product registration persistence acceptance."""
import json
from pathlib import Path
from threading import Thread
import unittest
from tests.product_browser import BROWSER_SELECTED, launch_options, acceptance_screen, open_advanced
from tests import test_device_account_commit
from nc.config import ConfigStore
from nc.server import App,serve
from nc.switch_identity import SwitchIdentity

@unittest.skipUnless(BROWSER_SELECTED,'Actual browser required')
class StabilityRegistration(unittest.TestCase):
    def test_03a_same_tab_registration_save_restart(self):
        self._same_tab_registration(auto=False)

    def test_03b_same_tab_registration_autosave_restart(self):
        self._same_tab_registration(auto=True)

    def _same_tab_registration(self, *, auto):
        from playwright.sync_api import sync_playwright,expect
        f=test_device_account_commit.AccountCommit();f.setUp();self.addCleanup(f.doCleanups)
        f.engine.cfg.save({'devices':[{'id':'reject','host':'192.0.2.1','role':'BB','name':'Synthetic A'}], 'ssh':{'retries':0}})
        app=App(f.engine,Path(__file__).resolve().parents[1]/'web')
        calls=[]
        def observe(endpoint,account,_):
            calls.append(endpoint.host)
            return SwitchIdentity('comware','Synthetic '+('B' if endpoint.host.endswith('101') else 'C'),'HPE FF 5940',None,'7.1','verified')
        app.switch_inspector=observe
        server=serve(app,'127.0.0.1',0);self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        def evidence(stage,cfg):
            out={'devices':[{'id':d['id'],'host':d['host'],'name':d['name'],'enabled':d['enabled'],'group':cfg['topology']['membership'].get(d['id'])} for d in cfg['devices']], 'tombstones':cfg['removed_device_ids']}
            print(stage,json.dumps(out,ensure_ascii=False),flush=True)
            return out
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={'width':1366,'height':900})
            page.goto(f'http://127.0.0.1:{server.server_port}')
            page.get_by_role('tab',name='설정').click()
            evidence('before',f.engine.cfg.get())
            add=page.locator('#addDev')
            add.click()
            chooser=page.locator('dialog#addDeviceDialog')
            expect(chooser).to_be_visible()
            chooser.get_by_role('button',name='IP 조회 후 등록',exact=True).click()
            chooser.get_by_role('button',name='여러 대 조회',exact=True).click()
            dlg=page.get_by_role('dialog',name='IP 여러 대 조회 및 등록')
            dlg.get_by_label('조회할 IP 목록').fill('192.0.2.101\n192.0.2.102')
            dlg.get_by_role('button',name='조회',exact=True).click()
            expect(dlg.get_by_role('status')).to_contain_text('조회 완료')
            if not auto: dlg.get_by_role('checkbox',name='192.0.2.102 선택').uncheck()
            page.once('dialog',lambda d:d.accept());dlg.get_by_role('button',name='선택 등록').click()
            expect(dlg.get_by_role('status')).to_contain_text(('2' if auto else '1')+'대 등록 완료')
            expect(dlg.get_by_role('checkbox', checked=True)).to_have_count(0)
            expect(dlg.get_by_role('button', name='선택 등록 (0대)')).to_be_disabled()
            registered=evidence('registered',f.engine.cfg.get())
            acceptance_screen(page,('03b' if auto else '03a')+'-registered.png')
            dlg.get_by_role('button',name='닫기').click();expect(dlg).not_to_be_visible()
            expect(add).to_be_focused()
            print('same-tab-rows',page.locator('#devBody tr[data-id]').evaluate_all('els=>els.map(e=>e.dataset.id)'),flush=True)
            save = page.locator('#saveCfg')
            expect(save).to_be_disabled()
            with page.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST') as res:
                if auto: page.locator('#devBody tr[data-id=reject] input[data-f=name]').fill('Synthetic A renamed')
                else:
                    page.locator('#sSite').fill('Synthetic site after registration')
                    expect(save).to_have_text('변경사항 저장')
                    expect(save).to_be_enabled()
                    save.click()
            print('save-http',res.value.status,flush=True)
            self.assertEqual(res.value.status,200)
            after=res.value.request.post_data_json['after']
            if auto:
                self.assertEqual(set(after),{'devices'})
                expect(page.locator('#devAutoNote')).to_contain_text('자동 저장됨')
            else:
                self.assertEqual(after['site_name'],'Synthetic site after registration')
                self.assertTrue({'devices','schedule'}.isdisjoint(after))
            saved=evidence('saved',f.engine.cfg.get());acceptance_screen(page,('03b' if auto else '03a')+'-saved.png')
            reopened=ConfigStore(f.engine.cfg.path)
            if not auto:self.assertEqual(reopened.get()['site_name'],'Synthetic site after registration')
            restart=evidence('restarted-store',reopened.get())
            # Fresh engine and HTTP listener, not merely a browser reload.
            from nc.engine import Engine
            from nc.store import Store
            from nc.credentials import CredentialStore
            new_store=Store(f.engine.cfg.path.parent/'obs.sqlite3');self.addCleanup(new_store._db.close)
            new_engine=Engine(reopened,new_store,CredentialStore(persistent=False),f.driver)
            new_engine.demo_quiet=True
            new_server=serve(App(new_engine,Path(__file__).resolve().parents[1]/'web'),'127.0.0.1',0)
            self.addCleanup(new_server.server_close)
            Thread(target=new_server.serve_forever,daemon=True).start();self.addCleanup(new_server.shutdown)
            page.goto(f'http://127.0.0.1:{new_server.server_port}')
            page.get_by_role('tab',name='설정').click();expect(page.locator('#devBody tr[data-id=reject]')).to_be_visible()
            acceptance_screen(page,('03b' if auto else '03a')+'-restarted.png')
            self.assertEqual([d['host'] for d in registered['devices']],['192.0.2.1','192.0.2.101']+(['192.0.2.102'] if auto else []))
            if auto: registered['devices'][0]['name']='Synthetic A renamed'
            self.assertEqual(saved,registered);self.assertEqual(restart,registered)

    def _browser_fixture(self):
        f=test_device_account_commit.AccountCommit();f.setUp();self.addCleanup(f.doCleanups)
        app=App(f.engine,Path(__file__).resolve().parents[1]/'web')
        server=serve(app,'127.0.0.1',0);self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        return f, f'http://127.0.0.1:{server.server_port}'

    def _paste_fixture(self, devices):
        from playwright.sync_api import sync_playwright
        f, url = self._browser_fixture()
        f.engine.cfg.save({"devices": devices})
        pw = self.enterContext(sync_playwright())
        browser = self.enterContext(pw.chromium.launch(**launch_options()))
        page = browser.new_page(viewport={"width":1366, "height":900})
        writes = []
        page.on("request", lambda req: writes.append(req.url) if req.method == "POST"
                and req.url.endswith(("/api/config", "/api/check", "/api/switch-registration")) else None)
        page.goto(url)
        page.get_by_role("tab", name="설정").click()
        page.locator("#addDev").click()
        page.locator("#bulkDev").click()
        return f.engine.cfg, page, writes

    def test_manual_device_waits_for_role_before_autosave(self):
        from playwright.sync_api import expect
        cfg, page, writes = self._paste_fixture([])
        page.locator("#pasteClose").click()
        page.locator("#addDev").click()
        page.locator("#addManual").click()
        draft = page.locator('#devBody tr[data-id=""]:not(.fixed-row)').last
        role = draft.locator("[data-f=role]")
        expect(role).to_be_focused()
        draft.locator("[data-f=name]").fill("백본 2호기")
        draft.locator("[data-f=host]").fill("192.0.2.20")
        page.wait_for_timeout(1550)  # Cross the device autosave deadline.
        self.assertEqual(writes, [])
        self.assertEqual(cfg.get()["devices"], [])
        page.get_by_role("tab", name="장비 현황").click()
        page.get_by_role("tab", name="설정").click()
        expect(role).to_have_value("")
        expect(role).to_have_attribute("aria-invalid", "true")
        expect(draft.locator("[data-f=enabled]")).to_be_disabled()
        expect(draft.locator("[data-f=enabled]")).not_to_be_checked()
        expect(page.locator("#devAutoNote")).to_contain_text("구분 선택")
        draft.scroll_into_view_if_needed()
        acceptance_screen(page, "manual-role-required.png")
        role.select_option("BB")
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨", timeout=10000)
        self.assertEqual(len(writes), 1)
        saved, = cfg.get()["devices"]
        self.assertEqual((saved["role"], saved["host"], saved["enabled"]), ("BB", "192.0.2.20", True))

    def test_paste_wlc_name_does_not_move_existing_primary(self):
        from playwright.sync_api import expect
        cfg, page, writes = self._paste_fixture([
            dict(id="w1", role="WLC", host="192.0.2.10", name="기존 장비", cluster="OUT", cluster_primary=True),
            dict(id="w2", role="WLC", host="192.0.2.11", name="외부망 2호기", cluster="OUT")])
        field, apply = page.locator("#bulkText"), page.locator("#bulkApply")
        field.fill("WLC WLC-IN-01 192.0.2.10")
        apply.click()
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        saved = cfg.get()["devices"][0]
        self.assertEqual((saved["name"],saved["cluster"],saved["cluster_primary"]), ("WLC-IN-01","OUT",True))
        field.fill("WLC WLC-IN-01 192.0.2.10 IN")
        apply.click()
        preview = page.locator(".choose")
        expect(preview).to_contain_text("OUT → IN")
        preview.get_by_text("취소", exact=True).click()
        self.assertEqual(len(writes), 1)
        self.assertEqual(cfg.get()["devices"][0], saved)
        apply.click()
        preview.get_by_text("소속 변경 적용", exact=True).click()
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        self.assertEqual(len(writes), 2)
        self.assertEqual(cfg.get()["devices"][0]["cluster"], "IN")

    def test_paste_errors_keep_all_rows_unchanged_and_retain_input(self):
        from playwright.sync_api import expect
        cfg, page, writes = self._paste_fixture([
            dict(id="before", role="BB", host="192.0.2.123", name="기존 백본")])
        original = cfg.path.read_bytes()
        field, note = page.locator("#bulkText"), page.locator("#bulkNote")
        before = page.locator("#devBody").inner_text()
        batch = [f"BB\t장비-{i}\t192.0.2.{i}" for i in range(1, 21)]
        batch[9] = "BB\t잘못된 장비\t192.0.2.1234"
        field.fill("\n".join(batch))
        page.locator("#bulkApply").click()
        expect(note).to_contain_text("전체 저장 보류")
        expect(note).to_contain_text("10행")
        expect(note).to_contain_text("192.0.2.1234")
        self.assertEqual(field.input_value().splitlines(), batch)
        self.assertEqual(field.evaluate("el => el.value.slice(el.selectionStart, el.selectionEnd)"), batch[9])
        self.assertTrue(field.evaluate("""el => {
            const y = parseFloat(getComputedStyle(el).lineHeight) * 9 - el.scrollTop;
            return y >= 0 && y < el.clientHeight;
        }"""))
        self.assertEqual(writes, [])
        self.assertEqual(cfg.path.read_bytes(), original)
        self.assertEqual(page.locator("#devBody").inner_text(), before)
        acceptance_screen(page, "paste-error.png")
        for token in ("192.0.2.1234", "192.0.2.256", "192.0.2.123x", "192.0.2.123/24",
                      "192.0.2.001", "192.0.2.123:2222", "192.0.2.123\t2222",
                      "192.0.2.123:abc", "192.0.2.123\t22\t2222", "192.0.2.65"):
            with self.subTest(token=token):
                text = "MM\t추가\t192.0.2.65\n\n백본\t교체\t" + token
                field.fill(text)
                page.locator("#bulkApply").click()
                self.assertIn("3행", note.inner_text())
                self.assertIn(token.split("\t")[0], note.inner_text())
                self.assertEqual(field.input_value(), text)
                self.assertEqual(page.locator("#devBody").inner_text(), before)
                expect(page.locator('#devBody tr[data-id="before"] [data-f=name]')).to_have_value("기존 백본")
                self.assertEqual(writes, [])
                self.assertEqual(cfg.path.read_bytes(), original)
        field.fill("MM\t추가\t192.0.2.65\n백본\t백본 1호기\t192.0.2.123:22")
        page.locator("#bulkApply").click()
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        self.assertEqual([url.rsplit("/",1)[1] for url in writes], ["config"])
        self.assertEqual({d["host"]: (d["name"],d["role"],d["port"]) for d in cfg.get()["devices"]},
                         {"192.0.2.123": ("백본 1호기", "BB", 22), "192.0.2.65": ("추가", "MM", 22)})

    def test_paste_draft_survives_tabs_error_selection_and_save_retry(self):
        from playwright.sync_api import expect
        cfg, page, writes = self._paste_fixture([])
        field = page.locator("#bulkText")
        apply = page.locator("#bulkApply")
        text = "BB CORE-02 192.0.2.20\nWLC WLC-OUT-01 192.0.2.300 OUT"
        def revisit():
            page.locator('[data-tab="devices"]').click()
            page.locator('[data-tab="settings"]').click()

        field.fill(text)
        apply.click()
        revisit()
        expect(field).to_have_value(text)
        expect(page.locator("#bulkNote")).to_contain_text("2행")
        self.assertEqual(field.evaluate("e=>e.value.slice(e.selectionStart,e.selectionEnd)"),text.splitlines()[1])
        self.assertFalse(writes)
        self.assertEqual(cfg.get()["devices"], [])
        page.locator("#pasteClose").click()
        revisit()
        expect(field).to_have_value("")
        page.locator("#addDev").click()
        page.locator("#bulkDev").click()
        corrected = text.replace(".300 ", ".30 ").replace("BB ", "")
        field.fill(corrected)
        apply.click()
        page.locator("#pasteRoles select").select_option("BB")
        revisit()
        expect(page.locator("#pasteRoles select")).to_have_value("BB")
        page.route("**/api/config", lambda r: r.fulfill(status=503, json={"error":"저장 실패"}), times=1)
        apply.click()
        expect(page.locator("#retryDeviceSave")).to_be_visible()
        revisit()
        expect(field).to_have_value(corrected)
        expect(apply).to_be_disabled()
        page.locator("#retryDeviceSave").click()
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        expect(field).to_have_value("")
        expect(apply).to_be_enabled()
        self.assertEqual(len(writes), 2)
        self.assertEqual(len(cfg.get()["devices"]), 2)

    def test_new_paste_requires_explicit_roles_and_keeps_existing_ip_role(self):
        from playwright.sync_api import expect
        cfg, page, writes = self._paste_fixture([
            dict(id="before", role="MM", host="192.0.2.10", name="기존")])
        original = cfg.path.read_bytes()
        field = page.locator("#bulkText")
        field.fill("기존-수정 192.0.2.10\nCORE-02 192.0.2.20\n192.0.2.21")
        page.locator("#bulkApply").click()
        self.assertEqual(writes, [])
        self.assertEqual(cfg.path.read_bytes(), original)
        roles = page.locator("#pasteRoles select")
        expect(roles).to_have_count(2)
        expect(roles.first).to_be_focused()
        roles.first.select_option("BB")
        page.locator("#bulkApply").click()
        expect(roles.last).to_be_focused()
        self.assertFalse(writes)
        roles.last.select_option("WLC")
        # Replacing the input must not silently reuse the previous row's choice.
        field.fill(field.input_value().replace("CORE-02", "CORE-03"))
        page.locator("#bulkApply").click()
        expect(roles.first).to_have_value("")
        self.assertFalse(writes)
        roles.first.select_option("BB")
        roles.last.select_option("WLC")
        page.locator("#bulkApply").click()
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        self.assertEqual(len(writes), 1)
        self.assertEqual({d["host"]: d["role"] for d in cfg.get()["devices"]},
                         {"192.0.2.10":"MM", "192.0.2.20":"BB", "192.0.2.21":"WLC"})
        expect(roles).to_have_count(0)

    def test_paste_site_in_name_never_replaces_a_different_device(self):
        from playwright.sync_api import expect
        cfg, page, writes = self._paste_fixture([])
        field = page.locator("#bulkText")
        def apply(text):
            field.fill(text)
            page.locator("#bulkApply").click()
        with page.expect_response("**/api/config"):
            apply("서울 백본\t192.0.2.4")
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        original = cfg.get()["devices"][0]
        self.assertEqual(original["slot"], "seoul-bb")
        for row in ("WLC 서울-WLC-01 192.0.2.4 IN", "WLC 서울 백본 192.0.2.25 IN",
                    "BB MM 복합 192.0.2.12", "WLC 무선 192.0.2.12 IN OUT"):
            apply("MM MM-01 192.0.2.9\n" + row)
            expect(page.locator("#bulkNote")).to_contain_text("2행")
            self.assertEqual(cfg.get()["devices"], [original])
            self.assertEqual(len(writes), 1)
        with page.expect_response("**/api/config"):
            apply("WLC 서울-WLC-01 192.0.2.25 IN\nMM 개발-MM 192.0.2.6\n개발망 OUT 컨트롤러 2호기 192.0.2.8")
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        saved = {d["host"]:d for d in cfg.get()["devices"]}
        self.assertEqual(saved["192.0.2.4"], original)
        self.assertEqual(saved["192.0.2.25"]["role"], "WLC")
        self.assertEqual(saved["192.0.2.25"]["cluster"], "IN")
        self.assertEqual(saved["192.0.2.6"]["role"], "MM")
        self.assertEqual(saved["192.0.2.8"]["slot"], "dev-out2")

    def test_paste_explicit_22_and_existing_transports(self):
        from playwright.sync_api import expect
        cfg, page, writes = self._paste_fixture([
            dict(id="old-ssh", role="BB", host="192.0.2.40", name="기존-1", port=2222),
            dict(id="old-bb", role="BB", host="192.0.2.41", name="기존-2", protocol="telnet", port=23)])
        field = page.locator("#bulkText")
        field.fill("BB\t수정-1\t192.0.2.40\n백본\t수정-2\t192.0.2.41\n"
                   "WLC\t외부망\t192.0.2.42\t22\tOUT\nWLC\t내부망\t192.0.2.43:22\tIN")
        page.locator("#bulkApply").click()
        expect(page.locator("#devAutoNote")).to_contain_text("자동 저장됨")
        saved = {d["host"]: (d["name"], d["protocol"],d["port"],d["cluster"])
                 for d in ConfigStore(cfg.path).get()["devices"]}
        self.assertEqual(saved, {"192.0.2.40": ("수정-1","ssh",2222,""),
                                 "192.0.2.41": ("수정-2","telnet",23,""),
                                 "192.0.2.42": ("외부망","ssh",22,"OUT"),
                                 "192.0.2.43": ("내부망","ssh",22,"IN")})
        self.assertEqual(len(writes), 1)
        original = cfg.path.read_bytes()
        for address in ("192.0.2.40:22", "192.0.2.41\t22"):
            field.fill("BB\t충돌\t" + address)
            page.locator("#bulkApply").click()
            expect(page.locator("#bulkNote")).to_contain_text("1행")
        self.assertEqual(len(writes), 1)
        self.assertEqual(cfg.path.read_bytes(), original)

        page.locator('#devBody tr[data-id="old-ssh"] [data-f=host]').fill("192.0.2.49")
        page.locator("#applyAddresses").click()
        expect(page.locator("#devAutoNote")).to_contain_text("22번 포트")
        expect(page.locator("#retryDeviceSave")).to_be_hidden()
        expect(page.locator("#applyAddresses")).to_be_enabled()
        self.assertEqual(cfg.path.read_bytes(), original)

    def test_03c_stop_ack_delayed_schedule_save(self):
        self._stop_schedule(stop_first=True)

    def test_03c_schedule_save_delayed_stop(self):
        self._stop_schedule(stop_first=False)

    def _stop_schedule(self, *, stop_first):
        from playwright.sync_api import sync_playwright,expect
        f,url=self._browser_fixture()
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={'width':1366,'height':900})
            page.goto(url);page.get_by_role('tab',name='설정').click()
            a=page.locator('#devBody tr[data-id=reject]')
            expected=30 if f.engine.cfg.get()['schedule']['interval_minutes']!=30 else 60
            held=[]
            def intercept(route):
                r=route.request
                if r.method=='POST' and r.post_data_json.get('action')=='device_enabled':
                    if stop_first: held.append((route,route.fetch()))
                    else: held.append((route,None))
                else: route.continue_()
            page.route('**/api/config',intercept)
            switch=a.locator('input[data-f=enabled][role=switch][data-device-enabled]')
            expect(switch).to_be_checked()
            switch.click()
            page.wait_for_function("window.document.querySelector('#sInterval') !== null")
            # Dispatch browser's route callback; the request remains unresolved.
            for _ in range(100):
                if held:break
                page.wait_for_timeout(20)
            self.assertEqual(len(held),1)
            with page.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST' and r.request.post_data_json.get('action')!='device_enabled') as scheduled:
                page.locator('#sInterval').select_option(str(expected))
            self.assertEqual(scheduled.value.status,200)
            route,response=held.pop()
            with page.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST' and r.request.post_data_json.get('action')=='device_enabled') as stopped:
                route.fulfill(response=response) if response is not None else route.continue_()
            self.assertEqual(stopped.value.status,200)
            expect(switch).not_to_be_checked()
            cfg=f.engine.cfg.get()
            print('03c',stop_first,[(d['id'],d['enabled']) for d in cfg['devices']],cfg['schedule']['interval_minutes'],flush=True)
            self.assertEqual(cfg['schedule']['interval_minutes'],expected)
            self.assertFalse(next(d['enabled'] for d in cfg['devices'] if d['id']=='reject'))
            # Automatic run after both mutations: paused A must not open SSH.
            original=f.driver.open; opens=[]
            def record(device,*args,**kwargs):
                opens.append(device["id"])
                return original(device,*args,**kwargs)
            from unittest.mock import patch
            with patch.object(f.driver,"open",side_effect=record),patch("nc.collector.time.sleep"):
                f.engine.run_blocking(trigger="auto")
            self.assertEqual(opens,["slow"])
            # Refresh after the test run to finish browser's pending requests.
            page.wait_for_timeout(100)

    def test_10_select_unselect_does_not_dirty_settings(self):
        from playwright.sync_api import sync_playwright,expect
        from tests import test_engine_model_command_review
        f=test_engine_model_command_review.EngineModelReview();f.setUp();self.addCleanup(f.doCleanups)
        app=App(f.engine,Path(__file__).resolve().parents[1]/'web')
        app.switch_inspector=lambda *args:self.fail("No inspection authorized")
        server=serve(app,'127.0.0.1',0)
        self.addCleanup(server.server_close);Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.shutdown)
        url=f'http://127.0.0.1:{server.server_port}'
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={'width':1366,'height':900})
            page.goto(url);page.get_by_role('tab',name='설정').click()
            a=page.locator('#devBody tr[data-id=a]')
            checkbox=a.locator('[data-select-delete]')
            expect(checkbox).to_be_hidden()
            page.locator('#deleteDevices').click()
            checkbox.check();checkbox.uncheck()
            page.locator('#cancelDelete').click()
            expect(checkbox).to_be_hidden()
            expect(page.locator('#saveCfg')).to_be_disabled()
            expect(page.locator("#modelCommandOpen")).to_be_hidden()
            open_advanced(page)
            expect(page.locator("#saveCfg")).to_be_disabled()
            page.get_by_role('button',name='모델별 점검 명령어 열기').click()
            model=page.locator('#modelCommandDialog');expect(model).to_be_visible()
            expect(model).not_to_contain_text('저장하지 않은 장비 설정')
            model.get_by_role('button',name='닫기',exact=True).click();expect(model).not_to_be_visible()
            switch=a.locator('input[data-f=enabled][role=switch][data-device-enabled]')
            expect(switch).to_be_checked()
            with page.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST' and r.request.post_data_json.get('action')=='device_enabled') as stopped:
                switch.click()
            self.assertEqual(stopped.value.status,200)
            expect(switch).not_to_be_checked(timeout=3000)
            self.assertFalse(next(d['enabled'] for d in f.engine.cfg.get()['devices'] if d['id']=='a'))

    def test_03d_two_windows_distinct_rows_and_delete(self):
        from playwright.sync_api import sync_playwright,expect
        f,url=self._browser_fixture()
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            a,b=[browser.new_page(viewport={'width':1366,'height':900}) for _ in range(2)]
            for p in (a,b):
                p.goto(url);p.get_by_role('tab',name='설정').click();expect(p.locator('#devBody tr[data-id=reject]')).to_be_visible()
            def edit(page,identifier,name):
                with page.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST') as save:
                    page.locator(f'#devBody tr[data-id={identifier}] input[data-f=name]').fill(name)
                self.assertEqual(save.value.status,200)
                expect(page.locator('#devAutoNote')).to_contain_text('자동 저장됨')
            edit(a,'reject','Synthetic A updated')
            edit(b,'slow','Synthetic B updated')
            cfg=f.engine.cfg.get(); print('03d after both',[(d['id'],d['name'],d['enabled']) for d in cfg['devices']],flush=True)
            self.assertEqual({d['id']:d['name'] for d in cfg['devices']},{'reject':'Synthetic A updated','slow':'Synthetic B updated'})
            a.locator('#deleteDevices').click()
            a.locator('#devBody tr[data-id=reject] [data-select-delete]').check()
            a.once('dialog',lambda d:d.accept())
            with a.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST' and r.request.post_data_json.get('action')=='delete_devices') as delete:
                a.locator('#bulkDelete').click()
            self.assertEqual(delete.value.status,200)
            self.assertEqual([row['id'] for row in delete.value.request.post_data_json['rows']],['reject'])
            expect(a.locator('#bulkDelete')).to_be_hidden()
            expect(a.locator('#devBody tr[data-id=reject]')).to_have_count(0)
            # Stale second window's edit must never resurrect deleted A.
            edit(b,'slow','Synthetic B second')
            cfg=f.engine.cfg.get();self.assertEqual([d['id'] for d in cfg['devices']],['slow']);self.assertIn('reject',cfg['removed_device_ids'])

    def test_10_stale_delete_success_then_save_keeps_remote_stop(self):
        self._stale_delete(fail=False)

    def test_10_stale_delete_failure_then_save_keeps_remote_stop(self):
        self._stale_delete(fail=True)

    def _stale_delete(self, *, fail):
        from playwright.sync_api import sync_playwright,expect
        f,url=self._browser_fixture()
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            a,b=[browser.new_page(viewport={'width':1366,'height':900}) for _ in range(2)]
            for page in (a,b):
                page.goto(url);page.get_by_role('tab',name='설정').click()
                expect(page.locator('#devBody tr[data-id=reject]')).to_be_visible()
            switch=a.locator('#devBody tr[data-id=reject] input[data-f=enabled][role=switch][data-device-enabled]')
            expect(switch).to_be_checked()
            with a.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST' and r.request.post_data_json.get('action')=='device_enabled') as stopped:
                switch.click()
            self.assertEqual(stopped.value.status,200)
            expect(switch).not_to_be_checked()
            if fail:
                def reject_delete(route):
                    if route.request.method=="POST" and route.request.post_data_json.get("action")=="delete_devices":
                        route.fulfill(status=409,content_type="application/json",body='{"error":"fixture delete rejected"}')
                    else: route.continue_()
                b.route('**/api/config',reject_delete)
            b.locator('#deleteDevices').click()
            b.locator('#devBody tr[data-id=slow] [data-select-delete]').check()
            b.once('dialog',lambda d:d.accept())
            with b.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST' and r.request.post_data_json.get('action')=='delete_devices') as delete:
                b.locator('#bulkDelete').click()
            self.assertEqual(delete.value.status,409 if fail else 200)
            self.assertEqual([row['id'] for row in delete.value.request.post_data_json['rows']],['slow'])
            if fail:
                expect(b.locator('#devBody tr[data-id=slow]')).to_be_visible()
                expect(b.locator('#saveErr')).to_contain_text('fixture delete rejected')
                if b.locator('#cancelDelete').is_visible():
                    b.locator('#cancelDelete').click()
            else:
                expect(b.locator('#devBody tr[data-id=slow]')).to_have_count(0)
            expect(b.locator('#bulkDelete')).to_be_hidden()
            # An unrelated manual save in a stale tab cannot undo the other
            # window's stop, regardless of whether deletion succeeded.
            save_button=b.locator('#saveCfg')
            expect(save_button).to_be_disabled()
            b.locator('#sSite').fill('Synthetic stale window')
            expect(save_button).to_be_enabled()
            with b.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST') as save:
                save_button.click()
            self.assertEqual(save.value.status,200)
            self.assertTrue({'devices','schedule'}.isdisjoint(save.value.request.post_data_json['after']))
            cfg=f.engine.cfg.get()
            self.assertEqual(cfg['site_name'],'Synthetic stale window')
            self.assertFalse(next(d['enabled'] for d in cfg['devices'] if d['id']=='reject'))
            self.assertEqual({d['id'] for d in cfg['devices']},{'reject','slow'} if fail else {'reject'})
            self.assertEqual('slow' in cfg['removed_device_ids'],not fail)

    def test_03_ack_after_settings_tab_redraw_preserves_id_baseline(self):
        from playwright.sync_api import sync_playwright,expect
        f,url=self._browser_fixture()
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={'width':1366,'height':900})
            page.goto(url);page.get_by_role('tab',name='설정').click()
            held=[]
            def intercept(route):
                req=route.request
                if req.method=="POST" and req.post_data_json.get("action")=="settings_patch":
                    held.append((route,route.fetch()))
                else:route.continue_()
            page.route('**/api/config',intercept)
            row=page.locator('#devBody tr[data-id=reject] input[data-f=name]')
            old=row.element_handle()
            row.fill("Synthetic first")
            page.wait_for_function("document.querySelector('#devBody') !== null")
            for _ in range(150):
                if held:break
                page.wait_for_timeout(20)
            self.assertEqual(len(held),1)
            page.get_by_role('tab',name='장비 현황').click()
            page.get_by_role('tab',name='설정').click()
            page.wait_for_function("el=>!el.isConnected",arg=old)
            expect(row).to_have_value("Synthetic first")
            route,response=held.pop();route.fulfill(response=response);page.unroute('**/api/config')
            # A further distinct edit must succeed using the same IDs.
            # The released first response can still arrive here. Wait for the
            # distinct second patch before asserting its persisted identities.
            def second_patch(response):
                request = response.request
                if not response.url.endswith('/api/config') or request.method != 'POST':
                    return False
                rows = request.post_data_json.get('after', {}).get('devices', [])
                return any(d.get('name') == 'Synthetic second' for d in rows)
            with page.expect_response(second_patch) as save:
                page.locator('#devBody tr[data-id=slow] input[data-f=name]').fill("Synthetic second")
            self.assertEqual(save.value.status,200)
            self.assertEqual({d['id']:d['name'] for d in f.engine.cfg.get()['devices']},{'reject':'Synthetic first','slow':'Synthetic second'})
            self.assertEqual(f.engine.cfg.get()['removed_device_ids'],[])

    def test_03_manual_save_credential_wait_does_not_revert_newer_schedule(self):
        from playwright.sync_api import sync_playwright,expect
        f,url=self._browser_fixture()
        with sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page(viewport={'width':1366,'height':900})
            page.goto(url);page.get_by_role('tab',name='설정').click()
            from threading import Event
            from unittest.mock import patch
            entered,release,run_started,run_finished=Event(),Event(),Event(),Event()
            credential_responses=[]
            config_sections=[]
            check_requests=[]
            actual=App.handle_post
            def gate(app,path,body):
                if app.engine is f.engine and path=='/api/check':
                    check_requests.append(body)
                if app.engine is f.engine and path=='/api/config':
                    config_sections.append(set(body.get('after', {})))
                result=actual(app,path,body)
                if app.engine is f.engine and path=='/api/credentials':
                    # Keep the one real browser request pending after its actual
                    # successful credential commit. No second route.fetch client.
                    credential_responses.append(result[0]);entered.set()
                    if not release.wait(30):
                        raise AssertionError('fixture credential response was not released')
                return result
            actual_run=f.engine._run_safe
            def observe_run(*args,**kwargs):
                run_started.set()
                try:return actual_run(*args,**kwargs)
                finally:run_finished.set()
            with patch.object(App,'handle_post',gate),patch.object(f.engine,'_run_safe',observe_run):
                try:
                    form=page.locator('.cred[data-profile=shared]')
                    form.locator('input[name=username]').fill('fixture-updated')
                    form.locator('input[name=password]').fill("synthetic-only")
                    expect(page.locator('#saveCfg')).to_be_disabled()
                    form.get_by_role('button',name='계정 저장',exact=True).click()
                    self.assertTrue(entered.wait(2),'credential response did not reach fixture hold')
                    self.assertEqual(credential_responses,[200])
                    target=30 if f.engine.cfg.get()['schedule']['interval_minutes']!=30 else 60
                    with page.expect_response(lambda r:r.url.endswith('/api/config') and r.request.method=='POST') as schedule:
                        page.locator('#sInterval').select_option(str(target))
                    self.assertEqual(schedule.value.status,200)
                    expect(page.locator('#schedText')).to_contain_text(str(target) if target==30 else '1시간')
                    self.assertFalse(release.is_set())
                    with page.expect_response(lambda r:r.url.endswith('/api/credentials') and r.request.method=='POST') as final:
                        release.set()
                    self.assertEqual(final.value.status,200)
                    expect(form.locator('.cred-head')).to_contain_text('fixture-updated')
                    expect(page.locator('#sInterval')).to_have_value(str(target))
                    expect(page.locator('#saveCfg')).to_be_disabled()
                    self.assertEqual(config_sections,[{'schedule'}])
                    self.assertEqual(f.engine.cfg.get()['schedule']['interval_minutes'],target)
                    # Saving credentials must not run a check even when a
                    # concurrent schedule change is acknowledged first.
                    self.assertEqual(f.engine.creds.get('shared').username,'fixture-updated')
                    self.assertEqual(check_requests,[])
                    self.assertFalse(run_started.is_set())
                    self.assertEqual(len(f.engine.store.list_runs()),1)
                    with page.expect_response(lambda r:r.url.endswith('/api/check') and r.request.method=='POST') as manual:
                        page.locator('#runBtn').click()
                    self.assertEqual(manual.value.status,202)
                    self.assertTrue(run_finished.wait(5),'manual synthetic check did not complete')
                    self.assertEqual(len(check_requests),1)
                    self.assertFalse(f.engine.running)
                    self.assertEqual(len(f.engine.store.list_runs()),2)
                    self.assertEqual(credential_responses,[200])
                    self.assertEqual(config_sections,[{'schedule'}])
                    self.assertEqual(f.engine.cfg.get()['schedule']['interval_minutes'],target)
                finally:
                    release.set()
                    # Close the request producer before stopping admission in
                    # this disposable engine. On failure the manual check
                    # may still be active; wait before Store teardown too.
                    page.close()
                    active=f.engine.running
                    f.engine.stop()
                    if active or run_started.is_set():
                        self.assertTrue(run_finished.wait(5),'fixture check still active at teardown')
