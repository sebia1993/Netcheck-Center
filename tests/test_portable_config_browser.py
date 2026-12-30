"""Two isolated PC-like stores; actual UI/API and downloaded .nccfg bytes."""
import json
import unittest
from pathlib import Path
from threading import Thread,Event
from unittest.mock import patch
from tests.product_browser import BROWSER_SELECTED,launch_options
from tests import test_engine_model_command_review
from nc.server import App,serve
from nc.credentials import Credential
from nc.portable_config import PortableSettings

@unittest.skipUnless(BROWSER_SELECTED,'Use actual browser')
class PortableBrowser(unittest.TestCase):
    def test_two_pc_export_preview_apply_repeat_and_restore(self):
        from playwright.sync_api import sync_playwright,expect
        engines=[];urls=[]
        for name in ('A','B'):
            f=test_engine_model_command_review.EngineModelReview();f.setUp();self.addCleanup(f.doCleanups);e=f.engine;engines.append(e)
            e.creds.set('shared',Credential(name+'-private-user',name+'-private-password'),False)
            cfg=e.cfg.get();cfg['devices']=[dict(id='a-device' if name=='A' else 'b-local',name='Sending PC' if name=='A' else 'Local only',role='BB',host='192.0.2.90' if name=='A' else '192.0.2.91',enabled=False)];e.cfg.save(cfg)
            if name=='A':
                e.cfg.register_model('HPE','5945','BB','comware');e.cfg.save_model_draft(('HPE','5945','BB','comware'),None,None,'Extra CPU','display cpu-usage','once')
            app=App(e,Path(__file__).resolve().parents[1]/'web');http=serve(app,'127.0.0.1',0);Thread(target=http.serve_forever,daemon=True).start();self.addCleanup(http.server_close);self.addCleanup(http.shutdown);urls.append(f'http://127.0.0.1:{http.server_port}')
        before=engines[1].cfg.get();account=engines[1].creds.review_shared();db=engines[1].store._db.total_changes
        # Synthetic protector only. No Windows DPAPI claim for this browser run.
        with patch('nc.secure.dpapi_available',return_value=True),patch('nc.secure.protect_text',side_effect=lambda _: 'dpapi1:synthetic'),sync_playwright() as pw:
            browser=pw.chromium.launch(**launch_options())
            pa=browser.new_page(accept_downloads=True,viewport={'width':1366,'height':900});pb=browser.new_page(viewport={'width':900,'height':800})
            for page,url in zip((pa,pb),urls):page.goto(url);page.get_by_role('tab',name='설정').click();expect(page.locator('#portableConfig')).to_be_visible()
            def choose_file(page,name,data):
                element=page.locator("#portableFile")
                expect(element).to_be_enabled()
                with page.expect_file_chooser() as chooser:element.click()
                chooser.value.set_files({"name":name,"mimeType":"application/json","buffer":data})
            connection_posts=[]
            pb.on("request",lambda r:connection_posts.append(r.url) if r.method=="POST" and any(r.url.endswith(p) for p in ("/api/check","/api/driver-review","/api/device-account","/api/switch-registration")) and r.post_data_json.get("action")!="status" else None)
            def downloaded(scope):
                pa.locator('#portableScope').select_option(scope)
                if scope=='models':pa.locator('#portableModel').select_option(index=1)
                pa.locator('#portablePreviewExport').click();expect(pa.locator('#portableInfo')).to_contain_text('계정 정보 0건')
                with pa.expect_download() as event:pa.locator('#portableDownload').click()
                data=Path(event.value.path()).read_bytes();parsed=json.loads(data)
                for sentinel in (b'private-user',b'private-password',b'credential',b'registration_hold',b'account_mark'):
                    self.assertNotIn(sentinel,data)
                return data,parsed
            _,devices=downloaded('devices');self.assertEqual(set(devices['sections']),{'devices'})
            _,models=downloaded('models');self.assertEqual(set(models['sections']),{'models'});self.assertEqual(len(models['sections']['models']),1)
            data,parsed=downloaded('all');self.assertEqual(set(parsed['sections']),{'devices','models','topology'})
            choose_file(pb,'test.nccfg',data);expect(pb.locator('#portableInfo')).to_contain_text('변경 전 차이')
            from tests.product_browser import acceptance_screen
            acceptance_screen(pb,"06-portable-preview.png")
            unchanged=engines[1].cfg.path.read_bytes()
            with patch.object(engines[1].cfg,'_replace_config',side_effect=OSError("synthetic write failure")):
                pb.once('dialog',lambda d:d.accept());pb.locator('#portableApply').click()
                expect(pb.locator('#portableInfo')).to_contain_text('파일을 다시 선택')
                expect(pb.locator('#portableFile')).to_be_enabled()
                expect(pb.locator('#portableApply')).to_be_disabled()
                expect(pb.locator('#portableDiff')).to_contain_text('a-device')
            self.assertEqual(engines[1].cfg.path.read_bytes(),unchanged)
            choose_file(pb,'test.nccfg',data);expect(pb.locator('#portableApply')).to_be_enabled()
            pb.once('dialog',lambda d:d.accept());pb.locator('#portableApply').click();expect(pb.locator('#portableConfig')).to_be_visible()
            pb.wait_for_function("document.querySelector('#devBody input[data-f=name][value=\"Sending PC\"]') !== null")
            self.assertEqual({r['id'] for r in engines[1].cfg.get()['devices']},{'a-device','b-local'});self.assertTrue(all(not r['enabled'] for r in engines[1].cfg.get()['devices']))
            self.assertEqual(engines[1].creds.review_shared(),account);self.assertEqual(engines[1].store._db.total_changes,db)
            old=engines[1].cfg.path.read_bytes()
            choose_file(pb,'repeat.nccfg',data);expect(pb.locator('#portableInfo')).to_contain_text('변경 전 차이')
            started,release=Event(),Event();actual_apply=PortableSettings.apply
            def delayed_apply(owner,*args,**kwargs):
                started.set()
                if not release.wait(15):raise OSError("repeat fixture delay")
                return actual_apply(owner,*args,**kwargs)
            with patch.object(PortableSettings,"apply",delayed_apply):
                pb.once('dialog',lambda d:d.accept());pb.locator('#portableApply').click()
                try:
                    self.assertTrue(started.wait(5))
                    expect(pb.locator('#portableConfig')).to_have_attribute('aria-busy','true',timeout=1000)
                    expect(pb.locator('#portableRestore')).to_be_disabled(timeout=1000)
                    expect(pb.locator('#portableFile')).to_be_disabled(timeout=1000)
                finally:release.set()
                expect(pb.locator('#portableRestore')).to_be_enabled()
            self.assertEqual(engines[1].cfg.path.read_bytes(),old)
            # Capture a real old state response before restoring, deliberately
            # hold its browser request and release after the acknowledged write.
            stale=pb.request.get(urls[1]+"/api/state",headers={"X-NC-Token":app.token}).json()
            self.assertTrue(any(d["id"]=="a-device" for d in stale["config"]["devices"]))
            # Instrument only consumption of the marked response, not product
            # state or return values. The actual fetch/json path stays intact.
            pb.evaluate("() => { const real=window.fetch; window.fetch=async(...args)=>{const r=await real(...args); if(r.headers.get('X-Fixture-Stale')==='1'){const read=r.json.bind(r); r.json=async()=>{const data=await read();setTimeout(()=>window.fixtureStaleConsumed=true,0);return data;};}return r;}; }")
            pending=[]
            def hold(route):
                if not pending:pending.append(route)
                else:route.abort()
            pb.route('**/api/state',hold)
            with pb.expect_request(lambda r:r.url==urls[1]+"/api/state",timeout=5000):
                pb.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
            pb.evaluate("0")  # flush the intercepted route callback
            self.assertEqual(len(pending),1)
            pb.once('dialog',lambda d:d.accept());pb.locator('#portableRestore').click();pb.wait_for_function("document.querySelector('#devBody input[data-f=name][value=\"Sending PC\"]') === null")
            self.assertEqual(engines[1].cfg.get(),before)
            with pb.expect_response(lambda r:r.url==urls[1]+"/api/state") as old_reply:
                pending[0].fulfill(status=200,json=stale,headers={"X-Fixture-Stale":"1"})
            self.assertEqual(old_reply.value.status,200)
            pb.wait_for_function("window.fixtureStaleConsumed===true")
            pb.unroute('**/api/state')
            # A fresh render must still use the committed roster, not the
            # now-delivered old network response.
            pb.get_by_role('tab',name='장비 현황').click();pb.get_by_role('tab',name='설정').click()
            expect(pb.locator('#devBody input[data-f=name][value="Sending PC"]')).to_have_count(0)
            self.assertEqual(engines[1].cfg.get(),before);self.assertEqual(engines[1].creds.review_shared(),account);self.assertEqual(engines[1].store._db.total_changes,db)
            self.assertEqual(connection_posts,[])
            browser.close()

    def test_latest_file_during_delayed_status_survives_mount_and_ack_rerender(self):
        """Deterministic read-only bootstrap race; never authorize apply implicitly."""
        from playwright.sync_api import sync_playwright,expect
        from tests.browser_telemetry import browser_telemetry,error_class
        import os,time
        from collections import deque
        source=test_engine_model_command_review.EngineModelReview();source.setUp();self.addCleanup(source.doCleanups)
        receiver=test_engine_model_command_review.EngineModelReview();receiver.setUp();self.addCleanup(receiver.doCleanups)
        a,b=source.engine,receiver.engine
        a.cfg.save({**a.cfg.get(),"devices":[{"id":"incoming","name":"Incoming","host":"192.0.2.91","role":"BB","enabled":False}]})
        b.cfg.save({**b.cfg.get(),"devices":[]})
        before=b.cfg.path.read_bytes()
        data=json.dumps(PortableSettings(a.cfg).export()).encode()
        app=App(b,Path(__file__).resolve().parents[1]/"web");server=serve(app,"127.0.0.1",0)
        Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        entered,release=Event(),Event();actual_status=PortableSettings.status
        state_entered,state_release=Event(),Event();actual_get=app.handle_get
        delayed=[True]
        marks=deque(maxlen=50);clock=time.monotonic()
        def mark(label):marks.append((round(1000*(time.monotonic()-clock)),label))
        def status(owner):
            if owner.store is b.cfg and delayed[0]:
                delayed[0]=False;mark("server-status-entered");entered.set()
                if not release.wait(15):raise OSError("fixture status delay")
                mark("server-status-released")
            return actual_status(owner)
        def get(path,query):
            if path=="/api/state" and not state_release.is_set():
                mark("server-initial-state-entered");state_entered.set()
                if not state_release.wait(15):raise OSError("fixture initial state delay")
                mark("server-initial-state-released")
            return actual_get(path,query)
        # Always release the two independent server gates, including failures
        # before the first card is mounted or while navigating between cards.
        self.addCleanup(state_release.set);self.addCleanup(release.set)
        with patch.object(app,"handle_get",side_effect=get),patch.object(PortableSettings,"status",status),patch('nc.secure.dpapi_available',return_value=True),patch('nc.secure.protect_text',return_value='dpapi1:synthetic'),sync_playwright() as pw,pw.chromium.launch(**launch_options()) as browser:
            page=browser.new_page()
            with browser_telemetry(page,("#portableConfig","#portableFile","#portableApply","#portableInfo")):
                try:
                    posts=[]
                    page_errors=[]
                    page.on("pageerror",lambda error:page_errors.append(error_class(error)))
                    page.on("request",lambda r:posts.append(r.post_data_json.get("action")) if r.method=="POST" and r.url.endswith("/api/portable-config") else None)
                    def is_status(r):
                        return r.method=="POST" and r.url.endswith("/api/portable-config") and r.post_data_json.get("action")=="status"
                    def select_latest_during_status(phase):
                        try:
                            self.assertTrue(entered.wait(5),f"{phase}: status POST observed but handler did not enter; browser errors={page_errors}")
                            expect(page.locator("#portableFile")).to_be_disabled()
                            # Playwright can set a disabled file input. Simulate a
                            # delayed chooser delivery; only the last file is relevant.
                            page.locator("#portableFile").set_input_files({"name":"discard.nccfg","mimeType":"application/json","buffer":b'{}'})
                            page.locator("#portableFile").set_input_files({"name":"latest.nccfg","mimeType":"application/json","buffer":data})
                        finally:release.set()
                        expect(page.locator("#portableInfo")).to_contain_text("변경 전 차이",timeout=3000)
                        expect(page.locator("#portableApply")).to_be_enabled()
                    try:
                        with page.expect_request(lambda r:r.method=="GET" and r.url.endswith("/api/state"),timeout=5000):
                            page.goto(f"http://127.0.0.1:{server.server_port}")
                        mark("browser-initial-state-request")
                        self.assertTrue(state_entered.wait(5),"initial state GET observed but handler did not enter")
                        page.get_by_role("tab",name="설정").click()
                        expect(page.locator('#portableConfig')).to_have_count(0)
                        mark('settings-selected-before-state')
                        self.assertFalse(entered.is_set(),"status must not start before initial state is delivered")
                        # Mount only after the initial state is explicitly dispatched;
                        # wait for the browser request and then the actual handler.
                        with page.expect_request(is_status,timeout=5000):
                            state_release.set()
                        mark("browser-status-request-first")
                        select_latest_during_status("first Settings mount")
                    finally:
                        state_release.set();release.set()
                    self.assertEqual(posts.count("preview"),1)
                    self.assertEqual(posts.count("apply"),0)
                    self.assertEqual(b.cfg.path.read_bytes(),before)
                    # The exact same race can occur after successful acknowledgement
                    # replaces the portable card and starts its new status read.
                    entered.clear();release.clear();delayed[0]=True
                    page.once("dialog",lambda d:d.accept())
                    with page.expect_request(is_status,timeout=5000):
                        page.locator("#portableApply").click()
                    mark("browser-status-request-post-apply")
                    select_latest_during_status("post-apply mount")
                    self.assertEqual(posts.count("preview"),2)
                    self.assertEqual(posts.count("apply"),1)
                    self.assertEqual(posts.count("restore"),0)
                    self.assertEqual([d["id"] for d in b.cfg.get()["devices"]],["incoming"])
                    expect(page.locator("#portableRestore")).to_be_enabled()
                    # A selection delivered to an abandoned/replaced card is not
                    # carried into a new settings visit.
                    entered.clear();release.clear();delayed[0]=True
                    page.get_by_role("tab",name="장비 현황").click()
                    with page.expect_request(is_status,timeout=5000):
                        page.get_by_role("tab",name="설정").click()
                    mark("browser-status-request-abandoned")
                    try:
                        self.assertTrue(entered.wait(5),f"abandoned mount: status POST observed but handler did not enter; browser errors={page_errors}")
                        expect(page.locator("#portableFile")).to_be_disabled()
                        page.locator("#portableFile").set_input_files({"name":"abandoned.nccfg","mimeType":"application/json","buffer":data})
                        page.get_by_role("tab",name="장비 현황").click()
                        page.get_by_role("tab",name="설정").click()
                    finally:release.set()
                    expect(page.locator("#portableFile")).to_be_enabled()
                    expect(page.locator("#portableApply")).to_be_disabled()
                    self.assertEqual(posts.count("preview"),2)
                    self.assertEqual(posts.count("apply"),1)
                    self.assertEqual(posts.count("restore"),0)
                finally:
                    state_release.set();release.set()
                    if os.environ.get("NC_BROWSER_TELEMETRY_ALL")=="1":
                        print("portable-startup-timing", list(marks), flush=True)
