"""Actual browser controls for transferred controller and Telnet review holds."""
import json
from pathlib import Path
from threading import Thread
import unittest
from unittest.mock import Mock,patch
from nc.collector import NetmikoDriver,NetmikoSession,_aruba_class
from nc.credentials import Credential
from nc.server import App,serve
from nc.portable_config import PortableSettings
from tests import test_engine_model_command_review
from tests.product_browser import BROWSER_SELECTED,launch_options

@unittest.skipUnless(BROWSER_SELECTED,'Use actual browser')
class PortableControllerBrowser(unittest.TestCase):
    def test_actual_import_review_resume_and_telnet_explanation(self):
        from playwright.sync_api import sync_playwright,expect
        a=test_engine_model_command_review.EngineModelReview();a.setUp();self.addCleanup(a.doCleanups)
        b=test_engine_model_command_review.EngineModelReview();b.setUp();self.addCleanup(b.doCleanups);e=b.engine;e.driver=NetmikoDriver()
        cfg=a.engine.cfg.get();cfg['devices']=[dict(id='wlc-import',name='WLC import',role='WLC',host='192.0.2.71',enabled=True),dict(id='mm-import',name='MM import',role='MM',host='192.0.2.72',enabled=True),dict(id='telnet-import',name='Telnet import',role='BB',host='192.0.2.73',protocol='telnet',enabled=True)];a.engine.cfg.save(cfg)
        cfg=e.cfg.get();cfg['devices']=[dict(id='old-telnet',name='Old Telnet',role='BB',host='192.0.2.74',protocol='telnet',enabled=True)];e.cfg.save(cfg);old=e.cfg.get()['devices'][0]
        e.creds.set('shared',Credential('browser-local-user','browser-local-password'),False);account=e.creds.review_shared()
        app=App(e,Path(__file__).resolve().parents[1]/'web');server=serve(app,'127.0.0.1',0);Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        calls=[];commands=[];versions={'192.0.2.71':'7240XM','192.0.2.72':'MM-VA'};real_aruba=_aruba_class()
        def factory(**kw):
            host=kw['host'];calls.append(host);self.assertTrue(kw['ssh_strict']);self.assertEqual(kw['username'],'browser-local-user');conn=Mock();conn.host=host;tr=conn.remote_conn.get_transport.return_value;tr.is_active.return_value=tr.is_authenticated.return_value=True;tr.getpeername.return_value=(host,kw['port']);conn.check_enable_mode.return_value=False;conn.secret='';conn._try_session_preparation.side_effect=lambda:real_aruba.session_preparation(conn);return conn
        def output(session,command,timeout):
            host=session.conn.host;commands.append((host,command));self.assertEqual(command,'show version');return f'Aruba Operating System Software.\nArubaOS (MODEL: {versions[host]}), Version 8.10.0.10\nHostname: SYNTHETIC\n'
        def row(id):return next(r for r in e.cfg.get()['devices'] if r['id']==id)
        data=json.dumps(PortableSettings(a.engine.cfg).export()).encode()
        with patch('nc.secure.dpapi_available',return_value=True),patch('nc.secure.protect_text',return_value='dpapi1:synthetic'),patch('nc.collector._aruba_class',return_value=factory),patch('netmiko.ConnectHandler') as other,patch.object(NetmikoSession,'run',autospec=True,side_effect=output),patch('nc.device_account_transport._known_key',return_value=True),sync_playwright() as pw:
            browser=pw.chromium.launch(**launch_options())
            try:
                page=browser.new_page(viewport={'width':900,'height':800});page.goto(f'http://127.0.0.1:{server.server_port}');page.get_by_role('tab',name='설정').click();expect(page.locator('#portableConfig')).to_be_visible()
                file=page.locator('#portableFile');expect(file).to_be_enabled()
                with page.expect_file_chooser() as chooser:file.click()
                chooser.value.set_files({'name':'cross-role.nccfg','mimeType':'application/json','buffer':data})
                expect(page.locator('#portableApply')).to_be_enabled();page.once('dialog',lambda d:d.accept());page.locator('#portableApply').click()
                expect(page.locator('#portablePending')).to_contain_text('Telnet은 신뢰된 접속 시험 미지원');self.assertEqual(calls,[])
                expect(page.locator('tr[data-id="telnet-import"] [data-driver-review]')).to_have_count(0)
                for id,model,host in (('wlc-import','7240XM','192.0.2.71'),('mm-import','MM-VA','192.0.2.72')):
                    expect(page.locator('#portablePending')).to_contain_text(id);r=page.locator(f'tr[data-id="{id}"]');r.locator('[data-driver-review]').click();expect(page.locator('#driverReviewTest')).to_be_enabled();expect(page.locator('#driverReviewSave')).to_be_disabled();before=len(calls)
                    page.locator('#driverReviewTest').click();expect(page.locator('#driverReviewSave')).to_be_enabled();expect(page.get_by_role('dialog')).to_contain_text(model);self.assertEqual(calls[before:],[host]);self.assertFalse(row(id)['enabled'])
                    page.locator('#driverReviewSave').click()
                    expect(page.get_by_role('dialog')).to_have_count(0)
                    expect(page.locator('#portablePending')).not_to_contain_text(id)
                    switch=r.locator('input[data-f=enabled][role=switch][data-device-enabled]')
                    expect(switch).to_be_enabled()
                    expect(switch).not_to_be_checked()
                    self.assertFalse(row(id)['enabled'])
                    with page.expect_response(lambda response:response.url.endswith('/api/config') and response.request.method=='POST' and response.request.post_data_json.get('action')=='device_enabled') as resumed:
                        switch.click()
                    self.assertEqual(resumed.value.status,200)
                    self.assertEqual(resumed.value.request.post_data_json['row']['id'],id)
                    expect(switch).to_be_checked()
                    self.assertTrue(row(id)['enabled'])
                    self.assertEqual(calls[before:],[host])
                expect(page.locator('#portablePending')).to_contain_text('Telnet은 신뢰된 접속 시험 미지원');self.assertEqual(commands,[('192.0.2.71','show version'),('192.0.2.72','show version')]);other.assert_not_called()
            finally:browser.close()
        self.assertEqual(row('old-telnet'),old);self.assertFalse(row('telnet-import')['enabled']);self.assertEqual(e.creds.review_shared(),account)
