"""Imported real HTTP controller validation uses only selected trusted synthetic wire."""
import http.client
import json
from pathlib import Path
from threading import Thread
from unittest import TestCase
from unittest.mock import Mock,patch
from nc.collector import NetmikoDriver,NetmikoSession,_aruba_class
from nc.credentials import Credential
from nc.server import App,serve
from nc.portable_config import PortableSettings
from tests import test_engine_model_command_review

class PortableControllerHttp(TestCase):
    def test_import_review_save_resume_and_telnet_held(self):
        a=test_engine_model_command_review.EngineModelReview();a.setUp();self.addCleanup(a.doCleanups)
        b=test_engine_model_command_review.EngineModelReview();b.setUp();self.addCleanup(b.doCleanups);e=b.engine;e.driver=NetmikoDriver()
        incoming=[dict(id='wlc-import',name='WLC import',role='WLC',host='192.0.2.71',enabled=True),dict(id='mm-import',name='MM import',role='MM',host='192.0.2.72',enabled=True),dict(id='telnet-import',name='Telnet import',role='BB',host='192.0.2.73',protocol='telnet',enabled=True)]
        cfg=a.engine.cfg.get();cfg['devices']=incoming;a.engine.cfg.save(cfg)
        cfg=e.cfg.get();cfg['devices']=[dict(id='old-telnet',name='Old Telnet',role='BB',host='192.0.2.74',protocol='telnet',enabled=True)];e.cfg.save(cfg)
        old=e.cfg.get()['devices'][0];e.creds.set('shared',Credential('local-synthetic','local-only-secret'),False);account=e.creds.review_shared();history=e.store._db.total_changes
        app=App(e,Path('web'));server=serve(app,'127.0.0.1',0);Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown);port=server.server_port
        def request(path,body,status):
            c=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
            try:
                c.request('POST',path,json.dumps(body),{'X-NC-Token':app.token,'Content-Type':'application/json','Origin':f'http://127.0.0.1:{port}'})
                r=c.getresponse();raw=r.read();self.assertEqual(r.status,status,raw);self.assertNotIn(b'local-only-secret',raw);return json.loads(raw)
            finally:c.close()
        def portable(action,status=200,**kw):return request('/api/portable-config',dict(action=action,**kw),status)
        def driver(action,id,status=200,**kw):return request('/api/driver-review',dict(action=action,device_id=id,window='a'*32,**kw),status)
        def row(id):return next(r for r in e.cfg.get()['devices'] if r['id']==id)
        calls=[];commands=[];connections=[];version={'192.0.2.71':'7240XM','192.0.2.72':'MM-VA'};real_aruba=_aruba_class()
        def factory(**kw):
            host=kw['host'];calls.append(host);self.assertEqual(kw['device_type'],'aruba_os');self.assertTrue(kw['ssh_strict']);self.assertFalse(kw['auto_connect']);self.assertEqual(kw['username'],'local-synthetic');self.assertNotIn('secret',kw)
            conn=Mock();conn.host=host;tr=conn.remote_conn.get_transport.return_value;tr.is_active.return_value=tr.is_authenticated.return_value=True;tr.getpeername.return_value=(host,kw['port']);conn.check_enable_mode.return_value=False;conn.secret='';conn._try_session_preparation.side_effect=lambda:real_aruba.session_preparation(conn);connections.append(conn);return conn
        def output(session,command,timeout):
            host=session.conn.host;commands.append((host,command));self.assertEqual(command,'show version');return f'Aruba Operating System Software.\nArubaOS (MODEL: {version[host]}), Version 8.10.0.10\nHostname: SYNTHETIC\n'
        raw=PortableSettings(a.engine.cfg).export();text=json.dumps(raw)
        with patch('nc.secure.dpapi_available',return_value=True),patch('nc.secure.protect_text',return_value='dpapi1:synthetic'),patch('nc.collector._aruba_class',return_value=factory),patch('netmiko.ConnectHandler') as non_controller,patch.object(NetmikoSession,'run',autospec=True,side_effect=output),patch('nc.device_account_transport._known_key',return_value=True):
            p=portable('preview',text=text);portable('apply',receipt=p['receipt'],revision=p['revision'],choices=[])
            self.assertEqual(calls,[]);non_controller.assert_not_called();self.assertEqual(row('old-telnet'),old)
            for id in ('wlc-import','mm-import','telnet-import'):
                self.assertFalse(row(id)['enabled']);self.assertTrue(row(id)['driver_review_required']);request('/api/config',dict(action='device_enabled',row=row(id),enabled=True),400)
            # Explicit selected current SSH controller verifies one role, not the roster.
            for id,host in (('wlc-import','192.0.2.71'),('mm-import','192.0.2.72')):
                info=driver('status',id);self.assertEqual(info['pending_choice'],{'platform':'aos8','device_type':'aruba_os'})
                before=len(calls);ready=driver('test',id,platform='aos8',device_type='aruba_os');self.assertEqual(ready['status'],'ready');self.assertEqual(calls[before:],[host]);self.assertEqual(ready['identity']['model_name'],version[host])
                self.assertFalse(row(id)['enabled']);self.assertTrue(row(id)['driver_review_required'])
                saved=driver('save',id,platform='aos8',device_type='aruba_os',receipt=ready['receipt']);self.assertEqual(saved['status'],'saved');self.assertEqual(calls[before:],[host]);self.assertFalse(row(id)['enabled']);self.assertFalse(row(id).get('driver_review_required'));self.assertNotIn(id,e.cfg.get()['portable_pending_devices']);self.assertEqual(row(id)['platform'],'');self.assertEqual(row(id)['device_type'],'aruba_os')
                driver('save',id,status=409,platform='aos8',device_type='aruba_os',receipt=ready['receipt'])
                request('/api/config',dict(action='device_enabled',row=row(id),enabled=True),200);self.assertTrue(row(id)['enabled']);self.assertEqual(calls[before:],[host])
            self.assertEqual(commands,[('192.0.2.71','show version'),('192.0.2.72','show version')]);self.assertEqual(len(connections),2)
            for c in connections:c.enable.assert_not_called();c.disconnect.assert_called_once()
            before=len(calls);reply=driver('test','telnet-import',status=409,platform='comware',device_type='hp_comware_telnet');self.assertEqual(reply['status'],'unsupported_transport');self.assertNotIn('receipt',reply);self.assertFalse(row('telnet-import')['enabled']);self.assertTrue(row('telnet-import')['driver_review_required']);self.assertEqual(len(calls),before);non_controller.assert_not_called();self.assertEqual(row('old-telnet'),old)
            p=portable('preview',text=text);portable('apply',receipt=p['receipt'],revision=p['revision'],choices=[{'section':'devices','id':id,'choice':'file'} for id in ('wlc-import','mm-import')]);self.assertTrue(row('wlc-import')['enabled']);self.assertTrue(row('mm-import')['enabled']);self.assertFalse(row('wlc-import').get('driver_review_required'));self.assertFalse(row('mm-import').get('driver_review_required'));self.assertEqual(len(calls),before)
        self.assertEqual(e.creds.review_shared(),account);self.assertEqual(e.store._db.total_changes,history);self.assertEqual(row('old-telnet'),old)
