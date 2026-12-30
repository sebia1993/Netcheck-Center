"""Actual local HTTP security boundary for portable settings, synthetic PCs."""
import http.client
import json
from pathlib import Path
from threading import Thread
from unittest import TestCase
from unittest.mock import patch
from tests import test_engine_model_command_review
from nc.server import App,serve
from nc.credentials import Credential
from nc.portable_config import PortableSettings

class PortableHttpProof(TestCase):
    def test_token_nested_unknown_conflict_and_one_shot_preview(self):
        a=test_engine_model_command_review.EngineModelReview();a.setUp();self.addCleanup(a.doCleanups)
        b=test_engine_model_command_review.EngineModelReview();b.setUp();self.addCleanup(b.doCleanups)
        from nc.config import ConfigStore
        ca=a.engine.cfg.get();ca['devices']=[dict(id='source-row',name='Source',role='BB',host='192.0.2.90',enabled=True)];a.engine.cfg.save(ca)
        cb=b.engine.cfg.get();cb['devices']=[dict(id='local-row',name='Local',role='BB',host='192.0.2.91',enabled=False)];b.engine.cfg.save(cb)
        b.engine.creds.set('shared',Credential('locally-protected-user','locally-protected-password'),False)
        original=b.engine.cfg.path.read_bytes();account=b.engine.creds.review_shared();history=b.engine.store._db.total_changes
        app=App(b.engine,Path('.'));server=serve(app,'127.0.0.1',0);Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        def call(action,status,token=app.token,**kwargs):
            conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=4)
            try:
                conn.request('POST','/api/portable-config',json.dumps({'action':action,**kwargs}),{'X-NC-Token':token,'Content-Type':'application/json'})
                response=conn.getresponse();raw=response.read();self.assertEqual(response.status,status,raw)
                for sentinel in (b'locally-protected-user',b'locally-protected-password',b'unknown-token-value',b'foreign-secret-value'):
                    self.assertNotIn(sentinel,raw)
                return json.loads(raw)
            finally:conn.close()
        raw=PortableSettings(a.engine.cfg).export()
        call('preview',403,token='unknown-token-value',text=json.dumps(raw))
        for field in ('accountId','account_ref','credential','registration_hold','enable_secret'):
            tampered=json.loads(json.dumps(raw));tampered['sections']['devices'][0][field]='foreign-secret-value'
            call('preview',400,text=json.dumps(tampered))
        duplicate=json.dumps(raw).replace('"version": 1,','"version": 1, "version": 1,',1)
        call('preview',400,text=duplicate);self.assertEqual(b.engine.cfg.path.read_bytes(),original)
        conflict=json.loads(json.dumps(raw));conflict['sections']['devices'][0]['host']='192.0.2.91';call('preview',400,text=json.dumps(conflict))
        call('preview',400,text='{"version":99}')
        p=call('preview',200,text=json.dumps(raw));call('apply',400,receipt='0'*48,revision=p['revision'],choices=[]);self.assertEqual(b.engine.cfg.path.read_bytes(),original)
        p=call('preview',200,text=json.dumps(raw));b.engine.cfg.save(b.engine.cfg.get());same=b.engine.cfg.path.read_bytes();call('apply',400,receipt=p['receipt'],revision=p['revision'],choices=[]);self.assertEqual(b.engine.cfg.path.read_bytes(),same)
        with patch('nc.secure.dpapi_available',return_value=True),patch('nc.secure.protect_text',return_value='dpapi1:synthetic'):
            p=call('preview',200,text=json.dumps(raw));before=b.engine.cfg.path.read_bytes()
            with patch.object(b.engine.cfg,'_replace_config',side_effect=OSError('fixture only')):
                call('apply',409,receipt=p['receipt'],revision=p['revision'],choices=[])
            self.assertEqual(b.engine.cfg.path.read_bytes(),before)
            call('apply',400,receipt=p['receipt'],revision=p['revision'],choices=[])
            p=call('preview',200,text=json.dumps(raw));out=call('apply',200,receipt=p['receipt'],revision=p['revision'],choices=[])
            call('apply',400,receipt=p['receipt'],revision=p['revision'],choices=[])
            self.assertTrue(out['changed']);self.assertEqual(out['config'],b.engine.cfg.get());self.assertEqual(len(b.engine.cfg.get()['devices']),2)
            self.assertTrue(all(not r['enabled'] for r in b.engine.cfg.get()['devices']))
            self.assertEqual(b.engine.creds.review_shared(),account);self.assertEqual(b.engine.store._db.total_changes,history)
            imported=b.engine.cfg.path.read_bytes()
            call('restore',400,revision=out['revision'],confirmed=False)
            call('restore',400,revision=out['revision']-1,confirmed=True)
            self.assertEqual(b.engine.cfg.path.read_bytes(),imported)
            restored=call('restore',200,revision=out['revision'],confirmed=True)
            self.assertEqual(restored['config'],b.engine.cfg.get())
            call('restore',400,revision=out['revision'],confirmed=True)
            self.assertEqual(b.engine.cfg.path.read_bytes(),before);self.assertEqual(b.engine.creds.review_shared(),account)
