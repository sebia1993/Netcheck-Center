"""Actual loopback route: prepare, single fake trial, explicit commit/cancel."""
import http.client
import json
from pathlib import Path
from threading import Thread
import unittest

from nc.server import App, serve
from nc.model_command_trial import TrialObservation
from tests import test_engine_model_command_review

PATH='/api/model-command'

class ModelCommandHttp(unittest.TestCase):
    def setUp(self):
        case=test_engine_model_command_review.EngineModelReview()
        self.addCleanup(case.doCleanups);case.setUp()
        self.engine=case.engine;self.roster=case.roster
        self.app=App(self.engine,Path('.'))
        self.calls=[]
        def synthetic(proof,device,account,command,ssh):
            self.calls.append((proof.device_id,device['id'],command))
            return TrialObservation(proof,command,'1 min ave: 0 percent\nnever-return-raw',True,'success')
        self.app.switch_inspector=synthetic
        self.server=serve(self.app,'127.0.0.1',0)
        self.addCleanup(self.server.server_close)
        Thread(target=self.server.serve_forever,kwargs={'poll_interval':.02},daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.port=self.server.server_port
        self.base=dict(window='a'*32,device_id='a',item='cpu',command='show cpu')

    def post(self,body,headers=None):
        h={'Origin':f'http://127.0.0.1:{self.port}','X-NC-Token':self.app.token,'Content-Type':'application/json'}
        h.update(headers or {})
        with_http=http.client.HTTPConnection('127.0.0.1',self.port,timeout=4)
        try:
            with_http.request('POST',PATH,json.dumps(body),h)
            reply=with_http.getresponse();self.assertEqual(reply.getheader('Cache-Control'),'no-store')
            return reply.status,json.loads(reply.read())
        finally:with_http.close()

    def test_conflict_review_resolves_only_fresh_exact_observed_device(self):
        import time
        from nc.model_command_policy import ModelKey,VerifiedModel
        cfg=self.engine.cfg
        old=self.roster[0]
        cfg.register_model("ARUBA","JL075A","BB","aos-s",device_id="a")
        proof=old
        self.assertFalse(cfg.remember_model(proof))
        _,revision=self.engine.creds.review_shared()
        self.engine._reviewed_models["a"]=(proof,revision,time.monotonic())
        base={"window":"a"*32}
        status,visible=self.post(dict(base,action="status"))
        self.assertEqual(status,200)
        row=next(d for m in visible["catalog"]["models"] for d in m["devices"] if d["id"]=="a")
        self.assertEqual(row["state"],"conflict")
        self.assertEqual(row["observed_model"],proof.key.model)
        marker=row["conflict_review"]
        self.assertTrue(marker)
        action=dict(base,action="resolve_model_conflict",device_id="a",presented_scope=marker)
        self.assertEqual(self.post(dict(action,device_id="b"))[0],409)
        self.assertEqual(self.post(dict(action,window="b"*32))[0],409)
        self.assertEqual(self.post(action)[0],200)
        self.assertEqual(self.post(action)[0],409)
        self.assertTrue(cfg.model_catalog_compatible(proof))
        self.assertEqual(self.calls,[])

    def test_nonresource_compiled_command_requires_parseable_trial(self):
        body=dict(self.base,action="prepare",item="vrrp",command="show vrrp")
        status,prepared=self.post(body)
        self.assertEqual(status,200)
        grant=dict(body,receipt=prepared["receipt"],action="trial")
        # The ordinary fixture's CPU response is invalid VRRP evidence.
        status,result=self.post(grant)
        self.assertEqual(status,422)
        self.assertFalse(result["metric"]["parsed"])
        self.assertEqual(self.post(dict(grant,action="commit"))[0],409)

    def test_separate_prepare_trial_and_commit_same_peers(self):
        body=dict(self.base,action='prepare')
        self.assertEqual(self.app.handle_post(PATH,body)[0],404)
        self.assertEqual(self.post(body,{'Origin':'https://example.invalid'})[0],403)
        self.assertEqual(self.post(dict(body,raw='fake'))[0],400)
        status,prepared=self.post(body)
        self.assertEqual(status,200);self.assertEqual(prepared['device_ids'],['a','b']);self.assertEqual(self.calls,[])
        grant=dict(self.base,receipt=prepared['receipt'])
        self.assertEqual(self.post(dict(grant,action='commit'))[0],409)
        status,prepared=self.post(body);self.assertEqual(status,200)
        grant['receipt']=prepared['receipt']
        self.assertEqual(self.post(dict(grant,action='trial',window='b'*32))[0],409)
        self.assertEqual(self.post(dict(grant,action='trial',device_id='b'))[0],409)
        status,result=self.post(dict(grant,action='trial'))
        self.assertEqual(status,200);self.assertEqual(result['metric']['value'],0)
        self.assertNotIn('never-return-raw',str(result));self.assertEqual(len(self.calls),1)
        self.assertIsNone(self.engine.cfg.model_command_for(self.roster[0],'cpu'))
        self.assertEqual(self.post(dict(grant,action='trial'))[0],409)
        self.assertEqual(self.post(dict(grant,action='commit'))[0],200)
        self.assertEqual(self.engine.cfg.model_command_for(self.roster[1],'cpu'),'show cpu')
        self.assertIsNone(self.engine.cfg.model_command_for(self.roster[2],'cpu'))
        self.assertEqual(self.post(dict(grant,action='commit'))[0],409)

    def test_cancel_and_unavailable_never_issue_wire(self):
        status,prepared=self.post(dict(self.base,action='prepare'));self.assertEqual(status,200)
        self.assertEqual(self.post(dict(action='cancel',window='b'*32,receipt=prepared['receipt']))[0],409)
        self.assertEqual(self.post(dict(action='cancel',window='a'*32,receipt=prepared['receipt']))[0],200)
        self.assertEqual(self.post(dict(self.base,action='trial',receipt=prepared['receipt']))[0],409)
        self.app.switch_inspector=None
        self.assertEqual(self.post(dict(self.base,action='prepare'))[0],409)
        self.assertEqual(self.calls,[])

    def test_default_restore_requires_exact_preview_and_confirm_no_wire(self):
        status,prepared=self.post(dict(self.base,action='prepare'));self.assertEqual(status,200)
        grant=dict(self.base,receipt=prepared['receipt'])
        self.assertEqual(self.post(dict(grant,action='trial'))[0],200)
        self.assertEqual(self.post(dict(grant,action='commit'))[0],200)
        request={k:v for k,v in self.base.items() if k!='command'}
        self.app.switch_inspector=None # restoring defaults performs no SSH
        self.assertEqual(self.post(dict(request,action='restore_confirm',receipt='0'*48))[0],409)
        status,ready=self.post(dict(request,action='restore_prepare'))
        self.assertEqual(status,200);self.assertEqual(ready['device_ids'],['a','b'])
        self.assertEqual(self.engine.cfg.model_command_for(self.roster[1],'cpu'),'show cpu')
        confirm=dict(request,action='restore_confirm',receipt=ready['receipt'])
        self.assertEqual(self.post(dict(confirm,window='b'*32))[0],409)
        self.assertEqual(self.post(dict(confirm,device_id='b'))[0],409)
        self.assertEqual(self.post(confirm)[0],200)
        self.assertIsNone(self.engine.cfg.model_command_for(self.roster[0],'cpu'))
        self.assertIsNone(self.engine.cfg.model_command_for(self.roster[1],'cpu'))
        self.assertEqual(self.post(confirm)[0],409)
        self.assertEqual(len(self.calls),1)

    def test_default_restore_cancel_and_config_drift(self):
        status,prepared=self.post(dict(self.base,action='prepare'));self.assertEqual(status,200)
        grant=dict(self.base,receipt=prepared['receipt'])
        self.assertEqual(self.post(dict(grant,action='trial'))[0],200)
        self.assertEqual(self.post(dict(grant,action='commit'))[0],200)
        request={k:v for k,v in self.base.items() if k!='command'}
        status,ready=self.post(dict(request,action='restore_prepare'));self.assertEqual(status,200)
        cancel=dict(action='restore_cancel',window=request['window'],receipt=ready['receipt'])
        self.assertEqual(self.post(cancel)[0],200)
        self.assertEqual(self.post(dict(request,action='restore_confirm',receipt=ready['receipt']))[0],409)
        status,ready=self.post(dict(request,action='restore_prepare'));self.assertEqual(status,200)
        self.engine.cfg.save(self.engine.cfg.get())
        self.assertEqual(self.post(dict(request,action='restore_confirm',receipt=ready['receipt']))[0],409)
        self.assertEqual(self.engine.cfg.model_command_for(self.roster[0],'cpu'),'show cpu')
        self.assertEqual(len(self.calls),1)

    def test_status_only_verified_model_groups_and_current_defaults(self):
        status,result=self.post(dict(action='status',window='a'*32))
        self.assertEqual(status,200)
        self.assertEqual(result['status'],'ready')
        groups={g['model']:g for g in result['groups']}
        self.assertEqual(set(groups),{'JL074A','JL075A'})
        self.assertEqual([d['id'] for d in groups['JL074A']['devices']],['a','b'])
        self.assertEqual(groups['JL074A']['items'][0]['item'],'cpu')
        self.assertEqual(groups['JL074A']['items'][0]['default'],'show cpu')
        self.assertEqual(self.calls,[])
        self.assertNotIn('registration',str(result))
        self.assertNotIn('only-test',str(result))

    def test_presented_scope_rejects_changed_peer_firmware_before_trial(self):
        from dataclasses import replace
        status,result=self.post(dict(action='status',window=self.base['window']))
        self.assertEqual(status,200)
        group=next(g for g in result['groups'] if g['model']=='JL074A')
        original=self.engine._reviewed_models['b']
        self.engine._reviewed_models['b']=(replace(original[0],firmware='16.12'),*original[1:])
        request=dict(self.base,action='prepare',presented_scope=group['presented_scope'])
        self.assertEqual(self.post(request),(409,{'status':'stale'}))
        self.assertEqual(self.calls,[])
        self.assertIsNone(self.engine.cfg.model_command_for(self.roster[0],'cpu'))
        _,result=self.post(dict(action='status',window=self.base['window']))
        updated=next(g for g in result['groups'] if g['model']=='JL074A')
        self.assertEqual([d['firmware'] for d in updated['devices']],['16.11','16.12'])
        self.assertNotEqual(updated['presented_scope'],group['presented_scope'])
        request['presented_scope']=updated['presented_scope']
        status,preview=self.post(request)
        self.assertEqual(status,200)
        self.assertEqual(preview['device_ids'],['a','b'])
        self.assertEqual(self.calls,[])
        self.assertEqual(self.post(dict(request,window='b'*32))[0],409)

    def test_held_trial_rejects_parallel_replays_and_late_account_revision(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from nc.credentials import Credential

        entered, release = Event(), Event()
        def held(proof, device, account, command, _ssh):
            self.calls.append((proof.device_id, device["id"], command))
            entered.set()
            if not release.wait(3):
                raise TimeoutError("synthetic barrier")
            return TrialObservation(proof, command, "1 min ave: 0 percent", True, "success")

        self.app.switch_inspector=held
        before=self.engine.cfg.path.read_bytes()
        request=dict(self.base,action="prepare")
        status,prepared=self.post(request)
        self.assertEqual(status,200)
        grant=dict(self.base,receipt=prepared["receipt"])
        other="b"*32
        cancel=dict(action="cancel",window=other,receipt=grant["receipt"])
        self.assertEqual(self.post(cancel),(409,{"status":"stale"}))
        self.assertEqual(self.post(dict(grant,action="trial",window=other))[0],409)
        self.assertEqual(self.calls,[])

        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(self.post,dict(grant,action="trial"))
            try:
                self.assertTrue(entered.wait(2))
                self.assertEqual(self.post(request,{"X-NC-Token":"readonly-client"})[0],403)
                self.assertEqual(self.post(dict(request,window=other)),(409,{"status":"busy"}))
                self.assertEqual(self.post(dict(grant,action="trial")),(409,{"status":"busy"}))
                self.assertEqual(self.post(cancel),(409,{"status":"busy"}))
                self.assertEqual(self.post(dict(grant,action="commit")),(409,{"status":"busy"}))
                self.engine.creds.set("shared",Credential("fixture-rotated","synthetic-only"),False)
            finally:
                release.set()
            self.assertEqual(future.result(timeout=4),(409,{"status":"stale"}))

        self.assertEqual(self.post(dict(grant,action="commit")),(409,{"status":"stale"}))
        self.assertEqual(self.post(dict(grant,action="trial")),(409,{"status":"stale"}))
        self.assertEqual(self.calls,[("a","a","show cpu")])
        self.assertEqual(self.engine.cfg.path.read_bytes(),before)

    def test_persisted_drafts_have_no_http_transport_authority(self):
        register={"action":"register_model","window":"a"*32,"manufacturer":"Aruba",
                  "model":"Standalone","role":"BB","platform":"aos-s","device_id":None}
        self.assertEqual(self.post(register,{"Origin":"https://example.invalid"})[0],403)
        self.assertEqual(self.post(register)[0],200)
        draft={"action":"draft_save","window":"a"*32,
               "model_key":["ARUBA","STANDALONE","BB","aos-s"],"draft_id":None,"revision":None,
               "title":"버전","command":"show version","mode":"once"}
        self.assertEqual(self.post(dict(draft,command="show version | include x"))[0],409)
        self.assertEqual(self.post(dict(draft,approved=True))[0],400)
        self.assertEqual(self.post(draft,{"X-NC-Token":"readonly-client"})[0],403)
        status,result=self.post(draft);self.assertEqual(status,200)
        saved=result["draft"];self.assertFalse(saved["applied"])
        self.assertEqual(self.post(dict(draft,draft_id=saved["id"],revision=0))[0],400)
        self.assertEqual(self.post(dict(draft,draft_id=saved["id"],revision=2))[0],409)
        self.assertEqual(self.post(dict(self.base,action="prepare",command="show version"))[0],409)
        self.assertEqual(self.calls,[])
        status,result=self.post({"action":"status","window":"a"*32});self.assertEqual(status,200)
        catalog=result["catalog"]["models"]
        self.assertEqual(next(x for x in catalog if x["model"]=="STANDALONE")["drafts"],[{**saved,"previous_applied":False,"supported":False}])
