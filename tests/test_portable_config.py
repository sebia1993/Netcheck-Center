from pathlib import Path
from tempfile import TemporaryDirectory
import json
from unittest import TestCase
from unittest.mock import patch
from nc.config import ConfigStore, ConfigError
from nc.portable_config import PortableSettings, decode, FORMAT, VERSION

class PortableSettingsTests(TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        # Synthetic local seal only; native Windows DPAPI qualification is separate.
        for mock in (patch('nc.secure.dpapi_available',return_value=True),patch('nc.secure.protect_text',side_effect=lambda _: 'dpapi1:synthetic')):
            mock.start();self.addCleanup(mock.stop)
        self.a=ConfigStore(Path(self.temp.name)/'a.json'); self.b=ConfigStore(Path(self.temp.name)/'b.json')
        cfg=self.a.get();cfg['devices']=[dict(id='bb-test',name='Test switch',role='BB',host='192.0.2.2',enabled=True,credential='PRIVATE-SENTINEL',username='PRIVATE-USERNAME'),dict(id='empty-test',name='Empty row',role='BB',host='',enabled=False)]
        self.a.save(cfg);self.a.register_model('HPE','5945','BB','comware');self.a.save_model_draft(('HPE','5945','BB','comware'),None,None,'Extra CPU','display cpu-usage','once')
        self.pa=PortableSettings(self.a);self.pb=PortableSettings(self.b)
    def test_full_partial_and_nested_rejection(self):
        for options in ({},{'commands':False,'topology':False},{'devices':False,'topology':False,'model_keys':{('HPE','5945','BB','comware')}}):
            text=json.dumps(self.pa.export(**options));self.assertNotIn('PRIVATE-',text);self.assertNotIn('credential',text);self.assertNotIn('username',text);self.assertEqual(decode(text),self.pa.export(**options))
        raw=self.pa.export();raw['sections']['models'][0]['commands'][0]['username']='FORBIDDEN'
        with self.assertRaises(ConfigError) as exc:decode(json.dumps(raw))
        self.assertNotIn('FORBIDDEN',str(exc.exception))
        raw=self.pa.export();raw['version']=999
        with self.assertRaises(ConfigError):decode(json.dumps(raw))
    def test_apply_no_execution_and_restore(self):
        raw=self.pa.export();self.b.save(self.b.get());before=self.b.path.read_bytes();rev=self.pb.compare(raw)['revision'];out=self.pb.apply(raw,rev,[])
        self.assertTrue(out['changed']);self.assertTrue(self.pb.backup_path.exists())
        self.assertEqual(len(self.b.get()['devices']),2);self.assertTrue(all(not r['enabled'] for r in self.b.get()['devices']))
        self.assertEqual(self.b.get()['portable_pending_devices']['bb-test']['enabled'],True)
        self.assertEqual(self.b._model_overrides._entries,());self.assertEqual(self.b._model_registry.modes,())
        self.assertEqual(len(self.b.get()['portable_pending_models']),0);self.assertEqual(len(self.b._model_registry.drafts),1)
        self.assertFalse(self.pb.apply(raw,self.pb.compare(raw)['revision'],[])['changed'])
        self.pb.restore(self.b._review_revision)
        self.assertEqual(self.b.path.read_bytes(),before)
    def test_conflict_and_atomic_save_failure(self):
        raw=self.pa.export();cfg=self.b.get();cfg['devices']=[dict(id='other',name='Existing',role='BB',host='192.0.2.2',enabled=False)];self.b.save(cfg)
        before=self.b.path.read_bytes()
        with self.assertRaises(ConfigError):self.pb.compare(raw)
        self.assertEqual(self.b.path.read_bytes(),before)
        self.b.save({**cfg,'devices':[]});before=self.b.path.read_bytes();rev=self.pb.compare(raw)['revision']
        with patch.object(self.b,'_replace_config',side_effect=OSError('fixture')):
            with self.assertRaises(OSError):self.pb.apply(raw,rev,[])
        self.assertEqual(self.b.path.read_bytes(),before);self.assertEqual(self.b._review_revision,rev)

    def test_cross_pc_topology_pending_driver_and_exact_local_registration(self):
        cfg=self.a.get();cfg['devices'][0]['platform']='aos-s';cfg['devices'][0]['device_type']='hp_procurve';self.a.save(cfg)
        cfg=self.a.get();topo=cfg['topology'];topo['positions']={'seocho':{'bb-test':[0.23,0.77]}};self.a.save(cfg,_topology=True)
        old_cfg=self.b.get();old_cfg['devices']=[dict(id='bb-test',name='Local device',role='BB',host='192.0.2.2',enabled=True,platform='comware')];self.b.save(old_cfg)
        local=self.b.get()['devices'][0];registration=self.b.account_target_revision(local)
        raw=self.pa.export();comp=self.pb.compare(raw)
        self.pb.apply(raw,comp['revision'],[{'section':'devices','id':'bb-test','choice':'file'},{'section':'topology','id':'layout','choice':'file'}])
        final=self.b.get();device=next(r for r in final['devices'] if r['id']=='bb-test')
        self.assertFalse(device['enabled']);self.assertTrue(device['driver_review_required']);self.assertEqual(device['platform'],'comware')
        self.assertEqual(final['portable_pending_devices']['bb-test']['desired']['platform'],'aos-s')
        self.assertEqual(self.b.account_target_revision(device),registration)
        self.assertEqual(final['topology']['positions']['seocho']['bb-test'],[0.23,0.77])
        self.assertFalse(self.pb.apply(raw,self.pb.compare(raw)['revision'],[])['changed'])
        with self.assertRaises(ConfigError):
            raw['sections']['topology']['positions']['dev']={'bb-test':[0.2,0.7]};self.pb.compare(raw)

    def test_free_text_secret_and_nested_account_variants_reject(self):
        for key in ('accountId','account_ref','registration_hold','username','password','enable_secret','token','credential_store_key'):
            raw=self.pa.export();raw['sections']['devices'][0][key]='synthetic-secret-never-echo'
            with self.assertRaises(ConfigError) as exc:decode(json.dumps(raw))
            self.assertNotIn('synthetic-secret-never-echo',str(exc.exception))
        raw=self.pa.export();raw['sections']['devices'][0]['name']='password=synthetic-secret-never-echo'
        with self.assertRaises(ConfigError) as exc:decode(json.dumps(raw))
        self.assertNotIn('synthetic-secret-never-echo',str(exc.exception))

    def test_metric_rule_is_canonical_unapproved_revision_only(self):
        from nc.model_command_policy import extra_command_item
        key=('HPE','5945','BB','comware');draft=self.a._model_registry.drafts[0]
        rule={'label':'CPU','unit':'%','direction':'gte','warning':'50','critical':'70'}
        self.a.save_model_draft(key,draft[1],draft[-1],draft[2],draft[3],draft[4],criteria=rule)
        raw=self.pa.export(devices=False,topology=False);self.assertEqual(raw['sections']['models'][0]['commands'][0]['criteria'],rule)
        self.pb.apply(raw,self.pb.compare(raw)['revision'],[])
        imported=self.b._model_registry.drafts[0];item=extra_command_item(imported[1],imported[-1],imported[4])
        self.assertEqual(self.b._cfg['model_metric_rules'][item],rule);self.assertEqual(self.b._model_overrides._entries,())
        self.assertFalse(self.pb.apply(raw,self.pb.compare(raw)['revision'],[])['changed'])
        raw['sections']['models'][0]['commands'][0]['criteria']['accountId']='never-echo'
        with self.assertRaises(ConfigError):decode(json.dumps(raw))

    def test_durable_restart_restore_exact_local_state_and_stale_refusal(self):
        import base64
        # Synthetic reversible seal exercises serialization/receipt binding only.
        def seal(text):return 'dpapi1:'+base64.b64encode(text.encode()).decode()
        def unseal(text):return base64.b64decode(text[7:]).decode(),False
        with patch('nc.secure.protect_text',side_effect=seal),patch('nc.secure.unprotect_text',side_effect=unseal):
            original=self.b.get();raw=self.pa.export();self.pb.apply(raw,self.pb.compare(raw)['revision'],[])
            restart=ConfigStore(self.b.path);portable=PortableSettings(restart)
            current=restart.get();self.assertEqual(len(current['devices']),2)
            portable.restore(restart._review_revision);self.assertEqual(restart.get(),original)
            with self.assertRaises(ConfigError):portable.restore(restart._review_revision)
            portable.apply(raw,portable.compare(raw)['revision'],[])
            restart=ConfigStore(self.b.path);restart.save({**restart.get(),'site_name':'changed after import'})
            with self.assertRaises(ConfigError):PortableSettings(restart).restore(restart._review_revision)

    def test_prior_restore_point_is_preserved_on_later_apply_failure(self):
        raw=self.pa.export();self.pb.apply(raw,self.pb.compare(raw)['revision'],[])
        original=self.pb.backup_path.read_bytes();cfg=self.a.get();cfg['devices'][0]['name']='changed';self.a.save(cfg);different=self.pa.export()
        comp=self.pb.compare(different);before=self.b.path.read_bytes()
        with patch.object(self.b,'_replace_config',side_effect=OSError('fixture')):
            with self.assertRaises(OSError):self.pb.apply(different,comp['revision'],[{'section':'devices','id':'bb-test','choice':'file'}])
        self.assertEqual(self.pb.backup_path.read_bytes(),original);self.assertEqual(self.b.path.read_bytes(),before)

    def test_pending_proposal_consumption_requires_exact_local_result_and_order(self):
        from nc.portable_config import consume_pending_model_command,command_order
        key=('HPE','5945','BB','comware');cfg={'portable_pending_models':[{'key':list(key),'commands':[{'id':'cpu','command':'display cpu-usage','mode':'required','criteria':None,'order':0}]}],'model_command_order':[{'key':list(key),'items':['cpu','memory']}]}
        for args in ((key,'cpu','display cpu-usage','unused',None),(key,'cpu','display cpu-usage summary','required',None),(key,'cpu','display cpu-usage','required',{'label':'different'})):
            self.assertEqual(consume_pending_model_command(cfg,*args),cfg)
        self.assertEqual(consume_pending_model_command(cfg,key,'cpu','display cpu-usage','required')['portable_pending_models'],[])
        self.assertEqual(command_order(cfg,key),('cpu','memory'));self.assertEqual(len(cfg['portable_pending_models']),1)

    def test_pending_device_consumed_only_after_exact_current_local_target_driver_and_account(self):
        from nc.portable_config import consume_pending_device
        raw=self.pa.export();self.pb.apply(raw,self.pb.compare(raw)['revision'],[])
        cfg=self.b.get();device=next(r for r in cfg['devices'] if r['id']=='bb-test');target=(device['host'],device['port'],device['protocol'],device['role']);driver=(device['platform'],device['device_type'])
        self.assertEqual(consume_pending_device(cfg,device,verified_target=target,verified_driver=driver,account_verified=False),cfg)
        self.assertEqual(consume_pending_device(cfg,device,verified_target=('192.0.2.99',*target[1:]),verified_driver=driver,account_verified=True),cfg)
        self.assertEqual(consume_pending_device(cfg,device,verified_target=target,verified_driver=('aos-s','wrong'),account_verified=True),cfg)
        done=consume_pending_device(cfg,device,verified_target=target,verified_driver=driver,account_verified=True)
        self.assertNotIn('bb-test',done['portable_pending_devices']);self.assertFalse(done['devices'][0]['enabled']);self.assertNotIn('driver_review_required',done['devices'][0])
        # Simulate the existing trusted review path committing this private state.
        self.b._replace_config(done,self.b._device_registrations);self.b._cfg=done;self.b._review_revision+=1
        comp=self.pb.compare(raw);self.pb.apply(raw,comp['revision'],[{'section':'devices','id':'bb-test','choice':'file'}])
        self.assertNotIn('bb-test',self.b.get()['portable_pending_devices']);self.assertFalse(self.b.get()['devices'][0]['enabled'])

    def test_each_model_command_difference_independently_defaults_local(self):
        key=('HPE','5945','BB','comware');draft=self.a._model_registry.drafts[0]
        self.a.save_model_draft(key,None,None,'extra fans','display fan','required')
        raw=self.pa.export(devices=False,topology=False);self.pb.apply(raw,self.pb.compare(raw)['revision'],[])
        # Sender modifies both; local user chooses only one draft change.
        self.a.save_model_draft(key,draft[1],draft[-1],draft[2],'display cpu-usage summary','once')
        fan=next(r for r in self.a._model_registry.drafts if r[1]!=draft[1]);self.a.save_model_draft(key,fan[1],fan[-1],fan[2],'display fan verbose','required')
        raw=self.pa.export(devices=False,topology=False);preview=self.pb.compare(raw)
        changed=[r for r in preview['differences'] if r['section']=='commands' and r['status']=='changed'];self.assertEqual(len(changed),2);self.assertTrue(all(r['default']=='local' for r in changed))
        self.pb.apply(raw,preview['revision'],[{'section':'commands','id':[*key,draft[1]],'choice':'file'}]);by_id={r[1]:r for r in self.b._model_registry.drafts}
        self.assertEqual(by_id[draft[1]][3],'display cpu-usage summary');self.assertEqual(by_id[fan[1]][3],'display fan')
        self.assertFalse(self.b._model_overrides._entries)

    def test_known_current_account_literal_in_free_text_never_returned(self):
        from nc.portable_config import reject_known_account_values
        from nc.credentials import Credential
        account=Credential('fixture-admin','synthetic-credential-password','synthetic-enable-secret')
        for value in ('Switch fixture-admin', 'Switch synthetic-credential-password', 'Switch synthetic-enable-secret'):
            with self.assertRaises(ConfigError) as exc:reject_known_account_values({'name':value},account)
            self.assertNotIn(value,str(exc.exception))
        reject_known_account_values({'name':'fixture-administration switch'},account)
    def test_explicit_verified_default_driver_alias_repeat_does_not_rearm(self):
        raw=self.pa.export();self.assertEqual(raw['sections']['devices'][0]['device_type'],'')
        self.pb.apply(raw,self.pb.compare(raw)['revision'],[])
        self.b.commit_driver_review('bb-test',{'platform':'comware','device_type':'hp_comware'},expected_revision=self.b._review_revision,exception_reentry=False)
        before=self.b.get();row=next(r for r in before['devices'] if r['id']=='bb-test');self.assertFalse(row['enabled']);self.assertFalse(row.get('driver_review_required'));self.assertNotIn('bb-test',before['portable_pending_devices'])
        self.pb.apply(raw,self.pb.compare(raw)['revision'],[{'section':'devices','id':'bb-test','choice':'file'}])
        after=self.b.get();row=next(r for r in after['devices'] if r['id']=='bb-test');self.assertFalse(row['enabled']);self.assertFalse(row.get('driver_review_required'));self.assertNotIn('bb-test',after['portable_pending_devices']);self.assertEqual(row['device_type'],'hp_comware')

    def test_exact_local_mode_save_consumes_only_mode_not_override(self):
        key=('HPE','5945-4SLOT','BB','comware');self.a.register_model(*key);self.a.save_model_execution_mode(key,'cpu','once')
        raw=self.pa.export(devices=False,topology=False,model_keys={key});self.pb.apply(raw,self.pb.compare(raw)['revision'],[])
        self.assertFalse(self.b._model_registry.modes);pending=self.b.get()['portable_pending_models'][0]['commands'][0];self.assertEqual(pending['kind'],'mode')
        self.b.save_model_execution_mode(key,'cpu','unused');self.assertTrue(self.b.get()['portable_pending_models'])
        self.b.save_model_execution_mode(key,'cpu','once');self.assertFalse(self.b.get()['portable_pending_models'])
        # Classification confirmation alone cannot consume a deferred command.
        changed=self.pa.export(devices=False,topology=False,model_keys={key});row=next(r for r in changed['sections']['models'][0]['commands'] if r['id']=='cpu');row.update(kind='override',command='display cpu-usage')
        choice={'section':'commands','id':[*key,'cpu'],'choice':'file'}
        self.pb.apply(changed,self.pb.compare(changed)['revision'],[choice]);self.assertEqual(self.b.get()['portable_pending_models'][0]['commands'][0]['kind'],'override')
        self.b.save_model_execution_mode(key,'cpu','once');self.assertTrue(self.b.get()['portable_pending_models']);self.assertFalse(self.b._model_overrides._entries)
    def test_invalid_draft_id_duplicate_order_and_stale_selected_model_reject(self):
        with self.assertRaises(ConfigError):self.pa.export(devices=False,topology=False,model_keys={('HPE','UNKNOWN','BB','comware')})
        raw=self.pa.export();commands=raw['sections']['models'][0]['commands'];commands[0]['id']='invalid-id'
        with self.assertRaises(ConfigError):self.pb.compare(raw)
        raw=self.pa.export();commands=raw['sections']['models'][0]['commands'];other={**commands[0],'id':'a'*32};commands.append(other)
        with self.assertRaises(ConfigError):self.pb.compare(raw)
