from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from nc.config import ConfigStore
from nc.model_command_policy import ModelKey,VerifiedModel

class CatalogTests(TestCase):
    def setUp(self):
        self.path=Path(self.enterContext(TemporaryDirectory()))/"config.json"
        self.cfg=ConfigStore(self.path)
        self.cfg.save({"devices":[{"id":id_,"host":f"192.0.2.{i}","role":"WLC"} for i,id_ in enumerate("abcd",1)]})
    def proof(self,id_,model="7240XM",firmware="8.10"):
        d=next(d for d in self.cfg.get()["devices"] if d["id"]==id_)
        return VerifiedModel(id_,self.cfg.account_target_revision(d),ModelKey("WLC","aos8",model),firmware)
    def manual(self,model,device_id=None):
        return self.cfg.register_model("  aruba ",model,"WLC","aos8",device_id=device_id)
    def test_two_exact_observations_merge_and_different_model_stays_separate(self):
        a,b,c=self.proof("a"),self.proof("b",firmware="8.11"),self.proof("c","7210")
        for p in (a,b,c): self.assertTrue(self.cfg.remember_model(p))
        self.assertTrue(self.manual(" 7240xm "))
        self.assertTrue(self.manual("7220","d"))
        saved=ConfigStore(self.path)
        models={r["model"]:r for r in saved.model_catalog({})["models"]}
        self.assertEqual(set(models),{"7240XM","7210","7220"})
        self.assertEqual([d["id"] for d in models["7240XM"]["devices"]],["a","b"])
        self.assertEqual([d["state"] for d in models["7240XM"]["devices"]],["pending","pending"])
        self.assertEqual(models["7220"]["devices"][0]["state"],"manual")
        self.assertEqual(next(d["state"] for r in saved.model_catalog({"a":a})["models"] for d in r["devices"] if d["id"]=="a"),"verified")
        self.assertNotIn("_model_registry",saved.get())
    def test_manual_not_authority_and_conflict_does_not_move_link(self):
        self.assertTrue(self.manual("7240XM","a"))
        p=self.proof("a","7210")
        self.assertFalse(self.cfg.remember_model(p))
        self.assertFalse(self.cfg.model_catalog_compatible(p))
        models={r["model"]:r for r in self.cfg.model_catalog({"a":p})["models"]}
        self.assertEqual(models["7240XM"]["devices"][0]["state"],"conflict")
        self.assertIsNone(self.cfg.model_command_for(p,"cpu"))
        # A later observation of the former identity cannot silently erase
        # the unresolved mismatch.
        prior=self.proof("a","7240XM")
        self.assertFalse(self.cfg.remember_model(prior))
        self.assertFalse(self.cfg.model_catalog_compatible(prior))
        self.assertTrue(self.cfg.model_catalog_conflict(prior))
        _,revision=self.cfg.review_snapshot()
        self.assertFalse(self.cfg.confirm_model_catalog_conflict(p,expected_revision=revision))
        self.assertTrue(self.cfg.confirm_model_catalog_conflict(prior,expected_revision=revision))
        self.assertTrue(self.cfg.model_catalog_compatible(prior))
    def test_manual_standalone_atomic_write_and_public_injection(self):
        self.assertTrue(self.manual("model x"))
        self.assertTrue(self.manual("MODEL  X"))
        with patch.object(self.cfg,"_replace_config",side_effect=OSError("fixture")):
            with self.assertRaises(OSError):self.manual("other")
        cfg=self.cfg.get();cfg["_model_registry"]={"version":1,"models":[],"links":[]}
        self.cfg.save(cfg)
        self.assertEqual([x["model"] for x in ConfigStore(self.path).model_catalog({})["models"]],["MODEL X"])
    def test_changed_target_requires_new_verification(self):
        p=self.proof("a");self.assertTrue(self.cfg.remember_model(p))
        cfg=self.cfg.get();cfg["devices"][0]["host"]="192.0.2.99";self.cfg.save(cfg)
        self.assertFalse(self.cfg.remember_model(p))
        self.assertEqual(ConfigStore(self.path).model_catalog({})["models"][0]["devices"],[])

    def test_standalone_command_draft_is_versioned_persistent_and_never_authorizes(self):
        self.manual("standalone")
        key=("ARUBA","STANDALONE","WLC","aos8")
        draft=self.cfg.save_model_draft(key,None,None,"버전","show version","once")
        self.assertEqual(draft["revision"],1)
        self.assertEqual(draft["mode"],"once")
        self.assertFalse(draft["applied"])
        restarted=ConfigStore(self.path)
        self.assertEqual(restarted.model_catalog({})["models"][0]["drafts"],[{**draft,"previous_applied":False,"supported":False}])
        with self.assertRaises(ValueError):
            restarted.save_model_draft(key,None,None,"버전","show cpu","required")
        with self.assertRaises(ValueError):
            restarted.save_model_draft(key,None,None,"다른 이름","SHOW   VERSION","required")
        with self.assertRaises(ValueError):
            restarted.save_model_draft(key,draft["id"],0,"버전","show cpu","unused")
        newer=restarted.save_model_draft(key,draft["id"],1,"버전 변경","show cpu","unused")
        self.assertEqual(newer["revision"],2)
        with self.assertRaises(ValueError):restarted.delete_model_draft(key,draft["id"],1)
        self.assertTrue(restarted.delete_model_draft(key,draft["id"],2))
        self.assertEqual(ConfigStore(self.path).model_catalog({})["models"][0]["drafts"],[])
        self.assertIsNone(restarted.model_command_for(self.proof("a"),"cpu"))

    def test_drafts_reject_command_injection_and_failed_save_preserves_previous(self):
        self.manual("standalone")
        key=("ARUBA","STANDALONE","WLC","aos8")
        for command in ("configure terminal","show version | include x","show version\nshow cpu",
                        "show version; reset","show version\t",""):
            with self.subTest(command=command),self.assertRaises(ValueError):
                self.cfg.save_model_draft(key,None,None,"bad",command,"once")
        old=self.cfg.save_model_draft(key,None,None,"실행하지 않을 초안","show version","unused")
        with patch.object(self.cfg,"_replace_config",side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                self.cfg.save_model_draft(key,old["id"],1,"변경","show cpu","once")
        self.assertEqual(self.cfg.model_catalog({})["models"][0]["drafts"],[{**old,"previous_applied":False,"supported":False}])
        self.assertEqual(ConfigStore(self.path).model_catalog({})["models"][0]["drafts"],[{**old,"previous_applied":False,"supported":False}])

    def test_new_folder_config_backup_keeps_inert_catalog_drafts_not_registration_evidence(self):
        # Exercise normal config backup envelope with a disposable synthetic
        # encryption adapter; no real user profile or credential access.
        from nc.config import ConfigStore
        from pathlib import Path
        root=self.path.parent
        backup=root/"fixture-backup.json"
        with patch.object(ConfigStore,"backup_path",lambda _self:backup), \
             patch("nc.secure.protect_text",side_effect=lambda text:text), \
             patch("nc.secure.unprotect_text",side_effect=lambda text:(text,False)):
            cfg=ConfigStore(self.path,backup=True)
            self.assertTrue(cfg.remember_model(self.proof("a")))
            key=("ARUBA","7240XM","WLC","aos8")
            saved=cfg.save_model_draft(key,None,None,"버전","show version","once")
            target=root/"new"/"config.json"
            new=ConfigStore(target,backup=True)
            self.assertTrue(new.restored)
            data=new.model_catalog({})
            self.assertEqual(data["models"][0]["drafts"],[{**saved,"previous_applied":False,"supported":False}])
            self.assertEqual(data["models"][0]["devices"],[])
            self.assertTrue(any(x["id"]=="a" for x in data["unknown"]))
            self.assertIsNone(new.model_command_for(self.proof("a"),"cpu"))

    def test_execution_modes_are_model_specific_persistent_and_keep_optional_semantics(self):
        from nc.commands import commands_for
        from nc.model_execution_modes import select_specs
        a,b=self.proof("a"),self.proof("b","7210")
        self.assertTrue(self.cfg.remember_model(a));self.assertTrue(self.cfg.remember_model(b))
        key=("ARUBA","7240XM","WLC","aos8")
        self.assertEqual(self.cfg.model_execution_modes(a),())
        self.cfg.save_model_execution_mode(key,"wlog","once")
        self.cfg.save_model_execution_mode(key,"vrrp","unused")
        with self.assertRaises(ValueError):self.cfg.save_model_execution_mode(key,"version","unused")
        saved=ConfigStore(self.path)
        modes=saved.model_execution_modes(a)
        self.assertEqual(dict(modes),{"wlog":"once","vrrp":"unused"})
        self.assertEqual(saved.model_execution_modes(b),())
        specs=commands_for("WLC")
        automatic,excluded=select_specs(specs,modes)
        first,_=select_specs(specs,modes,manual=True,selected=("wlog",))
        second,_=select_specs(specs,modes,manual=True)
        self.assertEqual([s.id for s in excluded],["wlog","vrrp"])
        self.assertEqual(len(first),len(second)+1)
        self.assertEqual(automatic,second)
        self.assertTrue(next(s for s in first if s.id=="wlog").optional)
        self.assertTrue(any(s.id=="version" for s in second))
        with self.assertRaises(ValueError):select_specs(specs,modes,selected=("wlog",))
        with self.assertRaises(ValueError):select_specs(specs,modes,manual=True,selected=("vrrp",))
        with self.assertRaises(ValueError):select_specs(specs,modes,manual=True,selected=("version",))
        self.assertEqual(saved.model_catalog({})["models"][1 if saved.model_catalog({})["models"][0]["model"]=="7210" else 0]["execution_items"][-1]["mode"],"required")

    def test_typed_metric_rule_persists_per_draft_revision_and_is_not_generically_overwritable(self):
        from nc.model_command_policy import extra_command_item
        self.manual("7240XM")
        key=["ARUBA","7240XM","WLC","aos8"]
        first={"label":"Active APs","unit":"대","direction":"gte","warning":"80","critical":"100"}
        d1=self.cfg.save_model_draft(key,None,None,"AP 수","show ap database","once",criteria=first)
        id1=extra_command_item(d1["id"],d1["revision"],d1["mode"])
        d2=self.cfg.save_model_draft(key,d1["id"],d1["revision"],"AP 수","show ap database","once",
            criteria={**first,"warning":"90"})
        id2=extra_command_item(d2["id"],d2["revision"],d2["mode"])
        self.cfg.save({**self.cfg.get(),"model_metric_rules":{}})
        fresh=ConfigStore(self.path)
        self.assertEqual(fresh.model_metric_rule(id1),first)
        self.assertEqual(fresh.model_metric_rule(id2)["warning"],"90")
