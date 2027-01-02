"""Atomic settings intent versus concurrent persisted state, synthetic only."""
from tempfile import TemporaryDirectory
from pathlib import Path
from copy import deepcopy
import unittest
from nc.config import ConfigError, ConfigStore


class SettingsIntent(unittest.TestCase):
    def setUp(self):
        self.cfg=ConfigStore(Path(self.enterContext(TemporaryDirectory()))/"config.json")
        self.cfg.save({"devices":[{"id":i,"host":f"192.0.2.{n}","role":"BB","name":i}
                                  for n,i in enumerate(("a","b"),1)]})

    def test_numeric_address_drafts_do_not_commit_or_prevent_legacy_correction(self):
        import json
        rows = self.cfg.get()["devices"]
        original = self.cfg.path.read_bytes()
        for host in ("192.0.2", "192.0.2.", "192.0.2.999", "192.0.2.001"):
            edits = deepcopy(rows)
            edits[0]["name"] = "also edited"
            edits[1]["host"] = host
            with self.assertRaises(ConfigError):
                self.cfg.save_settings_patch({"devices":rows}, {"devices":edits})
            self.assertEqual(self.cfg.path.read_bytes(), original)
        self.cfg.path.write_text(json.dumps({"devices":edits}), encoding="utf-8")
        reopened = ConfigStore(self.cfg.path)
        raw = reopened.get()
        raw["devices"][1]["enabled"] = False
        raw["schedule"]["enabled"] = False
        reopened.save(raw)
        raw["devices"][1]["enabled"] = True
        with self.assertRaises(ConfigError):
            reopened.save(raw)
        before = reopened.get()["devices"]
        edits = deepcopy(before)
        edits[1]["host"] = "sw-01.example.test"
        saved, _ = reopened.save_settings_patch({"devices":before}, {"devices":edits})
        self.assertEqual(saved["devices"][1]["host"], "sw-01.example.test")

    def test_new_ssh_port_is_fixed_without_rewriting_existing_targets(self):
        rows = self.cfg.get()["devices"]
        rows[0]["port"] = 2222
        rows[1].update(protocol="telnet", port=23)
        rows = self.cfg.save({"devices": rows})["devices"]
        renamed = deepcopy(rows)
        renamed[0]["name"] = "Legacy"
        saved, _ = self.cfg.save_settings_patch({"devices": rows}, {"devices": renamed})
        self.assertEqual([d["port"] for d in saved["devices"]], [2222, 23])
        before = self.cfg.path.read_bytes()
        with self.assertRaisesRegex(ConfigError, "22"):
            self.cfg.save_settings_patch({"devices": renamed}, {"devices": renamed + [
                {"id":"", "host":"192.0.2.3", "role":"BB", "protocol":"ssh", "port":2222}]})
        self.assertEqual(self.cfg.path.read_bytes(), before)

    def test_omitted_model_label_is_not_an_explicit_clear(self):
        rows = self.cfg.get()["devices"]
        rows[1].update(role="WLC", model_label="운영 WLC")
        rows = self.cfg.save({"devices": rows})["devices"]
        draft = deepcopy(rows)
        draft[1].pop("model_label")
        draft[0]["name"] = "Backbone"
        saved, _ = self.cfg.save_settings_patch({"devices": rows}, {"devices": draft})
        self.assertEqual(saved["devices"][1]["model_label"], "운영 WLC")
        draft[1]["model_label"] = ""
        saved, _ = self.cfg.save_settings_patch({"devices": rows}, {"devices": draft})
        self.assertNotIn("model_label", saved["devices"][1])

    def test_stale_other_row_has_no_write_authority(self):
        old=self.cfg.get()
        current=deepcopy(old);current["devices"][0]["enabled"]=False
        current["devices"].append({"id":"new","host":"192.0.2.3","role":"BB","name":"new"})
        self.cfg.save(current)
        proposed=deepcopy(old["devices"]);proposed[1]["name"]="B intended"
        saved,ids=self.cfg.save_settings_patch({"devices":old["devices"]},{"devices":proposed})
        self.assertEqual(ids,["a","b"])
        self.assertEqual([(d["id"],d["name"],d["enabled"]) for d in saved["devices"]],
                         [("a","a",False),("b","B intended",True),("new","new",True)])
        self.assertEqual(saved["removed_device_ids"],[])

    def test_same_field_conflict_and_changed_target_refused_without_mutation(self):
        old=self.cfg.get()
        current=deepcopy(old);current["devices"][0]["name"]="other"
        self.cfg.save(current)
        proposed=deepcopy(old["devices"]);proposed[0]["name"]="mine"
        before=self.cfg.path.read_bytes()
        with self.assertRaises(ConfigError): self.cfg.save_settings_patch({"devices":old["devices"]},{"devices":proposed})
        self.assertEqual(self.cfg.path.read_bytes(),before)
        current=self.cfg.get();current["devices"][0]["host"]="192.0.2.88";self.cfg.save(current)
        before=self.cfg.path.read_bytes()
        with self.assertRaises(ConfigError): self.cfg.save_settings_patch({"devices":old["devices"]},{"devices":proposed})
        self.assertEqual(self.cfg.path.read_bytes(),before)

    def test_exact_pending_new_id_and_stale_deleted_no_resurrection(self):
        old=self.cfg.get()
        self.cfg.delete_devices([old["devices"][0]],[])
        before=self.cfg.get()
        proposed=deepcopy(old["devices"]);proposed[1]["name"]="B renamed"
        proposed.extend([{"id":"","role":"BB","name":"hostless","host":"","enabled":False},
                         {"id":"","role":"BB","name":"hostless","host":"","enabled":False}])
        saved,ids=self.cfg.save_settings_patch({"devices":old["devices"]},{"devices":proposed})
        self.assertEqual(ids[:2],[None,"b"])
        self.assertEqual(len(set(ids[2:])),2)
        self.assertEqual({d["id"] for d in saved["devices"]},{"b",*ids[2:]})
        self.assertEqual(saved["removed_device_ids"],before["removed_device_ids"])

    def test_malformed_baseline_rejected_without_change(self):
        before=self.cfg.path.read_bytes()
        for bad in ([None],[{"id":[]}],[{"id":""}]):
            with self.subTest(bad=bad),self.assertRaises(ConfigError):
                self.cfg.save_settings_patch({"devices":bad},{"devices":[]})
        self.assertEqual(self.cfg.path.read_bytes(),before)

    def test_autosave_cannot_remove_saved_rows_even_when_new_rows_replace_them(self):
        rows = self.cfg.get()["devices"]
        rows.append({"id": "fixed", "slot": "taepyeong-bb", "role": "BB", "host": "192.0.2.70"})
        rows = self.cfg.save({"devices": rows})["devices"]
        before = self.cfg.path.read_bytes()
        for missing in (rows[0], rows[-1]):
            kept = [row for row in rows if row != missing]
            extra = {"id": "", "role": "BB", "host": "192.0.2.99"}
            for proposed in (kept, kept + [extra]):
                with self.subTest(missing=missing["id"], length=len(proposed)):
                    with self.assertRaisesRegex(ConfigError, "장비 삭제"):
                        self.cfg.save_settings_patch({"devices": rows}, {"devices": proposed})
                    self.assertEqual(self.cfg.path.read_bytes(), before)
                    self.assertEqual(self.cfg.get()["devices"], rows)
        # The explicit deletion path still retires the fixed slot on disk.
        self.cfg.delete_devices([rows[-1]], ["taepyeong-bb"])
        restored = ConfigStore(self.cfg.path).get()
        self.assertEqual(restored["devices"], rows[:-1])
        self.assertIn("taepyeong-bb", restored["removed_fixed_slots"])

    def test_excluded_device_keeps_its_saved_ip_during_edit(self):
        rows = self.cfg.get()["devices"]
        rows[0]["enabled"] = False
        rows = self.cfg.save({"devices": rows})["devices"]
        before = self.cfg.path.read_bytes()
        proposed = [dict(rows[0], host="   "), rows[1]]
        with self.assertRaisesRegex(ConfigError, "IP"):
            self.cfg.save_settings_patch({"devices": rows}, {"devices": proposed})
        self.assertEqual(self.cfg.path.read_bytes(), before)
        proposed[0]["host"] = "192.0.2.89"
        saved, _ = self.cfg.save_settings_patch({"devices": rows}, {"devices": proposed})
        self.assertEqual([row["host"] for row in saved["devices"]], ["192.0.2.89", "192.0.2.2"])
