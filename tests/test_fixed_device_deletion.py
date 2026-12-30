import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from nc.config import ConfigStore, FIXED


class FixedDeviceDeletion(TestCase):
    def test_empty_with_removed_default_slots_survives_restart_and_profile_restore(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {"NC_STATE_DIR": folder + "/state"}):
            path = Path(folder)
            old = ConfigStore(path / "first" / "config.json", backup=True)
            old.save({**old.get(), "devices": [], "removed_fixed_slots": list(FIXED)})
            for config_path in (path / "first" / "config.json", path / "next" / "config.json"):
                cfg = ConfigStore(config_path, backup=True).get()
                self.assertEqual(cfg["devices"], [])
                self.assertEqual(set(cfg["removed_fixed_slots"]), set(FIXED))

    def test_deleted_registered_slot_is_persistent_and_new_endpoint_gets_new_identity(self):
        with TemporaryDirectory() as folder:
            store = ConfigStore(Path(folder) / "config.json")
            row = {"role":"BB", "slot":"seoul-bb", "host":"192.0.2.10", "name":"synthetic"}
            original = store.save({**store.get(), "devices":[row]})["devices"][0]
            previous = store.account_target_revision(original)
            self.assertIsNotNone(previous)
            saved = store.save({**store.get(), "devices":[]})
            self.assertIn("seoul-bb", saved["removed_fixed_slots"])
            new = store.save({**store.get(), "devices":[{**row, "slot":""}]})["devices"][0]
            self.assertNotEqual(store.account_target_revision(new), previous)
            self.assertNotEqual(new["id"],original["id"])

    def test_bulk_exact_delete_and_disabled_hostless_rows(self):
        from nc.config import ConfigError
        with TemporaryDirectory() as folder:
            store = ConfigStore(Path(folder) / "config.json")
            rows = store.save({**store.get(), "devices":[
                {"role":"BB", "name":"unconfigured", "host":"", "enabled":False},
                {"role":"BB", "name":"configured", "host":"192.0.2.15"}]})["devices"]
            self.assertEqual(rows[0]["host"], "")
            self.assertFalse(rows[0]["enabled"])
            with self.assertRaises(ConfigError):
                store.delete_devices([dict(rows[0], name="stale")], ["taepyeong-bb"])
            self.assertEqual(len(store.get()["devices"]),2)
            saved = store.delete_devices(rows, list(FIXED))
            self.assertEqual(saved["devices"], [])
            self.assertEqual(set(saved["removed_fixed_slots"]),set(FIXED))
