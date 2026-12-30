"""장비 IP 등 설정이 PC 사용자 폴더에도 남아, 새 버전을 다른 폴더에 받아도 그대로 복원되는지."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nc.config import BACKUP_NAME, ConfigError, ConfigStore

DEV = [{"role": "BB", "name": "백본 1호기", "host": "192.0.2.1"},
       {"role": "BB", "name": "서울 백본", "host": "192.0.2.60", "site": "서울"}]


class FirstProductionStart(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / "app" / "config" / "config.json"
        self.path.parent.mkdir(parents=True)
        self.backup = root / "pc" / BACKUP_NAME
        self.backup.parent.mkdir()
        self.enterContext(mock.patch.dict(os.environ, {"NC_STATE_DIR": str(self.backup.parent)}))
        self.path.with_name("config.example.json").write_text(json.dumps({
            "devices": DEV, "schedule": {"enabled": True}
        }), encoding="utf-8")

    def test_only_fresh_production_ignores_example_and_leaves_schedule_off(self):
        store = ConfigStore(self.path, backup=True)
        self.assertEqual(store.get()["devices"], [])
        self.assertFalse(store.get()["schedule"]["enabled"])
        self.assertTrue(store.get()["onboarding"])
        self.assertFalse(self.backup.exists())
        # An example-backed fixture must keep its devices and original defaults.
        sample = ConfigStore(self.path.with_name("fixture.json")).get()
        self.assertEqual(len(sample["devices"]), 2)
        self.assertTrue(sample["schedule"]["enabled"])
        self.assertNotIn("onboarding", sample)

    def test_saving_devices_does_not_opt_in_or_forget_first_run(self):
        self.path.with_name("config.example.json").unlink()
        store = ConfigStore(self.path, backup=True)
        store.save({"devices": DEV, "onboarding": False})
        new = ConfigStore(self.path, backup=True)
        cfg = new.get()
        self.assertTrue(cfg.get("onboarding"))
        self.assertFalse(cfg["schedule"]["enabled"])
        cfg["schedule"].update(enabled=True, interval_minutes=45)
        new.save(cfg)
        self.assertNotIn("onboarding", ConfigStore(self.path, backup=True).get())
        cfg["schedule"]["enabled"] = False
        self.assertNotIn("onboarding", new.save(cfg))

    def test_existing_install_and_restored_backup_preserve_schedule(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.backup.unlink(missing_ok=True)
                self.path.write_text(json.dumps({
                    "devices": [{**DEV[0], "enabled": False}],
                    "schedule": {"enabled": enabled, "interval_minutes": 45, "background": False}
                }), encoding="utf-8")
                existing = ConfigStore(self.path, backup=True).get()
                restored = ConfigStore(self.path.parent / f"restored-{enabled}.json", backup=True)
                self.assertTrue(restored.restored)
                for cfg in (existing, restored.get()):
                    self.assertEqual(cfg["schedule"], {"enabled": enabled, "interval_minutes": 45,
                                                       "align_to_clock": True, "background": False})
                    self.assertFalse(cfg["devices"][0]["enabled"])
                    self.assertNotIn("onboarding", cfg)

    def test_profile_copy_is_not_treated_as_first_run(self):
        store = ConfigStore(self.path, backup=True)
        store.save({**store.get(), "devices": DEV})
        other = ConfigStore(self.path.with_name("other.json"), backup=True)
        self.assertTrue(other.restored)
        self.assertEqual(len(other.get()["devices"]), 2)
        self.assertFalse(other.get()["schedule"]["enabled"])
        self.assertNotIn("onboarding", other.get())

    def test_unreadable_backup_does_not_seed_or_replace_any_config(self):
        for payload in (b"broken", b"plain1:null", b"plain1:[]"):
            with self.subTest(payload=payload):
                self.backup.write_bytes(payload)
                with self.assertRaisesRegex(ConfigError, "설정 사본"):
                    ConfigStore(self.path, backup=True)
                self.assertFalse(self.path.exists())
                self.assertEqual(self.backup.read_bytes(), payload)

    def test_valid_local_config_still_loads_without_overwriting_damaged_backup(self):
        self.path.write_text(json.dumps({"devices": DEV}), encoding="utf-8")
        self.backup.write_bytes(b"broken")
        store = ConfigStore(self.path, backup=True)
        self.assertIn("설정 사본", store.backup_warning)
        self.assertEqual(store.get()["devices"][0]["name"], DEV[0]["name"])
        store.save({**store.get(), "site_name": "local change"})
        self.assertEqual(self.backup.read_bytes(), b"broken")
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8"))["site_name"], "local change")


class Backup(unittest.TestCase):
    def test_new_version_restores_devices(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            with mock.patch.dict(os.environ, {"NC_STATE_DIR": str(t / "pc")}):
                old = ConfigStore(t / "v1" / "config" / "config.json", backup=True)
                old.save({**old.get(), "devices": DEV})
                bp = t / "pc" / BACKUP_NAME
                self.assertTrue(bp.exists())
                self.assertNotIn("192.0.2.60", bp.read_text(encoding="utf-8")) if os.name == "nt" else None
                # 새 버전을 다른 폴더에 받음 → 설정 파일 없음 → 사본에서 복원
                new = ConfigStore(t / "v2" / "config" / "config.json", backup=True)
                self.assertTrue(new.restored)
                self.assertEqual([d["host"] for d in new.get()["devices"]], ["192.0.2.1", "192.0.2.60"])
                self.assertEqual(new.get()["devices"][1]["site"], "서울")
                self.assertTrue((t / "v2" / "config" / "config.json").exists())

    def test_existing_config_wins_and_is_backed_up(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            p = t / "app" / "config" / "config.json"
            p.parent.mkdir(parents=True)
            p.write_text(json.dumps({"devices": DEV[:1]}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"NC_STATE_DIR": str(t / "pc")}):
                c = ConfigStore(p, backup=True)                # 예전 버전에서 쓰던 설정 → 바로 사본
                self.assertFalse(c.restored)
                self.assertTrue((t / "pc" / BACKUP_NAME).exists())

    def test_demo_and_tests_do_not_touch_pc(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            with mock.patch.dict(os.environ, {"NC_STATE_DIR": str(t / "pc")}):
                c = ConfigStore(t / "c.json")                   # backup 기본값 False
                c.save({**c.get(), "devices": DEV})
                self.assertFalse((t / "pc").exists())


class OldVersionFolder(unittest.TestCase):
    def test_previous_folder_from_task_xml(self):
        from nc.wintask import previous_folder
        with tempfile.TemporaryDirectory() as t:
            xml = f"<Task><Actions><Exec><WorkingDirectory>{t}</WorkingDirectory></Exec></Actions></Task>"
            self.assertEqual(previous_folder(xml), Path(t))
            self.assertIsNone(previous_folder("<Task/>"))

    def test_migrate_from_old_folder(self):
        import app
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            (t / "old" / "config").mkdir(parents=True)
            (t / "old" / "config" / "config.json").write_text(json.dumps({"devices": DEV}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"NC_STATE_DIR": str(t / "pc")}), \
                    mock.patch("nc.wintask.previous_folder", return_value=t / "old"):
                target = t / "new" / "config" / "config.json"
                app.migrate_old_config(target)
                c = ConfigStore(target, backup=True)
                self.assertEqual(len(c.get()["devices"]), 2)
                self.assertTrue((t / "pc" / BACKUP_NAME).exists())   # 이후로는 PC 사본으로


if __name__ == "__main__":
    unittest.main()
