"""설정 원본과 별도 PC 사본의 저장 결과를 독립적으로 확인한다."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from nc.config import ConfigStore
from nc.credentials import CredentialStore
from nc.demo import DemoWorld
from nc.engine import Engine
from nc.server import App
from nc.store import Store


class BackupStatus(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {"NC_STATE_DIR": str(root / "private-profile")}))
        self.path = root / "app" / "config.json"
        self.cfg = ConfigStore(self.path, backup=True)
        self.cfg.save({**self.cfg.get(), "devices": [{"host": "192.0.2.4", "role": "BB"}]})
        self.copy = self.cfg.backup_path()
        self.original = self.copy.read_bytes()
        store = Store(root / "tests.db")
        self.addCleanup(store.close)
        engine = Engine(self.cfg, store, CredentialStore(persistent=False), DemoWorld(speed=0))
        self.app = App(engine, root / "web")
        self.app.on_config_saved = Mock()

    def save(self, **changes):
        return self.app.handle_post("/api/config", changes)

    def status(self, response, failed, protected):
        self.assertIs(response["backup_write_failed"], failed)
        self.assertIs(response["backup_protected"], protected)
        self.assertNotIn("private-profile", json.dumps(response))

    def test_retry_updates_only_the_saved_copy_and_warning(self):
        with patch("nc.secure.protect_text", side_effect=OSError(str(self.copy))), \
                self.assertLogs("netcheck", "WARNING") as messages:
            code, saved = self.save(action="settings_patch", before={"site_name": self.cfg.get()["site_name"]},
                                    after={"site_name": "저장한 원본"})
            self.assertEqual(code, 200)
            self.assertTrue(saved["ok"])
            self.status(saved, True, False)
            self.status(self.app.handle_get("/api/state", {})[1], True, False)
            self.assertFalse(self.save(action="retry_backup")[1]["ok"])
        self.assertNotIn("private-profile", str(messages.output))
        self.assertEqual(self.copy.read_bytes(), self.original)
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8"))["site_name"], "저장한 원본")
        self.assertEqual(self.save(action="retry_backup", site_name="초안")[0], 400)
        self.app.on_config_saved.reset_mock()
        with patch.object(self.cfg, "_replace_config") as write, patch.object(self.app.engine, "reschedule") as reschedule:
            code, saved = self.save(action="retry_backup")
            self.assertEqual(code, 200)
            self.assertTrue(saved["ok"])
            self.status(saved, False, False)
            write.assert_not_called()
            reschedule.assert_not_called()
            self.app.on_config_saved.assert_not_called()
        self.status(self.app.state(), False, False)
        restored = ConfigStore(self.path.with_name("new.json"), backup=True)
        self.assertEqual(restored.get()["site_name"], "저장한 원본")

    def test_primary_failure_and_copy_replace_failure_are_distinct(self):
        before = self.path.read_bytes()
        changes = {**self.cfg.get(), "site_name": "새 원본"}
        with patch.object(self.cfg, "_replace_config", side_effect=PermissionError(str(self.copy))):
            code, result = self.save(**changes)
            self.assertEqual(code, 500)
            self.status(result, False, False)
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(self.copy.read_bytes(), self.original)
        replace = Path.replace
        def fail_copy(source, target):
            if target == self.copy:
                raise PermissionError(str(target))
            return replace(source, target)
        with patch.object(Path, "replace", fail_copy), self.assertLogs("netcheck", "WARNING"):
            code, result = self.save(**changes)
            self.assertEqual(code, 200)
            self.status(result, True, False)
            self.assertEqual(self.copy.read_bytes(), self.original)
            self.assertFalse(list(self.copy.parent.glob("*.tmp")))
        self.status(self.save(**changes)[1], False, False)

    def test_restart_detects_stale_copy_without_replacing_it(self):
        self.assertFalse(ConfigStore(self.path, backup=True).backup_write_failed)
        with patch("nc.secure.protect_text", side_effect=OSError()), self.assertLogs("netcheck", "WARNING"):
            self.cfg.save({**self.cfg.get(), "site_name": "다른 원본"})
        reopened = ConfigStore(self.path, backup=True)
        self.assertTrue(reopened.backup_write_failed)
        self.assertEqual(self.copy.read_bytes(), self.original)
        reopened.retry_backup()
        self.assertFalse(ConfigStore(self.path, backup=True).backup_write_failed)

    def test_corruption_before_retry_or_at_startup_preserves_copy(self):
        with patch("nc.secure.protect_text", side_effect=OSError()), self.assertLogs("netcheck", "WARNING"):
            topology = self.cfg.get()["topology"]
            self.status(self.save(action="topology_save", topology=topology, expected=topology)[1], True, False)
        self.copy.write_bytes(b"broken")
        for restart in (False, True):
            if restart:
                self.app.engine.cfg = ConfigStore(self.path, backup=True)
            code, result = self.save(action="retry_backup")
            self.assertEqual(code, 200)
            self.assertFalse(result["ok"])
            self.status(result, False, True)
            self.status(self.app.state(), False, True)
            self.status(self.save(**self.cfg.get())[1], False, True)
            self.assertEqual(self.copy.read_bytes(), b"broken")
