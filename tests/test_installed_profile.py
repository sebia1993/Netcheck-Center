"""Installed profile tests never open the developer's actual profile or vault."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from nc import credentials, excel, installed_profile as profiles, profile_removal as removal, secure
from nc.config import BACKUP_NAME, ConfigStore
from nc.store import Store


class Vault:
    def __init__(self):
        self.saved = {}

    def set_password(self, service, name, blob):
        self.saved[service, name] = blob

    def get_password(self, service, name):
        return self.saved.get((service, name))

    def delete_password(self, service, name):
        del self.saved[service, name]


class InstalledProfileTests(TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.local = self.temp / "user"
        self.legacy = self.temp / "portable"
        self.vault = Vault()
        self.enterContext(mock.patch.dict(os.environ))
        self.enterContext(mock.patch.object(profiles, "_local_data", return_value=self.local))
        self.enterContext(mock.patch.object(profiles, "_vault", return_value=self.vault))
        self.enterContext(mock.patch.object(removal, "_vault", return_value=self.vault))
        scrubber = secure.Redactor()
        self.enterContext(mock.patch.object(secure, "redact", scrubber))
        self.enterContext(mock.patch("nc.store.redact", scrubber))
        self.enterContext(mock.patch.object(credentials, "SERVICE", "NetcheckCenter"))
        self.enterContext(mock.patch.object(credentials, "_DEVICE_SERVICE", "NetcheckCenter/device-exception-v1"))
        self.enterContext(mock.patch.object(profiles.profile_dialogs, "choose", return_value="new"))
        self.enterContext(mock.patch("nc.wintask.previous_folder", return_value=None))
        self.enterContext(mock.patch("nc.instance.running_instance", return_value=None))
        self.root = profiles.profile_root()
        self.backup = self.root.parents[1] / BACKUP_NAME

    def first(self, source=None):
        return profiles.prepare_profile(demo=False, interactive=True, source=source)

    def open_store(self, root):
        path = root / "data"
        return Store(path / "netcheck.sqlite3", secure._read_key(path / "db.key"))

    def seed(self):
        cfg = ConfigStore(self.legacy / "config/config.json")
        cfg.save({"schedule": {"enabled": True, "interval_minutes": 45},
                  "devices": [{"name": "본사", "id": "bb1", "role": "BB", "host": "192.0.2.1"}]})
        db = self.legacy / "data/netcheck.sqlite3"
        secure.load_or_create_key(db.with_name("db.key"))
        live = self.open_store(self.legacy)
        self.addCleanup(live.close)
        live._db.execute("PRAGMA wal_autocheckpoint=0")
        device = cfg.get()["devices"][0]
        rev = cfg.account_target_revision(device)
        shared = live.device_account_attachment(device, rev)
        self.assertTrue(live.replace_device_account_attachment(device, rev, shared, "a" * 32))
        with live._db:
            live._db.execute("INSERT INTO runs(started,summary) VALUES(1,?)", (live._et('{"counts":{"ok":1}}'),))
            live._db.execute("INSERT INTO baselines(device_id,data) VALUES('bb1',?)", (live._et("{}"),))
        return live

    def test_fresh_and_noninteractive_dont_silently_adopt_old_settings(self):
        self.backup.parent.mkdir(parents=True)
        self.backup.write_text("bad", encoding="utf-8")
        with self.assertRaises(profiles.ProfileRequired):
            profiles.prepare_profile(demo=False, interactive=False)
        self.assertFalse(self.root.exists())
        self.assertEqual(self.first(), self.root)
        cfg = ConfigStore(self.root / "config/config.json", backup=True).get()
        self.assertEqual(cfg["devices"], [])
        self.assertFalse(cfg["schedule"]["enabled"])
        self.assertEqual(Path(os.environ["NC_STATE_DIR"]), self.root / "state")
        self.assertEqual(self.backup.read_text(encoding="utf-8"), "bad")
        owner = credentials.SERVICE
        self.assertNotEqual(owner, "NetcheckCenter")
        self.assertEqual(self.first(), self.root)
        self.assertEqual(credentials.SERVICE, owner)
        self.assertEqual(profiles.profile_dialogs.choose.call_count, 1)
        with self.assertRaises(RuntimeError):
            self.first(self.legacy)

    def test_manual_picker_confirms_preview_and_rejects_stale_profiles(self):
        profiles.verify_profiles()
        self.assertFalse(self.root.exists())
        self.seed().close()
        profiles.profile_dialogs.choose.side_effect = ["browse", "import"]
        with mock.patch.object(profiles.profile_dialogs, "choose_legacy_folder", return_value=self.legacy):
            self.first()
        self.assertIn("점검 이력 1건", profiles.profile_dialogs.choose.call_args.args[2])
        profiles.verify_profiles()
        (self.root / "config/config.json").write_text("bad", encoding="utf-8")
        with self.assertRaises(ValueError):
            profiles.verify_profiles()

    def test_backup_only_requires_opt_in_and_disables_background_collections(self):
        self.backup.parent.mkdir(parents=True)
        raw = {"devices": [{"id": "test", "role": "BB", "host": "192.0.2.4"}],
               "schedule": {"enabled": True, "interval_minutes": 45}}
        self.backup.write_text(secure.protect_text(json.dumps(raw)), encoding="utf-8")
        previous = self.backup.read_bytes()
        profiles.profile_dialogs.choose.return_value = "backup"
        self.first()
        config = ConfigStore(self.root / "config/config.json", backup=True).get()
        self.assertEqual(config["devices"][0]["host"], "192.0.2.4")
        self.assertEqual(config["schedule"]["interval_minutes"], 45)
        self.assertFalse(config["schedule"]["enabled"])
        self.assertEqual(previous, self.backup.read_bytes())
        self.assertIsNone(profiles.migrated_from(self.root))

    def test_wal_migration_and_history_only_keep_exact_binding_and_old_zip(self):
        self.seed()
        self.assertGreater((self.legacy / "data/netcheck.sqlite3-wal").stat().st_size, 0)
        image = self.legacy / "장비이미지/MM.png"
        image.parent.mkdir()
        image.write_bytes(b"image")
        saved = self.legacy / "config/config.json"
        previous = saved.read_bytes()
        self.first(self.legacy)
        self.assertEqual(profiles.migrated_from(self.root), self.legacy)
        self.assertEqual((self.root / "장비이미지/MM.png").read_bytes(), image.read_bytes())
        self.assertEqual(saved.read_bytes(), previous)
        with closing(self.open_store(self.root)) as db:
            self.assertEqual(db.list_runs()[0]["counts"], {"ok": 1})
        (self.root / "data/netcheck.log").write_text("test", encoding="utf-8")
        report = self.root / "보고서/무선망점검_20261201_123456_r1.xlsx"
        report.parent.mkdir()
        report.write_bytes(b"test")
        excel._track_and_prune(report, b"test", 12)
        removal.apply_uninstall("history")
        self.assertFalse(report.exists())
        self.assertFalse((self.root / "data/netcheck.log").exists())
        self.assertTrue((self.root / "장비이미지/MM.png").exists())
        self.first()
        cfg = ConfigStore(self.root / "config/config.json", backup=True)
        device = cfg.get()["devices"][0]
        self.assertTrue(cfg.get()["schedule"]["enabled"])
        with closing(self.open_store(self.root)) as db:
            self.assertEqual(db.list_runs(), [])
            self.assertEqual(db._db.execute("SELECT count(*) FROM baselines").fetchone()[0], 0)
            attachment = db.device_account_attachment(device, cfg.account_target_revision(device))
            self.assertEqual((attachment.mode, attachment.reference), ("vault", "a" * 32))
        with closing(self.open_store(self.legacy)) as original:
            self.assertEqual(len(original.list_runs()), 1)

    def test_locked_source_then_missing_key_do_not_publish_a_partial_profile(self):
        live = self.seed()
        live._db.execute("BEGIN IMMEDIATE")
        with self.assertRaises(sqlite3.OperationalError):
            self.first(self.legacy)
        self.assertFalse(self.root.exists())
        live._db.rollback()
        live.close()
        key = self.legacy / "data/db.key"
        key.rename(self.temp / "original.key")
        with self.assertRaises(secure.KeyUnavailable):
            self.first(self.legacy)
        self.assertFalse(key.exists())
        self.assertFalse(self.root.exists())
        secure.load_or_create_key(key)
        with self.assertRaises(secure.KeyUnavailable):
            self.first(self.legacy)
        self.assertFalse(self.root.exists())
        (self.temp / "original.key").replace(key)
        self.assertEqual(self.first(self.legacy), self.root)

    def test_installed_store_missing_key_is_not_reinitialized(self):
        self.first()
        file = self.root / "data/db.key"
        file.unlink()
        with self.assertRaises(RuntimeError):
            self.first()
        self.assertFalse(file.exists())

    def test_legacy_plaintext_records_are_scrubbed_before_encryption(self):
        ConfigStore(self.legacy / "config/config.json")
        raw = '{"note":"legacy_operator and example_pass"}'
        self.vault.set_password("NetcheckCenter", "shared", secure.protect_text(
            '{"u":"legacy_operator","p":"example_pass"}'))
        source = self.legacy / "data/netcheck.sqlite3"
        with closing(Store(source)) as old, old._db:
            old._db.execute("INSERT INTO runs(started,summary) VALUES (1,?)", (raw,))
        self.first(self.legacy)
        with closing(self.open_store(self.root)) as db:
            summary = db._dt(db._db.execute("SELECT summary FROM runs").fetchone()[0])
            self.assertEqual(json.loads(summary)["note"], f"{secure.MASK} and {secure.MASK}")
        with closing(sqlite3.connect(source)) as old:
            self.assertEqual(old.execute("SELECT summary FROM runs").fetchone(), (raw,))

    def test_failed_promotion_rolls_back_vault_without_changing_original(self):
        self.seed().close()
        self.vault.set_password("NetcheckCenter", "shared", secure.protect_text('{"u":"test","p":"dummy"}'))
        before = self.vault.saved.copy()
        with mock.patch.object(Path, "rename", side_effect=OSError("volume not ready")):
            with self.assertRaises(OSError):
                self.first(self.legacy)
        self.assertEqual(self.vault.saved, before)
        self.assertFalse(self.root.exists())
        self.assertEqual(self.first(self.legacy), self.root)

    def test_interruption_before_publish_can_retry_without_orphaned_vault(self):
        self.seed().close()
        self.vault.set_password("NetcheckCenter", "shared", secure.protect_text('{"u":"test","p":"dummy"}'))
        self.first(self.legacy)
        old_service = credentials.SERVICE
        record = json.loads((self.root / profiles._MARKER).read_text(encoding="utf-8"))
        staging = self.root.parent / record["staging"]
        self.root.rename(staging)  # Recreate the state just before the atomic rename.
        self.assertEqual(self.first(self.legacy), self.root)
        self.assertFalse(staging.exists())
        self.assertNotEqual(credentials.SERVICE, old_service)
        self.assertNotIn((old_service, "shared"), self.vault.saved)
        self.assertIn(("NetcheckCenter", "shared"), self.vault.saved)
        with closing(self.open_store(self.root)) as db:
            self.assertEqual(len(db.list_runs()), 1)

    def test_pending_lookalike_is_never_deleted(self):
        pending = self.root.parent / ".creating-production-other"
        pending.mkdir(parents=True)
        file = pending / "private.txt"
        file.write_bytes(b"mine")
        with self.assertRaises(RuntimeError):
            self.first()
        with self.assertRaises(RuntimeError):
            removal.apply_uninstall("all")
        self.assertEqual(file.read_bytes(), b"mine")

    def test_full_removal_preserves_portable_vault_and_other_apps(self):
        self.seed().close()
        self.vault.set_password("NetcheckCenter", "shared", secure.protect_text('{"u":"test","p":"dummy"}'))
        self.vault.set_password("NetcheckCenter/device-exception-v1", "a" * 32, "protected")
        before = self.vault.saved.copy()
        awqm = self.local / "AWQM/control.txt"
        awqm.parent.mkdir(parents=True)
        awqm.write_bytes(b"other product")
        with mock.patch.object(credentials, "_decode_device_secret", return_value=object()):
            self.first(self.legacy)
            self.assertEqual(len(self.vault.saved), len(before) + 2)
            (self.root / "state/theme.txt").write_bytes(b"dark")
            (self.root / "state/startup-migration.json").write_bytes(b"{}")
            demo = profiles.prepare_profile(demo=True, interactive=False)
            removal.apply_uninstall("all")
        self.assertFalse(demo.exists())
        self.assertFalse(self.root.exists())
        self.assertTrue((self.legacy / "data/db.key").exists())
        self.assertEqual(self.vault.saved, before)
        self.assertEqual(awqm.read_bytes(), b"other product")
        self.assertEqual(self.first(), self.root)
        self.assertEqual(ConfigStore(self.root / "config/config.json").get()["devices"], [])

    def test_reject_redirected_data_and_unowned_files_before_removing_stores(self):
        self.first()
        file = self.root / "data/netcheck.log"
        sentinel = self.temp / "outside"
        sentinel.write_bytes(b"untouched")
        os.link(sentinel, file)
        with self.assertRaises(RuntimeError):
            removal.apply_uninstall("all")
        file.unlink()
        (self.root / "config/personal.txt").write_text("human", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            removal.apply_uninstall("all")
        self.assertTrue((self.root / "data/db.key").exists())
        self.assertEqual(sentinel.read_bytes(), b"untouched")
        if os.name != "nt":
            (self.root / "state").symlink_to(self.temp, target_is_directory=True)
            with self.assertRaises(RuntimeError):
                removal.apply_uninstall("history")
            with self.assertRaises(RuntimeError):
                self.first()

    def test_cancel_and_silent_uninstall_never_delete_data(self):
        self.first()
        work = mock.Mock()
        profiles.profile_dialogs.choose.side_effect = ["all", None]
        self.assertEqual(profiles.uninstall_review(silent=False, before_remove=work), 11)
        work.assert_not_called()
        self.assertEqual(profiles.uninstall_review(silent=True, before_remove=work), 0)
        work.assert_called_once()
        self.assertTrue((self.root / "data/netcheck.sqlite3").exists())

    def test_task_failure_leaves_history_intact_and_relocks_are_detected(self):
        self.seed().close()
        self.first(self.legacy)
        with self.assertRaises(OSError):
            removal.apply_uninstall("history", before_remove=mock.Mock(side_effect=OSError))
        with closing(self.open_store(self.root)) as current:
            self.assertEqual(len(current.list_runs()), 1)
            current._db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(sqlite3.OperationalError):
                removal.apply_uninstall("all")
        self.assertTrue((self.root / "data/db.key").exists())
