"""Isolated scheduler and shortcut fixtures. Never touch the user's real startup entries."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from nc import desktop_tasks as tasks, wintask


class InstalledTaskTests(unittest.TestCase):
    SID = "S-1-5-21-1-2-3-1000"
    schedule = {"enabled": True, "background": True, "interval_minutes": 60}

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.tmp / "state" / "profiles" / "production"
        self.old = self.tmp / "기존 압축 해제 폴더"
        self.new = self.tmp / "NetcheckCenter"
        self.link = self.tmp / "startup" / "무선망 통합 점검.lnk"
        for folder in (self.old, self.new, self.link.parent, self.root):
            folder.mkdir(parents=True)
        for folder in (self.old, self.new):
            (folder / tasks._EXE).touch()
        self.enterContext(patch.object(tasks.profiles, "profile_root", return_value=self.root))
        self.enterContext(patch.object(tasks.profiles, "migrated_from", return_value=self.old))
        self.enterContext(patch.object(tasks, "current_sid", return_value=self.SID))
        self.enterContext(patch.object(sys, "executable", str(self.new / tasks._EXE)))
        self.enterContext(patch.object(wintask, "installed", True))
        self.enterContext(patch.object(tasks, "_startup_path", return_value=self.link))
        self.enterContext(patch.object(tasks, "_link_owned", side_effect=lambda path, target:
                                       path.is_file() and path.read_text() == str(target)))
        self.stage = self.enterContext(patch.object(tasks, "_stage_link", side_effect=lambda path, target:
                                                    path.write_text(str(target))))
        self.query = self.enterContext(patch.object(wintask, "_registered_xml", side_effect=lambda: self.task))
        self.write = self.enterContext(patch.object(wintask, "_write_task", side_effect=self.write_task))
        self.delete = self.enterContext(patch.object(wintask, "_schtasks", side_effect=self.delete_task))
        self.task = self.definition(self.old)

    def definition(self, folder):
        return wintask.build_xml(60, True, str(folder / tasks._EXE), "--auto-check", str(folder), user_id=self.SID)

    def write_task(self, xml, *, replace):
        self.assertEqual(replace, self.task is not None)
        self.task = xml
        return subprocess.CompletedProcess([], 0)

    def delete_task(self, *args):
        self.assertEqual(args, ("/Delete", "/TN", wintask.TASK_NAME, "/F"))
        self.task = None
        return subprocess.CompletedProcess([], 0)

    def test_strict_action_and_principal_check_for_ordinary_scheduler_sync(self):
        xml = self.task
        self.assertTrue(tasks.owned_task(xml, self.old))
        self.assertEqual(wintask._task_folder(), self.old)
        for altered in (xml.replace("NetcheckCenter.exe", "unrelated.exe"),
                        xml.replace("--auto-check", "--auto-check --demo"),
                        xml.replace("InteractiveToken", "ServiceAccount"),
                        xml.replace("LeastPrivilege", "HighestAvailable"),
                        xml.replace(self.SID, "S-1-5-18"),
                        xml.replace("</Actions>", "<Exec/></Actions>"),
                        xml.replace('Context="Author"', 'Context="Other"'),
                        xml.replace("<WorkingDirectory>", "<WorkingDirectory>../")):
            with self.subTest(xml=altered):
                self.task = altered
                self.assertFalse(tasks.owned_task(altered, self.old))
                with self.assertRaises(RuntimeError):
                    wintask._task_folder()
        self.write.assert_not_called()
        self.delete.assert_not_called()

    def test_handoff_moves_only_imported_entries_then_uninstall_removes_only_installed_entries(self):
        self.link.write_text(str(self.old))
        self.assertTrue(tasks.migrate_owned(self.old, self.schedule))
        self.assertTrue(tasks.owned_task(self.task, self.new))
        self.assertEqual(self.link.read_text(), str(self.new))
        self.assertEqual(self.write.call_count, 1)
        tasks.remove_owned()
        self.assertIsNone(self.task)
        self.assertFalse(self.link.exists())
        self.assertTrue((self.old / tasks._EXE).exists())

    def test_task_failure_restores_previous_shortcut_and_cannot_claim_old_path_later(self):
        self.link.write_text(str(self.old))
        old = self.task
        self.write.side_effect = None
        self.write.return_value = subprocess.CompletedProcess([], 1)
        with self.assertLogs("netcheck", "WARNING"):
            self.assertFalse(tasks.migrate_owned(self.old, self.schedule))
        self.assertEqual(self.task, old)
        self.assertEqual(self.link.read_text(), str(self.old))
        self.assertTrue(tasks.migrate_owned(self.old, self.schedule))
        self.assertEqual(self.write.call_count, 1)
        self.assertEqual(self.stage.call_count, 1)

    def test_failure_after_losing_task_restores_original_xml_without_forcing(self):
        old = self.task

        def fail_once(xml, *, replace):
            if replace:
                self.task = None
                return subprocess.CompletedProcess([], 1)
            return self.write_task(xml, replace=replace)

        self.write.side_effect = fail_once
        with self.assertLogs("netcheck", "WARNING"):
            self.assertFalse(tasks.migrate_owned(self.old, self.schedule))
        self.assertEqual(self.task, old)
        self.assertFalse(self.write.call_args.kwargs["replace"])

    def test_cli_timeout_after_switch_rolls_back_verified_action(self):
        self.link.write_text(str(self.old))
        old = self.task

        def timeout(xml, *, replace):
            if xml != old:
                self.task = xml
                raise subprocess.TimeoutExpired("schtasks", 30)
            return self.write_task(xml, replace=replace)

        self.write.side_effect = timeout
        with self.assertLogs("netcheck", "WARNING"):
            self.assertFalse(tasks.migrate_owned(self.old, self.schedule))
        self.assertEqual(self.task, old)
        self.assertEqual(self.link.read_text(), str(self.old))

    def test_first_launch_without_login_items_never_imports_later_task(self):
        self.task = None
        self.assertTrue(tasks.migrate_owned(self.old, self.schedule))
        self.task = self.definition(self.old)
        self.link.write_text(str(self.old))
        self.assertTrue(tasks.migrate_owned(self.old, self.schedule))
        self.assertTrue(tasks.owned_task(self.task, self.old))
        self.assertEqual(self.link.read_text(), str(self.old))
        self.write.assert_not_called()
        self.delete.assert_not_called()
        self.stage.assert_not_called()

    def test_disabled_background_schedule_clears_only_verified_old_task(self):
        self.assertTrue(tasks.migrate_owned(self.old, dict(self.schedule, background=False)))
        self.assertIsNone(self.task)
        self.assertFalse(self.link.exists())
        self.delete.assert_called_once()
        self.write.assert_not_called()

    def test_unrelated_or_ambiguous_entries_survive_both_operations(self):
        self.link.write_text("other program")
        self.task = self.definition(self.new).replace(self.SID, "S-1-5-18")
        self.assertFalse(tasks.migrate_owned(self.old, self.schedule))
        tasks.remove_owned()
        self.assertEqual(self.link.read_text(), "other program")
        self.write.assert_not_called()
        self.delete.assert_not_called()

    def test_refuse_changed_task_between_ownership_check_and_replacement(self):
        self.query.side_effect = [self.task, self.definition(self.tmp)]
        with self.assertLogs("netcheck", "WARNING"):
            self.assertFalse(tasks.migrate_owned(self.old, self.schedule))
        self.write.assert_not_called()
        self.delete.assert_not_called()

    def test_owned_task_delete_failure_blocks_uninstall(self):
        self.link.write_text(str(self.new))
        self.task = self.definition(self.new)
        self.delete.side_effect = None
        self.delete.return_value = subprocess.CompletedProcess([], 1)
        with self.assertRaises(RuntimeError):
            tasks.remove_owned()
        self.assertTrue(self.link.exists())

    def test_source_mismatch_and_unverified_installs_cannot_change_login_entries(self):
        self.assertFalse(tasks.migrate_owned(self.new, self.schedule))
        wintask.installed = False
        self.assertFalse(tasks.migrate_owned(self.old, self.schedule))
        with self.assertRaises(RuntimeError):
            tasks.remove_owned()
        self.query.assert_not_called()

    def test_startup_shortcut_requires_the_current_user_exact_args_and_working_directory(self):
        # Real shell links require Windows. Exercise the policy with in-memory
        # Shell objects on every platform, never using the actual Startup folder.
        security = Mock()
        security.ConvertSidToStringSid.return_value = self.SID
        shortcut = Mock(TargetPath=str(self.old / tasks._EXE), WorkingDirectory=str(self.old), Arguments="--minimized")
        client = Mock()
        client.Dispatch.return_value.CreateShortcut.return_value = shortcut
        self.link.touch()
        with patch.dict(sys.modules, {"win32security": security, "win32com.client": client}):
            self.assertTrue(_real_link_owned(self.link, self.old))
            self.assertFalse(_real_link_owned(self.link, self.new))
            shortcut.Arguments = "--minimized --demo"
            self.assertFalse(_real_link_owned(self.link, self.old))
            shortcut.Arguments = "--minimized"
            shortcut.WorkingDirectory = str(self.new)
            self.assertFalse(_real_link_owned(self.link, self.old))
            shortcut.WorkingDirectory = str(self.old)
            security.ConvertSidToStringSid.return_value = "S-1-5-18"
            self.assertFalse(_real_link_owned(self.link, self.old))


_real_link_owned = tasks._link_owned
