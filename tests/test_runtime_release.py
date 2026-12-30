"""Offline checks of startup guards and Task Scheduler results, using temporary profiles only."""

import json
import logging
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import app
from nc import instance, wintask
from nc.secure import KeyUnavailable


class TemporaryProfile(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.guard(patch.dict(os.environ, {"LOCALAPPDATA": directory.name, "NC_STATE_DIR": directory.name}))

    def guard(self, context):
        obj = context.start()
        self.addCleanup(context.stop)
        return obj


class InstanceIsolation(TemporaryProfile):
    def test_transient_windows_reader_does_not_lose_replacement_record(self):
        instance.write_instance(8765, "old", "1.0.0")
        path = instance.instance_file()
        original = Path.replace
        attempts = []

        def replace(source, destination):
            attempts.append(source)
            if len(attempts) == 1:
                error = PermissionError("sharing violation")
                error.winerror = 32
                raise error
            return original(source, destination)

        with patch.object(Path, "replace", replace), patch.object(instance.time, "sleep"):
            instance.write_instance(8765, "new", app.VERSION)
        self.assertEqual(json.loads(path.read_text())["token"], "new")
        self.assertEqual(len(attempts), 2)
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_persistent_windows_lock_preserves_old_record_and_cleans_up(self):
        instance.write_instance(8765, "old", "1.0.0")
        path = instance.instance_file()
        error = PermissionError("sharing violation")
        error.winerror = 32
        with patch.object(Path, "replace", side_effect=error) as replace, patch.object(instance.time, "sleep"):
            instance.write_instance(8765, "new", app.VERSION)
        self.assertEqual(replace.call_count, 5)
        self.assertEqual(json.loads(path.read_text())["token"], "old")
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_only_same_effective_check_configuration_can_skip(self):
        config = {"schedule": {"enabled": True}, "devices": [{"id": "synthetic-device"}]}
        instance.write_instance(8765, "production", app.VERSION, data_dir=self.root, config=config)
        self.assertNotIn("synthetic-device", instance.instance_file().read_text(encoding="utf-8"))
        with patch.object(instance, "_http", return_value={
            "app": "netcheck", "version": app.VERSION, "demo": False,
        }) as http:
            self.assertIsNone(instance.running_instance(data_dir=self.root, config=dict(config, devices=[])))
            http.assert_not_called()
            reordered = dict(reversed(list(config.items())))
            self.assertIsNotNone(instance.running_instance(data_dir=self.root, config=reordered))

    def test_closing_demo_keeps_production_and_only_matching_data_directory_skips(self):
        instance.write_instance(8765, "production", app.VERSION, data_dir=self.root)
        instance.write_instance(8766, "demo", app.VERSION, demo=True, data_dir=self.root / "demo")
        self.assertNotEqual(instance.instance_file(), instance.instance_file(True))
        instance.clear_instance(demo=True)
        self.assertFalse(instance.instance_file(True).exists())
        with patch.object(instance, "_http", return_value={
            "app": "netcheck", "version": app.VERSION, "demo": False,
        }) as http:
            self.assertIsNone(instance.running_instance(data_dir=self.root / "other"))
            self.assertIsNone(instance.running_instance(demo=True))
            http.assert_not_called()
            self.assertEqual(instance.running_instance(data_dir=self.root)["port"], 8765)
            http.assert_called_once_with(8765, "/api/version", timeout=3)

    def test_unrelated_listener_and_stale_demo_do_not_suppress_production(self):
        instance.write_instance(8765, "production", app.VERSION, data_dir=self.root)
        for app_name, mode, version in (("other", False, app.VERSION), ("netcheck", True, app.VERSION),
                                        ("netcheck", None, app.VERSION), ("netcheck", False, "old")):
            with self.subTest(app=app_name, demo=mode, version=version), patch.object(
                instance, "_http", return_value={"app": app_name, "demo": mode, "version": version}
            ):
                self.assertIsNone(instance.running_instance(data_dir=self.root))

    def test_cross_mode_port_collision_never_focuses_or_terminates_the_other_mode(self):
        ask, say = Mock(), Mock()
        with patch.object(instance, "_http", return_value={
            "app": "netcheck", "version": app.VERSION, "demo": False,
        }) as http:
            self.assertEqual(instance.take_over(8765, app.VERSION, ask, say, demo=True), "busy")
            http.assert_called_once_with(8765, "/api/version")
            ask.assert_not_called()
            say.assert_called_once()

    def test_malformed_instance_file_never_causes_network_io_or_crashes(self):
        path = instance.instance_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        with patch.object(instance, "_http") as http:
            for value in ([], {"port": "invalid"}, {"port": 0}, {"port": 65536}, {"port": True}):
                if isinstance(value, dict):
                    value["demo"] = False
                path.write_text(json.dumps(value), encoding="utf-8")
                self.assertIsNone(instance.running_instance())
                instance.clear_instance()
            http.assert_not_called()


class NewInstallation(TemporaryProfile):
    def setUp(self):
        super().setUp()
        self.guard(patch.object(app, "base_dirs", return_value=(self.root, self.root)))
        self.guard(patch.object(app, "RotatingFileHandler", return_value=logging.NullHandler()))
        self.guard(patch.object(logging, "basicConfig"))
        self.guard(patch.object(wintask, "previous_folder", return_value=None))
        self.guard(patch.object(app, "serve", side_effect=AssertionError("unexpected startup")))
        self.guard(patch.object(logging, "shutdown"))
        self.credentials = self.guard(patch.object(app, "CredentialStore"))
        self.store = self.guard(patch.object(app, "open_store"))
        self.dialog = self.guard(patch.object(app, "message_box"))
        self.profile = self.root / "config" / "config.json"

    def test_port_handoff_retires_old_record_before_replacement_can_start(self):
        server = Mock()
        app.serve.side_effect = None
        app.serve.return_value = server
        self.guard(patch.object(app, "Engine"))
        self.guard(patch.object(app, "_start_scheduler"))
        self.guard(patch("nc.remote.RemoteAccess"))
        ui = self.guard(patch.object(app, "App")).return_value
        ui.token = "old"
        event = app.threading.Event()
        self.guard(patch.object(event, "wait", side_effect=KeyboardInterrupt))
        self.guard(patch.object(app, "threading")).Event.return_value = event
        path = instance.instance_file(demo=True)
        server.shutdown.side_effect = lambda: self.assertEqual(json.loads(path.read_text())["token"], "old")

        def release_port():
            self.assertFalse(path.exists())
            with patch.object(os, "getpid", return_value=123456):
                instance.write_instance(8766, "new", app.VERSION, demo=True)
            # Simulate a pending save callback from the retiring HTTP server.
            ui.on_config_saved({})

        server.server_close.side_effect = release_port
        with patch("sys.argv", ["app.py", "--demo", "--no-browser"]), patch.object(os, "_exit") as exit_app:
            app.main()
        exit_app.assert_called_once_with(0)
        self.assertEqual(json.loads(path.read_text())["token"], "new")

    def test_unattended_first_start_does_not_use_template_endpoints(self):
        self.profile.parent.mkdir()
        self.profile.with_name("config.example.json").write_text(json.dumps({
            "devices": [{"role": "BB", "host": "192.0.2.1"}],
            "schedule": {"enabled": True},
        }), encoding="utf-8")
        with patch("sys.argv", ["app.py", "--auto-check"]), patch.object(app, "Engine"):
            self.assertEqual(app.main(), 0)
        cfg = json.loads(self.profile.read_text(encoding="utf-8"))
        self.assertEqual(cfg["devices"], [])
        self.assertFalse(cfg["schedule"]["enabled"])
        self.credentials.assert_not_called()
        self.store.assert_not_called()

    def test_broken_backup_stops_before_credentials_and_explains_recovery(self):
        from nc.config import BACKUP_NAME

        backup = self.root / BACKUP_NAME
        backup.write_bytes(b"broken")
        for args in (["--auto-check"], []):
            with self.subTest(args=args), patch("sys.argv", ["app.py", *args]), self.assertLogs(level="ERROR") as logs:
                self.assertEqual(app.main(), 1)
                self.assertIn("설정 사본", logs.output[-1])
                self.assertFalse(self.profile.exists())
                self.assertEqual(backup.read_bytes(), b"broken")
                self.assertEqual(self.dialog.call_count, 0 if args else 1)
        self.credentials.assert_not_called()
        self.store.assert_not_called()


class AutoCheckStartup(TemporaryProfile):
    def setUp(self):
        super().setUp()
        self.config = {"schedule": {"enabled": True, "background": True, "interval_minutes": 60},
                       "devices": [{"enabled": True, "host": "192.0.2.1"}]}
        self.guard(patch.object(app, "base_dirs", return_value=(self.root, self.root)))
        self.guard(patch.object(app, "RotatingFileHandler", return_value=logging.NullHandler()))
        self.guard(patch.object(logging, "basicConfig"))
        self.guard(patch.object(app, "migrate_old_config"))
        self.guard(patch.object(app, "ConfigStore")).return_value.get.return_value = self.config
        self.credentials = self.guard(patch.object(app, "CredentialStore"))
        self.store = self.guard(patch.object(app, "open_store"))
        self.dialog = self.guard(patch.object(app, "message_box"))
        self.sync = self.guard(patch.object(wintask, "sync"))
        self.owner = self.guard(patch.object(wintask, "_task_folder", return_value=None))
        self.engine = self.guard(patch.object(app, "Engine"))

    def test_empty_roster_skips_unattended_check_before_opening_data_or_credentials(self):
        for devices in ([], [{"enabled": False, "host": "192.0.2.1"}], [{"enabled": True, "host": ""}]):
            self.config["devices"] = devices
            with patch("sys.argv", ["app.py", "--auto-check"]):
                self.assertEqual(app.main(), 0)
            self.credentials.assert_not_called()
            self.store.assert_not_called()
            self.engine.assert_not_called()

    def test_foreign_task_skips_unattended_check_before_opening_data_or_credentials(self):
        self.owner.return_value = self.root / "other"
        with patch.object(wintask.sys, "platform", "win32"), patch("sys.argv", ["app.py", "--auto-check"]):
            self.assertEqual(app.main(), 0)
        self.credentials.assert_not_called()
        self.store.assert_not_called()
        self.engine.assert_not_called()
        self.sync.assert_not_called()

    def test_stale_background_task_skips_before_opening_data_or_credentials(self):
        self.config["schedule"]["background"] = False
        with patch("sys.argv", ["app.py", "--auto-check"]):
            self.assertEqual(app.main(), 0)
        self.credentials.assert_not_called()
        self.store.assert_not_called()
        self.engine.assert_not_called()

    def test_demo_retry_never_reregisters_production_task(self):
        self.store.return_value.list_runs.return_value = [{"trigger": "auto", "started": time.time()}]
        with patch("sys.argv", ["app.py", "--demo", "--auto-check"]):
            self.assertEqual(app.main(), 0)
        self.sync.assert_not_called()
        self.engine.return_value.run_bounded.assert_not_called()

    def test_masking_credentials_load_before_legacy_database_migration(self):
        def check_before_migration(data_dir):
            self.credentials.return_value.load_saved.assert_called_once_with(list(app.CREDENTIAL_PROFILES))
            raise KeyUnavailable("missing")

        self.store.side_effect = check_before_migration
        with patch("sys.argv", ["app.py", "--check-once"]), self.assertLogs(level="ERROR"):
            self.assertEqual(app.main(), 1)

    def test_key_failure_is_nonzero_and_unattended_jobs_never_open_dialogs(self):
        self.store.side_effect = KeyUnavailable("missing")
        for mode in ("--auto-check", "--check-once", "--no-browser"):
            with self.subTest(mode=mode), patch("sys.argv", ["app.py", mode]), self.assertLogs(level="ERROR") as logs:
                self.assertEqual(app.main(), 1)
                self.assertIn("db.key", logs.output[0])
        self.dialog.assert_not_called()
        self.engine.assert_not_called()
        with patch("sys.argv", ["app.py"]), self.assertLogs(level="ERROR"):
            self.assertEqual(app.main(), 1)
        self.dialog.assert_called_once()


class SchedulerOwnership(TemporaryProfile):
    def setUp(self):
        super().setUp()
        from tests.test_schedule import make_engine

        self.engine = make_engine(self.root, {"enabled": True, "interval_minutes": 30,
                                              "align_to_clock": False, "background": True})
        self.addCleanup(self.engine.store._db.close)
        self.addCleanup(self.engine.stop)
        self.client = app.App(self.engine, self.root)
        self.engine.start_scheduler = Mock()

    def test_immediate_opt_in_uses_full_interval_before_first_scheduler_iteration(self):
        cfg = self.engine.cfg.get()
        cfg["schedule"].update(enabled=False, interval_minutes=60, align_to_clock=False)
        self.engine.cfg.save(cfg)
        self.assertIsNotNone(self.engine.run_blocking("manual"))
        # The window can be restarted and a settings POST handled before the
        # native task probe and first scheduler iteration have run.
        with patch("nc.engine.threading.Thread.start"):
            app.Engine.start_scheduler(self.engine)
        cfg["schedule"]["enabled"] = True
        saved = self.engine.cfg.save(cfg)
        now = time.time()
        self.assertEqual(self.engine._plan_next(now, saved["schedule"]), now + 3600)

    def test_wait_for_owner_pause_manual_allowed_and_resume_after_removal(self):
        before = self.engine.cfg.get()
        foreign = self.root / "previous"
        with patch.object(wintask.sys, "platform", "win32"):
            sync = app._start_scheduler(self.client, demo=False)
            self.assertIsNone(self.engine._begin_run("auto"), "automatic admission before ownership check")
            self.engine.next_run = time.time() - 1
            with patch.object(wintask, "_task_folder", return_value=foreign):
                sync().join(5)
            self.assertTrue(self.client.background["paused_by_other_installation"])
            self.assertIsNone(self.engine.status()["next_run"])
            with patch.object(self.engine._wake, "wait"), patch.object(self.engine, "start_check") as submit:
                self.engine._scheduler_step()
                submit.assert_not_called()
            self.assertIsNone(self.engine._begin_run("auto"))
        self.assertIsNotNone(self.engine.run_blocking("manual"))
        self.assertEqual([run["trigger"] for run in self.engine.store.list_runs()], ["manual"])
        with patch.object(wintask.sys, "platform", "win32"):
            with patch.object(wintask, "_task_folder", side_effect=OSError("query unavailable")):
                sync().join(5)
            self.assertTrue(self.client.background["ownership_unknown"])
            self.assertIsNone(self.engine._begin_run("auto"))
            owner = Path(wintask.launch_command()[2]).resolve()
            with patch.object(wintask, "_task_folder", side_effect=[None, owner]), \
                    patch.object(wintask, "_schtasks", return_value=subprocess.CompletedProcess([], 0)) as cmd:
                sync().join(5)
            self.assertEqual(cmd.call_args.args[0], "/Create")
            self.assertTrue(self.client.background["registered"])
            self.assertFalse(self.client.background.get("paused_by_other_installation"))
        self.assertEqual(self.engine.cfg.get(), before)
        self.assertIsNotNone(self.engine.run_blocking("auto"))

    def test_demo_and_non_windows_keep_local_scheduling(self):
        for platform, demo in (("win32", True), ("darwin", False)):
            with self.subTest(platform=platform, demo=demo), patch.object(wintask.sys, "platform", platform), \
                    patch.object(wintask, "_schtasks") as tasks:
                sync = app._start_scheduler(self.client, demo=demo)
                worker = sync()
                if worker:
                    worker.join(5)
                tasks.assert_not_called()
                self.assertFalse(self.engine.schedule_paused_reason)

    def test_missing_old_folder_warns_without_deleting_the_task(self):
        xml = wintask.build_xml(60, True, "NetcheckCenter.exe", "--auto-check", str(self.root / "deleted"))
        query = subprocess.CompletedProcess([], 0, stdout=xml.encode("utf-16"))
        with patch.object(wintask.sys, "platform", "win32"), patch.object(wintask, "_schtasks", return_value=query) as tasks:
            status = wintask.sync(self.engine.cfg.get()["schedule"])
        self.assertTrue(status["ownership_unknown"])
        self.assertIn(wintask.TASK_NAME, status["message"])
        self.assertIn("작업 스케줄러 라이브러리", status["message"])
        tasks.assert_called_once_with("/Query", "/TN", wintask.TASK_NAME, "/XML")


class WindowsTaskDeletion(unittest.TestCase):
    def test_other_install_or_unidentified_task_is_never_replaced_or_deleted(self):
        with tempfile.TemporaryDirectory() as other:
            xml = wintask.build_xml(60, True, "NetcheckCenter.exe", "--auto-check", other)
            for enabled in (True, False):
                for payload in (xml.encode("utf-16"), b"<Task/>"):
                    with self.subTest(enabled=enabled, payload=payload[:8]), \
                            patch.object(wintask.sys, "platform", "win32"), \
                            patch.object(wintask, "_schtasks", return_value=subprocess.CompletedProcess(
                                [], 0, stdout=payload)) as command:
                        result = wintask.sync({"enabled": enabled})
                        self.assertFalse(result["ok"])
                        self.assertTrue(result["message"])
                        flag = "ownership_unknown" if payload == b"<Task/>" else "paused_by_other_installation"
                        self.assertTrue(result.get(flag))
                        self.assertTrue(command.called)
                        self.assertTrue(all(call.args[0] == "/Query" for call in command.call_args_list))

    def simulate(self, *results):
        with patch.object(wintask.sys, "platform", "win32"), patch.object(
            wintask, "_schtasks", side_effect=results,
        ) as command:
            status = wintask.sync({"enabled": True, "background": False})
            self.assertEqual(command.call_count, len(results))
            return status

    def test_deletion_failure_is_reported(self):
        xml = wintask.build_xml(60, True, *wintask.launch_command())
        query = subprocess.CompletedProcess([], 0, stdout=xml.encode("utf-16"))
        failed = subprocess.CompletedProcess([], 1, stderr=b"denied")
        with self.assertLogs("netcheck", level="WARNING"):
            status = self.simulate(query, failed)
        self.assertFalse(status["ok"])
        self.assertTrue(status["registered"])
        self.assertIn("denied", status["message"])
        success = subprocess.CompletedProcess([], 0)
        with self.assertLogs("netcheck", level="WARNING"):
            self.assertFalse(self.simulate(query, success, query)["ok"])
        deleted = self.simulate(query, success, subprocess.CompletedProcess([], 1), success)
        self.assertTrue(deleted["ok"])
        self.assertFalse(deleted["registered"])

    def test_query_failure_is_distinct_from_task_absence(self):
        failed = subprocess.CompletedProcess([], 1, stderr=b"query failed")
        absent = self.simulate(failed, subprocess.CompletedProcess([], 0, stdout=b'"other","N/A","Ready"'))
        self.assertTrue(absent["ok"])
        self.assertFalse(absent["registered"])
        existing = subprocess.CompletedProcess([], 0, stdout=b'"\\NetcheckCenter AutoCheck","N/A","Ready"')
        with self.assertLogs("netcheck", level="WARNING"):
            self.assertFalse(self.simulate(failed, failed)["ok"])
            self.assertFalse(self.simulate(failed, existing)["ok"])
