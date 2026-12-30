"""Installed desktop behavior. No test launches an actual user's browser."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from nc import desktop_browser, desktop_guard, desktop_shell
from nc.desktop_shell import BrowserTabs, ProfileGuard, TrayIcon


class BrowserTests(unittest.TestCase):
    def setUp(self):
        self.make_url = Mock(side_effect=lambda: "http://127.0.0.1:4000/#ticket=t" + str(self.make_url.call_count))
        self.tabs = BrowserTabs(self.make_url)
        self.clock = SimpleNamespace(monotonic=Mock(return_value=0))
        self.enterContext(patch.object(desktop_browser, "time", self.clock))
        self.open = self.enterContext(patch.object(desktop_browser.webbrowser, "open", return_value=True))
        self.activate = self.enterContext(patch.object(desktop_browser, "_activate_tab", return_value=True))

    def test_relaunch_selects_same_label_and_does_not_issue_another_ticket(self):
        self.assertRegex(self.tabs.marker, r"^[0-9a-f]{16}$")
        self.assertTrue(self.tabs.open())
        self.open.assert_called_once_with(f"http://127.0.0.1:4000/#ticket=t1&window={self.tabs.marker}")
        self.assertTrue(self.tabs.open())  # double-click during the first tab's startup
        self.activate.assert_not_called()
        self.clock.monotonic.return_value = 4
        self.assertTrue(self.tabs.open())
        self.activate.assert_called_once_with(f"[NC-{self.tabs.marker}]")
        self.make_url.assert_called_once_with()
        self.open.assert_called_once()

    def test_absent_tab_and_accessibility_timeout_each_open_one_fresh_ticket(self):
        self.activate.side_effect = [False, subprocess.TimeoutExpired("powershell", 5)]
        for t in (0, 4, 8):
            self.clock.monotonic.return_value = t
            self.assertTrue(self.tabs.open())
        self.assertEqual(self.make_url.call_count, 3)
        self.assertEqual(self.open.call_count, 3)
        self.assertIn("#ticket=t3&window=", self.open.call_args.args[0])

    def test_closed_during_search_prevents_fallback(self):
        self.tabs.open()
        self.clock.monotonic.return_value = 4
        self.activate.side_effect = lambda _label: self.tabs.close()
        self.assertFalse(self.tabs.open())
        self.assertFalse(self.tabs.open())
        self.open.assert_called_once()

    def test_failed_launch_does_not_log_ticket_or_suppress_retry(self):
        self.open.side_effect = [OSError("ticket=t1"), False, True]
        with self.assertLogs("netcheck", level="WARNING") as logs:
            self.assertFalse(self.tabs.open())
        self.assertNotIn("ticket", str(logs.output))
        self.assertFalse(self.tabs.open())
        self.assertTrue(self.tabs.open())
        self.assertEqual(self.open.call_count, 3)

    def test_accessibility_only_accepts_candidate_window(self):
        with patch.dict(os.environ, {"SystemRoot": "X:/Windows"}), \
                patch.object(subprocess, "run", return_value=SimpleNamespace(stdout=b"90\r\n", returncode=0)) as probe:
            self.assertIsNone(desktop_browser._choose_inactive_tab([22], "[NC-label]"))
            self.assertEqual(desktop_browser._choose_inactive_tab([22, 90], "[NC-label]"), 90)
            self.assertEqual(probe.call_args.kwargs["env"]["NC_TAB_MARKER"], "[NC-label]")
            self.assertNotIn("ticket=", str(probe.call_args.args))
            self.assertEqual(probe.call_args.kwargs["creationflags"], 0x08000000)


class ProfileTests(unittest.TestCase):
    def test_profile_identity_precedes_profile_creation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            name = desktop_guard._object_name(root / "production", "A")
            self.assertTrue(name.startswith("Global\\NetcheckCenter."))
            self.assertNotIn(str(root), name)
            self.assertEqual(name, desktop_guard._object_name(root / "old" / ".." / "production", "A"))
            self.assertNotEqual(name, desktop_guard._object_name(root / "production", "B"))
            self.assertNotEqual(name, desktop_guard._object_name(root / "demo", "A"))
            self.assertEqual(list(root.iterdir()), [])

    def test_foreign_windows_object_is_rejected(self):
        security = Mock()
        security.ConvertSidToStringSid.return_value = "S-1-5-21-999"
        with patch.dict(sys.modules, {"win32security": security}), self.assertRaises(PermissionError):
            desktop_guard._verify_owner(123, "S-1-5-21-123")

    @unittest.skipUnless(sys.platform == "win32", "Windows native IPC")
    def test_real_cross_process_ack_refusal_and_graceful_handoff(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            active = ProfileGuard(root / "production")
            other = ProfileGuard(root / "demo")
            opened, stop, idle = threading.Event(), threading.Event(), threading.Event()
            program = """
from pathlib import Path
import sys
from nc.desktop_guard import ProfileGuard
client = ProfileGuard(Path(sys.argv[1]) / 'production')
try:
    assert not client.acquire()
    if sys.argv[2] == 'open':
        assert client.request_open(timeout=5)
    elif sys.argv[2] == 'busy':
        assert not client.request_stop(timeout=5)
        assert not client.owner
    else:
        assert client.request_stop(timeout=5) and client.owner
finally:
    client.close()
"""
            cmd = [sys.executable, "-c", program, str(root)]
            try:
                self.assertTrue(active.acquire())
                self.assertTrue(other.acquire())
                active.listen(lambda: opened.set() or True, lambda: idle.is_set() and (stop.set() or True))
                subprocess.run(cmd + ["open"], timeout=10, check=True)
                self.assertTrue(opened.is_set())
                subprocess.run(cmd + ["busy"], timeout=10, check=True)
                self.assertFalse(stop.is_set())
                idle.set()
                with subprocess.Popen(cmd + ["handoff"]) as client:
                    self.assertTrue(stop.wait(8))
                    active.close()
                    self.assertEqual(client.wait(timeout=8), 0)
                self.assertEqual(list(root.iterdir()), [])
            finally:
                active.close()
                other.close()


class TrayTests(unittest.TestCase):
    def test_packaged_probe_has_the_same_window_and_message_contract(self):
        from tests import windows_tray_probe
        for name in ("WINDOW_CLASS", "OPEN", "QUIT", "STATUS"):
            self.assertEqual(getattr(windows_tray_probe, name), getattr(desktop_shell, name))

    def test_hidden_window_reregisters_after_explorer_restart_and_removes_icon(self):
        gui = Mock(NIM_ADD=1, NIM_DELETE=2, NIM_MODIFY=3, NIF_MESSAGE=1, NIF_ICON=2, NIF_TIP=4)
        gui.RegisterWindowMessage.return_value = 8000
        gui.CreateWindowEx.return_value = 55
        gui.LoadImage.return_value = 5
        constants = SimpleNamespace(WS_EX_TOOLWINDOW=1, WS_POPUP=2, SM_CXSMICON=3, SM_CYSMICON=4,
                                    LR_LOADFROMFILE=5, IMAGE_ICON=6, WM_CLOSE=7, WM_DESTROY=8, WM_COMMAND=9)
        tray = TrayIcon(Path("icon.ico"), Mock(), Mock(), Mock())
        steps = iter(["start", "restart", "stop"])

        def pump():
            state = next(steps)
            if state == "restart":
                gui.WNDCLASS.return_value.lpfnWndProc(55, 8000, 0, 0)
            if state == "stop":
                tray._closed.set()
                return 1
            return 0

        gui.PumpWaitingMessages.side_effect = pump
        with patch.dict(sys.modules, {"win32con": constants, "win32gui": gui, "win32api": Mock(),
                                      "pywintypes": SimpleNamespace(error=OSError)}):
            tray._run()
        self.assertEqual([c.args[0] for c in gui.Shell_NotifyIcon.call_args_list], [1, 1, 2])
        gui.ShowWindow.assert_not_called()
        gui.DestroyIcon.assert_called_once_with(5)
        gui.DestroyWindow.assert_called_once_with(55)
        tray.on_failure.assert_not_called()

    def test_registration_loss_notifies_only_after_ready(self):
        failure = Mock()
        tray = TrayIcon(Path("icon.ico"), Mock(), Mock(), failure)
        with patch.object(tray, "_pump"):
            tray._run()
        failure.assert_not_called()
        tray = TrayIcon(Path("icon.ico"), Mock(), Mock(), failure)
        with patch.object(tray, "_pump", side_effect=tray._ready.set):
            tray._run()
        failure.assert_called_once_with()

    def test_unknown_and_post_close_menu_messages_are_ignored(self):
        opened, quit_requested = threading.Event(), threading.Event()
        tray = TrayIcon(Path("icon.ico"), opened.set, quit_requested.set, Mock())
        tray._invoke(999)
        self.assertFalse(opened.is_set() or quit_requested.is_set())
        tray._invoke(desktop_shell.OPEN)
        self.assertTrue(opened.wait(2))
        tray.close()
        tray._invoke(desktop_shell.QUIT)
        self.assertFalse(quit_requested.is_set())

    @unittest.skipUnless(sys.platform == "win32", "Windows notification area")
    def test_native_menu_owner_and_commands_when_shell_available(self):
        import win32gui
        from tests.windows_tray_probe import available, find, open_window, quit_program

        if not available():
            self.skipTest("no interactive Windows shell")
        opened, quit_requested, lost = threading.Event(), threading.Event(), threading.Event()
        tray = TrayIcon(Path(__file__).parents[1] / "web" / "icon.ico", opened.set, quit_requested.set, lost.set)
        try:
            self.assertTrue(tray.start())
            hwnd = find(os.getpid())
            open_window(hwnd)
            self.assertTrue(opened.wait(2))
            win32gui.PostMessage(hwnd, win32gui.RegisterWindowMessage("TaskbarCreated"), 0, 0)
            self.assertEqual(find(os.getpid()), hwnd)
            quit_program(hwnd)
            self.assertTrue(quit_requested.wait(2))
            self.assertFalse(lost.is_set())
        finally:
            tray.close()
        self.assertFalse(win32gui.IsWindow(hwnd))
