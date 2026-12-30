"""Safe, local checks for installer input and release identity.

Windows also compiles/runs tools/installer-policy-tests.cs during packaging.
These tests do not install programs, execute an installer or contact GitHub.
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree

from tests import windows_installed_lifecycle as lifecycle

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "build-installer.ps1"


class InstalledChecks(unittest.TestCase):
    def test_uninstall_evidence_does_not_publish_arbitrary_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp)
            (folder / "unins000.exe").touch()
            (folder / "local-name").mkdir()
            (folder / "local-name" / "private.txt").touch()
            (folder / "local-name" / "example.pyc").touch()
            self.assertEqual(lifecycle.remaining_files(folder),
                             {"unins000.exe": 1, "directory": 1, "other": 1, "bytecode": 1})

    def test_tray_fallback_requires_confirmed_absent_or_foreign_shell(self):
        mode = lifecycle.tray_mode
        self.assertEqual(mode(None, [], False), "no-shell-interactive-test-required")
        self.assertEqual(mode(42, [42], False), "different-user-shell-interactive-test-required")
        for shell in (None, 42, 99):
            self.assertEqual(mode(shell, [42], True), "probe")
        with self.assertRaises(AssertionError):
            mode(99, [42], False)
        with self.assertRaises(AssertionError):
            mode(42, [42], None)

    def listener(self, extra):
        def netstat(command, **options):
            output = ("TCP 127.0.0.1:54123 0.0.0.0:0 LISTENING 91\r\n"
                      "TCP 127.0.0.1:54123 127.0.0.1:50402 ESTABLISHED 91\r\n"
                      "UDP 0.0.0.0:5353 *:* 23\r\n" + extra)
            if "-p" in command and "tcp" in command:
                output = "\r\n".join(row for row in output.splitlines() if "[" not in row)
            return output.encode("ascii")

        with patch.dict(os.environ, WINDIR="C:/Windows"), \
                patch.object(subprocess, "check_output", side_effect=netstat), \
                patch.object(lifecycle, "image", return_value="app"):
            return lifecycle.verify_listener("http://127.0.0.1:54123/", "app")

    def test_only_loopback_listener_for_the_installed_process(self):
        for address, remote in (("0.0.0.0", "0.0.0.0"), ("[::]", "[::]"), ("[::1]", "[::]")):
            with self.subTest(address=address), self.assertRaisesRegex(AssertionError, "additional"):
                self.listener(f"TCP {address}:7777 {remote}:0 LISTENING 91")
        self.assertEqual(self.listener("TCP [::1]:54123 [::]:0 LISTENING 22"), 91)

    def test_hidden_tray_and_unrelated_browser_windows_are_allowed(self):
        gui, process = Mock(), Mock()
        gui.EnumWindows.side_effect = lambda visit, arg: [visit(hwnd, arg) for hwnd in (11, 12)]
        process.GetWindowThreadProcessId.side_effect = lambda hwnd: (1, 91 if hwnd == 11 else 92)
        with patch.dict(sys.modules, win32gui=gui, win32process=process, pywintypes=Mock(error=OSError)):
            gui.IsWindowVisible.side_effect = lambda hwnd: hwnd == 12
            lifecycle.verify_no_main_window(91)
            gui.IsWindowVisible.side_effect = lambda hwnd: True
            with self.assertRaisesRegex(AssertionError, "visible"):
                lifecycle.verify_no_main_window(91)
            vanished = OSError()
            vanished.winerror = 1400
            process.GetWindowThreadProcessId.side_effect = [vanished, (1, 92)]
            lifecycle.verify_no_main_window(91)

    def test_windows_console_subsystem_fails_even_without_visible_window(self):
        with tempfile.TemporaryDirectory() as temp:
            exe = pathlib.Path(temp) / "NetcheckCenter.exe"
            header = bytearray(512)
            header[:2] = b"MZ"
            header[60] = 128
            header[128:132] = b"PE\0\0"
            header[148] = 240
            header[152:154] = b"\x0b\x02"
            header[220] = 2
            exe.write_bytes(header)
            lifecycle.verify_windowed(exe)
            header[220] = 3
            exe.write_bytes(header)
            with self.assertRaisesRegex(AssertionError, "console"):
                lifecycle.verify_windowed(exe)


class InstallerIdentity(unittest.TestCase):
    def test_current_user_identity_is_shared_with_shortcuts_and_release(self):
        runtime = (ROOT / "nc" / "desktop_runtime.py").read_text(encoding="utf-8")
        installer = (ROOT / "tools" / "windows-installer.iss").read_text(encoding="utf-8-sig")
        publish = (ROOT / "tools" / "publish_qualified_release.ps1").read_text(encoding="utf-8")
        for key, name in (("Product", "PRODUCT"), ("ProductId", "APP_ID")):
            value = re.search(r'^' + name + r'\s*=\s*"([^"]+)"', runtime, re.M).group(1)
            installer = installer.replace("{#" + key + "}", value)
            self.assertIn("'" + value + "'", publish)
        self.assertIn("AppId={{969A3027-D721-4F84-B212-D82FEEBF6D33}", installer)
        self.assertIn(r"DefaultDirName={localappdata}\Programs\NetcheckCenter", installer)
        self.assertIn("PrivilegesRequired=lowest", installer)
        self.assertNotIn("PrivilegesRequiredOverridesAllowed", installer)
        model = re.search(r'^MODEL_ID\s*=\s*"([^"]+)"', runtime, re.M).group(1)
        for location in ("userprograms", "userdesktop"):
            shortcut = next(line for line in installer.splitlines() if line.startswith('Name: "{' + location + '}'))
            self.assertIn('AppUserModelID: "' + model + '"', shortcut)
        manifest = ElementTree.parse(ROOT / "tools" / "download-launcher.manifest")
        request = manifest.find(".//{*}requestedExecutionLevel")
        self.assertEqual(request.get("level"), "asInvoker")
        self.assertEqual(request.get("uiAccess"), "false")


@unittest.skipUnless(shutil.which("pwsh") and shutil.which("git") and (ROOT / ".git").exists(),
                     "PowerShell and a source checkout are required")
class PackagingAdmission(unittest.TestCase):
    def test_reject_legacy_payload_stale_head_and_runtime_data_before_compilation(self):
        checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        with tempfile.TemporaryDirectory(prefix="netcheck input ") as work:
            root = pathlib.Path(work)
            payload, output = root / "payload", root / "out"
            web = payload / "_internal" / "web"
            web.mkdir(parents=True)
            output.mkdir()
            for path in (web / "index.html", web / "app.js", web.parent / "base_library.zip", payload / "NetcheckCenter.exe"):
                path.touch()
            compiler = root / "trap.ps1"
            trap = root / "invoked"
            compiler.write_text("Set-Content -LiteralPath (Join-Path $PSScriptRoot 'invoked') -Value 1\nexit 27\n")
            manifest = web.parent / "build-info.json"
            for packaged, commit, text in (
                (False, checkout, "Missing installed-profile build identity"),
                (True, "invalid", "Missing installed-profile build identity"),
                (True, "0" * 40, "Payload does not match this checkout"),
                (True, checkout, "clean installed-profile build directory"),
                (True, checkout, "linked or user-owned files"),
            ):
                with self.subTest(text=text, commit=commit):
                    manifest.write_text(json.dumps({
                        "version": "1.10.0", "commit": commit,
                        "capabilities": {"installed_web": packaged},
                    }))
                    if "clean" in text:
                        (payload / "data").mkdir()
                    elif "linked" in text:
                        (payload / "data").rmdir()
                        (web.parent / "db.key").touch()
                    stale = [output / name for name in
                             ("NetcheckCenter.exe", "NetcheckCenter.build.json", "NetcheckCenter.exe.sha256")]
                    for path in stale:
                        path.write_text("old")
                    result = subprocess.run(
                        ["pwsh", "-NoProfile", "-File", str(SCRIPT), "-Payload", str(payload),
                         "-OutputDirectory", str(output), "-Compiler", str(compiler)],
                        cwd=ROOT, text=True, capture_output=True, errors="replace", timeout=45,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(text, result.stderr + result.stdout)
                    self.assertFalse(trap.exists())
                    self.assertFalse(any(path.exists() for path in stale))


if __name__ == "__main__":
    unittest.main()
