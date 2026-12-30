"""Exercise packaged/source startup targets and failed builds on Windows.

    python tests/windows_autostart_check.py

-Check must compute a target without creating a COM shortcut. Native registration
is blocked in the child process so this regression is safe against old scripts.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


@unittest.skipUnless(sys.platform == "win32", "Windows PowerShell packaging regression")
class StartupTargets(unittest.TestCase):
    def check_target(self, script):
        command = ("$ErrorActionPreference = 'Stop'; "
                   "$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                   "function New-Object { throw 'COM registration forbidden during -Check' }; "
                   f"& {ps_quote(script)} -Check")
        run = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return json.loads(run.stdout.strip().lstrip("\ufeff"))

    def test_packaged_script_targets_exe_beside_it_in_path_with_spaces(self):
        with tempfile.TemporaryDirectory(prefix="nc startup ") as tmp:
            package = Path(tmp) / "배포 폴더"
            package.mkdir()
            script = package / "install_autostart.ps1"
            shutil.copyfile(ROOT / "tools" / script.name, script)
            exe = package / "NetcheckCenter.exe"
            exe.write_bytes(b"startup target only; not executed")
            got = self.check_target(script)
            self.assertEqual(Path(got["target"]).resolve(), exe.resolve())
            self.assertEqual(Path(got["working_directory"]).resolve(), package.resolve())
            self.assertEqual(got["arguments"], "--minimized")
            self.assertTrue(got["packaged"])

    def test_source_script_targets_app_in_parent_of_tools(self):
        with tempfile.TemporaryDirectory(prefix="nc source ") as tmp:
            source = Path(tmp)
            tools = source / "tools"
            tools.mkdir()
            script = tools / "install_autostart.ps1"
            shutil.copyfile(ROOT / "tools" / script.name, script)
            app = source / "app.py"
            app.write_text("# source target only\n", encoding="utf-8")
            got = self.check_target(script)
            self.assertEqual(Path(got["working_directory"]).resolve(), source.resolve())
            self.assertEqual(Path(got["target"]).name.lower(), "pythonw.exe")
            arguments = got["arguments"]
            suffix = '" --minimized'
            self.assertTrue(arguments.startswith('"') and arguments.endswith(suffix), arguments)
            # TEMP can use an 8.3 alias while PowerShell resolves the long path.
            self.assertEqual(Path(arguments[1:-len(suffix)]).resolve(), app.resolve())
            self.assertFalse(got["packaged"])

    def test_failed_pyinstaller_does_not_reuse_stale_artifacts(self):
        with tempfile.TemporaryDirectory(prefix="nc failed build ") as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            script = root / "tools" / "build_exe.ps1"
            shutil.copyfile(ROOT / "tools" / script.name, script)
            stale = root / "dist" / "NetcheckCenter" / "NetcheckCenter.exe"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(b"old executable")
            archive = root / "old.zip"
            archive.write_bytes(b"old archive")
            (root / "app.py").write_text('VERSION = "0.0-test"\n', encoding="utf-8")
            fakebin = root / "fakebin"
            fakebin.mkdir()
            (fakebin / "python.cmd").write_text("@echo off\r\nexit /b 17\r\n", encoding="ascii")
            env = dict(os.environ, PATH=str(fakebin) + os.pathsep + os.environ["PATH"], GITHUB_SHA="a" * 40)
            run = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                                  "-SkipInstall", "-BuildOnly", "-ArchivePath", str(archive)],
                                 cwd=root, env=env, capture_output=True, text=True, errors="replace", timeout=30)
            self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertFalse(stale.exists(), "failed build retained an executable that could be mistaken for fresh output")
            self.assertFalse(archive.exists(), "failed build retained an old ZIP")


@unittest.skipUnless(sys.platform == "win32", "Windows field verifier provenance regression")
class FieldVerifierProvenance(unittest.TestCase):
    def test_unsupported_packages_are_rejected_before_any_probe_side_effect(self):
        # A fake executable can never contact devices or a user's vault. Traps
        # also record attempts to create probe folders, launch children, or use
        # COM, so cleanup cannot hide premature mutation by an old verifier.
        valid = {"version": "1.6.19-rc2", "commit": "a" * 40,
                 "capabilities": {"demo_credentials_memory_only": True}}
        cases = {
            "missing_metadata": None,
            "invalid_json": "{invalid JSON",
            "legacy_without_capability": {"version": "1.6.18", "commit": "a" * 40},
            "disabled_capability": {**valid, "capabilities": {"demo_credentials_memory_only": False}},
            "string_is_not_boolean": {**valid, "capabilities": {"demo_credentials_memory_only": "true"}},
            "number_is_not_boolean": {**valid, "capabilities": {"demo_credentials_memory_only": 1}},
            "malformed_capabilities": {**valid, "capabilities": [{"demo_credentials_memory_only": True}]},
            "invalid_version": {**valid, "version": "not a version"},
            "missing_commit": {key: value for key, value in valid.items() if key != "commit"},
            "invalid_commit": {**valid, "commit": "z" * 40},
        }
        for name, metadata in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory(prefix="nc verifier provenance ") as tmp:
                directory = Path(tmp)
                runtime = directory / "_internal"
                runtime.mkdir()
                exe = directory / "NetcheckCenter.exe"
                exe.write_bytes(b"old or unsupported executable; must never be launched")
                if metadata is not None:
                    body = metadata if isinstance(metadata, str) else json.dumps(metadata)
                    (runtime / "build-info.json").write_text(body, encoding="utf-8")
                marker = directory / "side-effect-attempt.txt"
                evidence = directory / "evidence.json"
                script = ROOT / "tools" / "verify_windows_task.ps1"
                trap = (f"[IO.File]::WriteAllText({ps_quote(marker)}, $MyInvocation.MyCommand.Name); "
                        "throw 'Probe side effects forbidden for unsupported package'")
                command = ("$ErrorActionPreference = 'Stop'; "
                           "$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "
                           f"function New-Item {{ {trap} }}; "
                           f"function Start-Process {{ {trap} }}; "
                           f"function New-Object {{ {trap} }}; "
                           f"try {{ & {ps_quote(script)} -ExePath {ps_quote(exe)} -OutputPath {ps_quote(evidence)}; "
                           "exit $LASTEXITCODE } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }")
                run = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
                                     capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
                self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn("Unsupported validation package: memory-only demo credentials capability and valid build identity are required.",
                              run.stdout + run.stderr)
                self.assertFalse(marker.exists(), "verifier attempted a probe side effect before rejecting the package")
                self.assertFalse(evidence.exists(), "provenance rejection must happen before probe evidence creation")


if __name__ == "__main__":
    unittest.main(verbosity=2)
