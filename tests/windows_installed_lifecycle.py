"""End-to-end fixture for an isolated, temporary, non-admin Windows logon.

Two distribution EXEs, the test driver and a ZIP-era data generator are staged.
The child process has no access to Python application sources via PYTHONPATH.
Launch requests are routed by the Python browser preference to an in-memory
handoff, then opened in actual Microsoft Edge. No launch URL is logged.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import queue
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from . import windows_tray_probe as tray
else:
    import windows_tray_probe as tray

REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{969A3027-D721-4F84-B212-D82FEEBF6D33}_is1"
SILENT = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
TITLE = "Netcheck Center"
TEST_SITE = "검증 센터 123"


def check(condition, reason):
    if not condition:
        raise AssertionError(reason)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest().upper()


def wait_for(fn, label, timeout=35):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = fn()
        if result:
            return result
        time.sleep(.15)
    raise AssertionError(label)


def capture(port, nonce, url):
    # BROWSER launches this short-lived helper as the disposable user. Never
    # navigate to a URL outside the installed process's loopback listener.
    if not re.fullmatch(r"http://127\.0\.0\.1:\d+/#ticket=[\w-]{43}&window=[a-f0-9]{16}", url):
        return 2
    with socket.create_connection(("127.0.0.1", int(port)), timeout=5) as client:
        client.sendall((nonce + " " + url).encode("ascii"))
    return 0


@contextmanager
def launches():
    token = secrets.token_hex(24)
    urls = queue.Queue()
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(.5)
        end = threading.Event()

        def collect():
            while not end.is_set():
                try:
                    with server.accept()[0] as client:
                        client.settimeout(3)
                        value = client.makefile("rb").read(2048).decode("ascii")
                        if value.startswith(token + " http://127.0.0.1:"):
                            urls.put(value.split(" ", 1)[1])
                except (OSError, ValueError):
                    continue

        reader = threading.Thread(target=collect, daemon=True)
        reader.start()
        env = dict(os.environ, CI="true")
        env["BROWSER"] = ('"' + Path(sys.executable).as_posix() + '" -E -s -B "'
                          + Path(__file__).resolve().as_posix() + '" --capture '
                          + str(server.getsockname()[1]) + " " + token + " %s")
        try:
            yield env, urls
        finally:
            end.set()
            reader.join(5)


def image(pid):
    from ctypes import wintypes as w
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel.OpenProcess.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if handle:
        try:
            size = w.DWORD(32768)
            result = ctypes.create_unicode_buffer(size.value)
            if kernel.QueryFullProcessImageNameW(handle, 0, result, ctypes.byref(size)):
                return Path(result.value)
        finally:
            kernel.CloseHandle(handle)
    return None


def choose(exe, title, button):
    import win32gui
    import win32process

    def dialog():
        windows = []

        def inspect(hwnd, _):
            if (win32gui.GetWindowText(hwnd) == title and win32gui.GetClassName(hwnd) == "#32770"
                    and image(win32process.GetWindowThreadProcessId(hwnd)[1]) == exe
                    and win32gui.IsWindowVisible(hwnd)):
                windows.append(hwnd)
            return True

        win32gui.EnumWindows(inspect, None)
        return windows[0] if len(windows) == 1 else None

    hwnd = wait_for(dialog, "expected installed dialog", timeout=90)
    # TDM_CLICK_BUTTON, honoring the same cancel and explicit confirm steps.
    win32gui.PostMessage(hwnd, 0x400 + 102, button, 0)
    wait_for(lambda: not win32gui.IsWindow(hwnd) or win32gui.GetWindowText(hwnd) != title,
             "dialog did not complete")


def version_registered():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_KEY) as key:
            check(winreg.QueryValueEx(key, "DisplayName")[0].startswith(TITLE), "wrong product")
            return winreg.QueryValueEx(key, "DisplayVersion")[0]
    except FileNotFoundError:
        return None


def known_folder(code):
    from win32com.shell import shell
    return Path(shell.SHGetFolderPath(0, code | 0x4000, None, 0))


def verify_listener(url, exe):
    # Inspect the OS listener that actually served Edge, not just the launch URL.
    port = urlsplit(url).port
    netstat = Path(os.environ["WINDIR"]) / "System32/netstat.exe"
    # -p tcp omits TCPv6. Look up the exact IPv4 endpoint first, then check
    # all listeners owned by that PID, including IPv6 and wildcard bindings.
    table = subprocess.check_output([str(netstat), "-ano"], timeout=15).decode("ascii", "ignore")
    listening = [row for row in map(str.split, table.splitlines())
                 if len(row) == 5 and row[0] == "TCP" and row[2] in ("0.0.0.0:0", "[::]:0")]
    owners = [int(row[-1]) for row in listening if row[1] == f"127.0.0.1:{port}"]
    check(len(owners) == 1, "unexpected bind")
    pid = owners[0]
    check(image(pid) == exe, "other process owns web server")
    check(sum(row[-1] == str(pid) for row in listening) == 1, "additional network listener")
    return pid


def verify_no_main_window(pid):
    import pywintypes
    import win32gui
    import win32process

    visible = []

    def visit(hwnd, _):
        try:
            if win32gui.IsWindowVisible(hwnd) and win32process.GetWindowThreadProcessId(hwnd)[1] == pid:
                visible.append(hwnd)
        except pywintypes.error as exc:
            if exc.winerror != 1400:  # a transient window vanished during enumeration
                raise
        return True

    win32gui.EnumWindows(visit, None)
    check(not visible, "visible application window after browser startup")


def verify_windowed(exe):
    # Both PE32 and PE32+ store Subsystem at byte 68 of the optional header.
    # An invisible console on a CI desktop would otherwise pass EnumWindows.
    with exe.open("rb") as stream:
        check(stream.read(2) == b"MZ", "missing executable header")
        stream.seek(0x3c)
        stream.seek(int.from_bytes(stream.read(4), "little"))
        header = stream.read(24)
        check(header[:4] == b"PE\0\0" and int.from_bytes(header[20:22], "little") >= 70, "invalid PE header")
        optional = stream.read(70)
        check(optional[:2] in (b"\x0b\x01", b"\x0b\x02"), "invalid optional header")
        check(optional[68:70] == b"\x02\0", "console or unsupported executable subsystem")


def rows(db):
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=2)) as conn:
        return conn.execute("select count(*) from runs").fetchone()[0]


def remaining_files(folder):
    """Summarize only known installer files. Never publish user paths or names."""
    counts = {}
    for root, dirs, files in os.walk(folder):
        for name in dirs + files:
            label = name if name in {"_internal", "netcheck-incomplete.flag", "netcheck-installed.json",
                                     "__pycache__", "unins000.exe", "unins000.dat", "NetcheckCenter.exe",
                                     "base_library.zip", "build-info.json", "netcheck.log"} else (
                "directory" if name in dirs else "bytecode" if name.endswith(".pyc") else "other")
            counts[label] = counts.get(label, 0) + 1
    return counts


def tray_mode(shell_pid, foreign_explorers, registered):
    """A missing icon on the test user's own taskbar is always an error."""
    check(type(registered) is bool, "missing tray status")
    if registered:
        return "probe"
    if shell_pid is None:
        return "no-shell-interactive-test-required"
    if shell_pid in foreign_explorers:
        return "different-user-shell-interactive-test-required"
    raise AssertionError("tray unavailable on own desktop")


class Lifecycle:
    def __init__(self, opts, proof, launch_browser, env, urls):
        self.o, self.proof, self.launch_browser = opts, proof, launch_browser
        self.browser = launch_browser()
        self.env, self.urls = env, urls
        self.local = known_folder(28)
        check(self.local == Path(os.environ["LOCALAPPDATA"]), "fixture profile environment")
        self.folder = self.local / "Programs/NetcheckCenter"
        self.exe = self.folder / "NetcheckCenter.exe"
        self.marker = self.folder / "netcheck-installed.json"
        self.profiles = self.local / "NetcheckCenter/profiles"
        self.live = self.profiles / "production"
        self.demo = self.profiles / "demo"
        self.settings = self.live / "config/config.json"
        self.db = self.live / "data/netcheck.sqlite3"
        self.key = self.live / "data/db.key"
        self.links = [known_folder(code) / (TITLE + ".lnk") for code in (16, 2)]
        check(not self.folder.exists() and not self.profiles.exists() and not version_registered(), "expected fresh user")
        self.legacy = opts.output.parent / "이전 ZIP"
        self.log = proof["passed"]

    def run(self, *command, background=False):
        proc = subprocess.Popen([str(v) for v in command], env=self.env, cwd=self.o.output.parent)
        if not background:
            code = proc.wait(120)
            if code:
                role = ("previous" if command[0] == self.o.previous else
                        "candidate" if command[0] == self.o.installer else "helper")
                self.proof["command_failure"] = dict(role=role, code=code, silent="/VERYSILENT" in command)
                raise AssertionError("application command returned nonzero")
        return proc

    def verify(self, version):
        import win32com.client
        verify_windowed(self.exe)
        check(version_registered() == version, "missing installed apps entry")
        marker = json.loads(self.marker.read_text(encoding="utf-8-sig"))
        build = json.loads((self.folder / "_internal/build-info.json").read_text(encoding="utf-8-sig"))
        check(marker["commit"] == self.o.sha == build["commit"] and marker["version"] == version == build["version"],
              "wrong installed build")
        check(marker["executable_sha256"] == digest(self.exe), "installed executable hash")
        check(build["capabilities"]["installed_web"] is True, "wrong entry point")
        shell = win32com.client.Dispatch("WScript.Shell")
        for link in self.links:
            check(link.is_file() and Path(shell.CreateShortcut(str(link)).TargetPath) == self.exe, "shortcut target")
        check(not (self.folder / "netcheck-incomplete.flag").exists(), "incomplete marker remained")

    def open(self, version, expected_pid=None):
        from playwright.sync_api import expect
        url = self.urls.get(timeout=60)
        pid = verify_listener(url, self.exe)
        if expected_pid:
            check(pid == expected_pid, "relaunch created another server")
        page = self.browser.new_page()
        page.goto(url, wait_until="domcontentloaded")
        expect(page.locator("#appVer")).to_contain_text(version, timeout=20000)
        verify_no_main_window(pid)
        check("#" not in page.url and "[NC-" in page.title(), "launch grant not exchanged")
        check(page.locator(".tabs [data-tab]").count() == 5, "menu availability")
        check(page.request.get(page.url + "api/state").status == 403, "unauthenticated API access")
        headers = {"X-NC-Token":page.evaluate("window.NC_TOKEN")}
        check(page.request.get(page.url + "api/state", headers=headers).status == 200, "valid session")
        headers["Origin"] = "http://localhost:1"
        check(page.request.get(page.url + "api/state", headers=headers).status == 403,
              "foreign origin")
        return page, pid

    def quit(self, page, pid):
        page.on("dialog", lambda dialog: dialog.accept())
        for attempt in range(5):
            with page.expect_response("**/api/quit") as response:
                page.locator("#quitBtn").click()
            if response.value.status == 200:
                break
            check(response.value.status == 409, "unexpected quit response")
            time.sleep(.5)
        else:
            raise AssertionError("program still busy")
        wait_for(lambda: image(pid) != self.exe, "browser exit")
        page.close()

    def uninstall(self, mode):
        # Suppress only Inno's prompts; user-facing Netcheck review still runs.
        uninstaller, = self.folder.glob("unins*.exe")
        cmd = [uninstaller, *SILENT]
        if mode != "silent":
            cmd.append("/review")
        proc = self.run(*cmd, background=True)
        if mode != "silent":
            choose(self.exe, TITLE + " 제거 범위", {"keep":1001, "history":1002, "all":1003, "cancel":1003}[mode])
            if mode != "keep":
                choose(self.exe, TITLE + " 삭제 확인", 2 if mode == "cancel" else 1001)
        code = proc.wait(100)
        if mode == "cancel":
            self.verify(self.o.version)
            check(self.db.exists(), "cancel erased state")
            return
        check(code == 0, "uninstaller failed")
        wait_for(lambda: not self.exe.exists() and version_registered() is None and
                 all(not link.exists() for link in self.links), "incomplete program removal")
        # Wait for the temporary uninstaller too. The launcher correctly refuses
        # unknown directory contents. Never delete leftovers from the test.
        try:
            wait_for(lambda: not self.folder.exists() or not any(self.folder.iterdir()),
                     "installation directory not empty", 20)
        except AssertionError:
            self.proof["removal_failure"] = {"mode": mode, "remaining": remaining_files(self.folder)}
            raise

    def first_install(self):
        verify_windowed(self.o.installer)
        verify_windowed(self.o.previous)
        proc = self.run(self.o.installer, background=True)
        choose(self.exe, TITLE + " 시작", 1001)
        check(proc.wait(60) == 0, "first launch")
        page, pid = self.open(self.o.version)
        self.verify(self.o.version)
        cfg = json.loads(self.settings.read_text(encoding="utf-8-sig"))
        check(not cfg["devices"] and not cfg["schedule"]["enabled"], "unexpected first registration")
        page.locator('[data-tab="settings"]').click()
        check(not page.locator("#mEnabled").count(), "remote listener option exposed")
        page.locator("#sSite").fill(TEST_SITE)
        page.locator("#saveCfg").click()
        wait_for(lambda: json.loads(self.settings.read_text(encoding="utf-8-sig"))["site_name"] == TEST_SITE,
                 "settings not saved")
        page.close()
        self.log += ["candidate-new-install", "user-shortcuts", "edge-full-ui", "setup-save",
                     "single-ipv4-loopback-only", "windowed-exes-and-hidden-runtime"]
        pre = self.marker.stat().st_mtime_ns
        time.sleep(1.7)
        self.run(self.o.installer)
        page, _ = self.open(self.o.version, pid)
        check(self.marker.stat().st_mtime_ns == pre, "same version reinstalled")
        self.log += ["same-version", "single-instance"]
        # Two installed shortcuts and a scheduled invocation race for a live
        # user profile. Only the original process may own its web listener.
        page.close()
        time.sleep(1.7)
        others = [self.run(self.exe, *args, background=True)
                  for args in ([], [], ["--auto-check"])]
        for proc in others:
            check(proc.wait(30) == 0, "concurrent launch did not hand off")
        page, _ = self.open(self.o.version, pid)
        while not self.urls.empty():
            extra, _ = self.open(self.o.version, pid)
            extra.close()
        self.log.append("concurrent-shortcuts-and-scheduled-launch")
        auth = {"X-NC-Token": page.evaluate("window.NC_TOKEN")}
        response = page.request.get(page.url + "api/state", headers=auth)
        check(response.status == 200, "tray state unavailable")
        try:
            mode = tray_mode(tray.shell_pid(), self.o.foreign_explorer, response.json().get("tray_available"))
            self.proof["tray"] = mode
            if mode == "probe":
                hwnd = tray.find(pid)
            else:
                from playwright.sync_api import expect
                expect(page.locator("#runtimeNotice")).to_be_visible()
                expect(page.locator("#runtimeText")).to_contain_text("트레이를 사용할 수 없습니다")
                expect(page.locator("#quitBtn")).to_be_visible()
        except Exception:
            # Release the disposable profile on a failed assertion as well.
            self.quit(page, pid)
            raise
        if mode == "probe":
            page.close()
            time.sleep(1.7)
            tray.open_window(hwnd)
            page, _ = self.open(self.o.version, pid)
            page.close()
            tray.quit_program(hwnd)
            wait_for(lambda: image(pid) != self.exe, "tray exit")
            self.log.append("tray-open-and-exit")
            self.proof["tray"] = "verified"
        else:
            self.quit(page, pid)
            self.log.append("tray-unavailable-notice-and-web-exit")

    def background_check(self):
        # Only the isolated demo engine performs a collection in this fixture.
        proc = self.run(self.exe, "--demo", background=True)
        page, pid = self.open(self.o.version)
        demo_db = self.demo / "data-demo/netcheck.sqlite3"
        before = rows(demo_db)
        with page.expect_response("**/api/check") as request:
            page.locator("#runBtn").click()
        check(request.value.status == 202, "demo run not accepted")
        receipt = request.value.json()["request_id"]
        check(re.fullmatch("[a-f0-9]{32}", receipt), "invalid demo receipt")
        self.browser.close()
        check(not self.browser.is_connected() and rows(demo_db) == before, "no pending check at browser exit")
        wait_for(lambda: rows(demo_db) > before, "no new DB row after browser close", 90)
        check(proc.poll() is None, "engine stopped with browser")
        time.sleep(2)
        self.browser = self.launch_browser()
        self.run(self.exe, "--demo")
        page, _ = self.open(self.o.version, pid)
        auth = {"X-NC-Token":page.evaluate("window.NC_TOKEN")}
        result = page.request.get(page.url + "api/state?request_id=" + receipt, headers=auth).json()
        check(result["requested_check"]["status"] == "completed", "check did not complete")
        with closing(sqlite3.connect(demo_db.as_uri() + "?mode=ro", uri=True)) as conn:
            saved = conn.execute("SELECT trigger FROM runs WHERE id=?", (result["requested_check"]["run_id"],)).fetchone()
            check(saved == ("manual",), "different run recorded after browser exit")
        self.quit(page, pid)
        check(proc.wait(15) == 0, "demo exit failed")
        self.log.append("manual-check-completed-after-browser-exit")
        self.proof["demo_runs"] = [before, rows(demo_db)]
        # Exercise the real prior ZIP schema and DPAPI scope without activating
        # legacy SSH, the previous web server, or a scheduled job.
        source = Path(__file__).resolve().parent
        self.run(sys.executable, "-I", "-B", "-X", "utf8", source / "create_legacy_profile.py",
                 source / "released-source.zip", self.legacy, "--fixture-vault")
        self.proof["zip_source"] = "b6709c14d68f7db534431a8370cfccd803188421"
        external = self.legacy / "직접 저장한 보고서.txt"
        external.write_text("external", encoding="ascii")
        self.uninstall("cancel")
        self.uninstall("all")
        check(not self.live.exists() and not self.demo.exists(), "full cleanup left a managed profile")
        self.log += ["cancel-removal", "remove-all-both-modes"]

    def verify_account(self, page):
        auth = {"X-NC-Token":page.evaluate("window.NC_TOKEN")}
        state = page.request.get(page.url + "api/state", headers=auth).json()
        saved = state["credentials"].get("shared", {})
        check(saved.get("remembered") and saved.get("username") == "nc-fixture", "lost synthetic account")
        response = page.request.post(page.url + "api/device-account",
            headers={**auth, "Origin":page.url.rstrip("/")}, data={"action":"status", "readiness":True})
        check(response.status == 200, "account readiness unavailable")
        account = response.json()
        check(account["shared_storage"] == "saved" and account["account_states"]["bb2"] == "common"
              and account["account_states"]["bb1"] == "exception_pc", "incorrect account binding")

    def update(self):
        from keyring.backends.Windows import WinVaultKeyring
        vault = WinVaultKeyring()
        portable = vault.get_password("NetcheckCenter", "shared")
        check(portable, "missing legacy synthetic account")
        with closing(sqlite3.connect((self.legacy / "data/netcheck.sqlite3").as_uri() + "?mode=ro", uri=True)) as conn:
            slot, = conn.execute("SELECT reference FROM device_account_vault_refs WHERE device_id='bb1'").fetchone()
        device_service = "/device-exception-v1"
        exception = vault.get_password("NetcheckCenter" + device_service, slot)
        check(exception, "missing synthetic device account")
        old = "1.9.99"
        self.run(self.o.previous, *SILENT)
        self.verify(old)
        self.run(self.exe, "--import-zip", self.legacy, background=True)
        page, oldpid = self.open(old)
        check(page.locator("#siteName").inner_text() == TEST_SITE, "legacy site was not restored")
        self.verify_account(page)
        record = json.loads((self.live / ".netcheck-profile.json").read_text(encoding="utf-8"))
        installed_service = "NetcheckCenter/installed-v1/" + record["id"]
        shared = vault.get_password(installed_service, "shared")
        check(shared and vault.get_password(installed_service + device_service, slot) == exception,
              "missing installed synthetic accounts")
        page.close()
        before = rows(self.db)
        key = digest(self.key)
        check(before == 3 and before == rows(self.legacy / "data/netcheck.sqlite3"), "incomplete ZIP migration")
        settings = json.loads(self.settings.read_text(encoding="utf-8-sig"))
        check(len(settings["devices"]) == 22 and not settings["schedule"]["enabled"], "legacy targets")
        check(settings["remote"]["enabled"], "legacy preference not preserved")
        self.proof["imported_devices"] = len(settings["devices"])
        self.proof["runs"] = {"import":before}
        self.run(self.o.installer, *SILENT)
        self.verify(self.o.version)
        check(image(oldpid) != self.exe, "old app still running")
        self.run(self.o.installer)
        page, pid = self.open(self.o.version)
        check(page.locator("#siteName").inner_text() == TEST_SITE, "lost previous settings")
        self.verify_account(page)
        check(rows(self.db) == before and digest(self.key) == key, "lost history or key")
        self.proof["runs"]["upgraded"] = rows(self.db)
        page.locator('[data-tab="history"]').click()
        page.locator("[data-local-report=save]").wait_for(timeout=15000)
        page.close()
        stamp = self.marker.stat().st_mtime_ns
        time.sleep(1.7)
        self.run(self.o.previous)
        page, _ = self.open(self.o.version, pid)
        self.quit(page, pid)
        self.run(self.o.previous, *SILENT)
        self.verify(self.o.version)
        check(self.marker.stat().st_mtime_ns == stamp, "installed version was replaced")
        self.log += ["legacy-layout-import", "live-upgrade", "history-decryption", "downgrade-prevention"]
        self.uninstall("keep")
        check(rows(self.db) == before and digest(self.key) == key, "keep removed data")
        self.proof["runs"]["kept"] = rows(self.db)
        self.run(self.o.installer, *SILENT)
        self.run(self.exe, background=True)
        page, pid = self.open(self.o.version)
        check(page.locator("#siteName").inner_text() == TEST_SITE, "keep changed settings")
        self.verify_account(page)
        self.quit(page, pid)
        self.log.append("keep-and-reinstall")
        self.uninstall("history")
        check(rows(self.db) == 0 and digest(self.key) == key and self.settings.is_file(), "history scope")
        self.proof["runs"]["cleared"] = rows(self.db)
        self.run(self.o.installer, *SILENT)
        self.run(self.exe, background=True)
        page, pid = self.open(self.o.version)
        check(page.locator("#siteName").inner_text() == TEST_SITE and rows(self.db) == 0, "history reappeared")
        self.verify_account(page)
        self.quit(page, pid)
        self.log.append("clear-history-and-reinstall")
        self.uninstall("silent")
        check(self.db.is_file() and digest(self.key) == key, "silent uninstall discarded data")
        check(vault.get_password(installed_service, "shared") == shared and
              vault.get_password(installed_service + device_service, slot) == exception, "changed saved account")
        self.run(self.o.installer, *SILENT)
        self.uninstall("all")
        check(not self.live.exists() and not self.demo.exists(), "remaining app data")
        check(vault.get_password(installed_service, "shared") is None, "installed account survived full cleanup")
        check(vault.get_password("NetcheckCenter", "shared") == portable, "original synthetic account changed")
        check(vault.get_password(installed_service + device_service, slot) is None and
              vault.get_password("NetcheckCenter" + device_service, slot) == exception, "wrong device account deleted")
        self.log.append("shared-and-exception-account-import-retention-and-cleanup")
        check((self.legacy / "직접 저장한 보고서.txt").read_text(encoding="ascii") == "external"
              and rows(self.legacy / "data/netcheck.sqlite3") == before, "external data modified")
        self.log += ["silent-keep", "clear-all", "external-original-preserved"]


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "--capture":
        return capture(*sys.argv[2:])
    parser = argparse.ArgumentParser()
    for key in ("installer", "previous", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--foreign-explorer", type=int, action="append", default=[])
    opts = parser.parse_args()
    import win32api
    from playwright.sync_api import sync_playwright
    check(re.fullmatch("NcTest[0-9a-f]{10}", win32api.GetUserName()), "not the fixture user")
    check(not ctypes.windll.shell32.IsUserAnAdmin(), "expected non-admin")
    proof = dict(sha256=digest(opts.installer), version=opts.version, commit=opts.sha, passed=[], ok=False)
    try:
        with socket.socket() as legacy_port, launches() as (env, urls), sync_playwright() as pw:
            # The default port of the previous ZIP is unavailable for the
            # entire lifecycle. Neither installation may reuse or evict it.
            try:
                legacy_port.bind(("127.0.0.1", 8765))
                legacy_port.listen()
                proof["port_8765"] = "reserved"
            except OSError as exc:
                if exc.winerror != 10048:
                    raise
                proof["port_8765"] = "already-in-use"
            with ExitStack() as browsers:
                def launch_browser():
                    return browsers.enter_context(pw.chromium.launch(channel="msedge", headless=True))
                test = Lifecycle(opts, proof, launch_browser, env, urls)
                for phase in (test.first_install, test.background_check, test.update):
                    proof["phase"] = phase.__name__
                    phase()
        proof["ok"] = True
        return 0
    except Exception as exc:
        # Exceptions from browser navigation can include the ticket or machine paths.
        import traceback
        proof["error"] = type(exc).__name__
        proof["line"] = [frame.lineno for frame in traceback.extract_tb(exc.__traceback__)
                         if frame.filename == __file__][-1:]
        if type(exc) is AssertionError and len(str(exc)) < 70 and re.fullmatch("[a-zA-Z -]+", str(exc)):
            proof["reason"] = str(exc)
        return 1
    finally:
        opts.output.write_text(json.dumps(proof, indent=2), encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
