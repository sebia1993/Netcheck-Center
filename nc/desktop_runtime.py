"""Windows install admission and lifetime of the installed, local-only web edition."""
from __future__ import annotations

import ctypes
import json
import logging
import re
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from . import desktop_shell, installed_profile, notify, wintask
from .local_session import LocalSession

PRODUCT = "NetcheckCenter"
APP_ID = "969A3027-D721-4F84-B212-D82FEEBF6D33"
MODEL_ID = "NetcheckCenter.Desktop"
MAINTENANCE = "Local\\" + PRODUCT + ".Maintenance." + APP_ID
BUSY = "점검이나 저장이 진행 중입니다. 완료 후 다시 시도하세요."


def maintenance_active() -> bool:
    """A failed access check must never be interpreted as an available installation."""
    import win32event
    import win32con
    import pywintypes
    try:
        handle = win32event.OpenMutex(win32con.SYNCHRONIZE, False, MAINTENANCE)
    except pywintypes.error as error:
        if error.winerror == 2:
            return False
        raise
    handle.Close()
    return True


def validate_install(directory, resources, build):
    expected = installed_profile.profile_root().parents[2] / "Programs" / PRODUCT
    if directory != expected or directory.resolve() != expected.resolve() or directory.is_junction():
        raise RuntimeError("설치 위치가 다릅니다. 내려받은 NetcheckCenter.exe를 실행해 주세요.")
    marker = json.loads((directory / "netcheck-installed.json").read_text(encoding="utf-8-sig"))
    if (not isinstance(marker, dict) or marker.get("product") != PRODUCT or marker.get("app_id") != APP_ID
            or not re.fullmatch(r"\d+\.\d+\.\d+", build.get("version", ""))
            or not re.fullmatch(r"[a-f0-9]{40}", build.get("commit", ""))
            or any(marker.get(k) != build[k] for k in ("version", "commit"))
            or not all((resources / "web" / name).is_file() for name in
                       ("icon.ico", "index.html", "app.css", "app.js", "topology.js", "driver-review.js", "local-session.js"))):
        raise RuntimeError("설치 파일이 일치하지 않습니다. 내려받은 파일로 복구해 주세요.")


def _register_identity():
    if ctypes.WinDLL("shell32").IsUserAnAdmin():
        raise RuntimeError("현재 사용자의 일반 권한으로 실행하세요.")
    ctypes.WinDLL("shell32").SetCurrentProcessExplicitAppUserModelID(MODEL_ID)
    notify.APP_ID = MODEL_ID
    wintask.installed = True


def _maintenance(action, resources):
    if action == "install-probe":
        # Check native extension availability in the installed payload before the
        # installer discards the old binaries. No profile is opened in this mode.
        import win32gui, win32security, win32event, win32com.client  # noqa: F401
        import keyring.backends.Windows  # noqa: F401
        # Validate the previous profile with the newly installed modules. The
        # old runtime has already exited and setup still owns the maintenance gate.
        installed_profile.verify_profiles()
        return 0
    if not maintenance_active():
        return 12
    for demo in (False, True):
        guard = desktop_shell.ProfileGuard(installed_profile.profile_root(demo))
        resources.callback(guard.close)
        if not guard.request_stop():
            return 12
    if action == "prepare-update":
        installed_profile.verify_profiles()
        return 0
    from .desktop_tasks import remove_owned
    return installed_profile.uninstall_review(silent=action == "uninstall-keep", before_remove=remove_owned)


def installed_main(args, resources_dir, directory, build, run, message):
    """All entry points, including the scheduled task, acquire the same lock before DB access."""
    unattended = args.auto_check or args.check_once or args.minimized
    try:
        with ExitStack() as resources:
            _register_identity()
            validate_install(directory, resources_dir, build)
            if args.maintenance:
                return _maintenance(args.maintenance, resources)
            if (directory / "netcheck-incomplete.flag").exists():
                raise RuntimeError("설치를 마치지 못했습니다. 내려받은 NetcheckCenter.exe로 복구해 주세요.")
            if args.port or args.no_browser or (args.import_zip and (unattended or args.demo)):
                raise RuntimeError("설치형 프로그램은 포트와 실행 화면을 자동으로 관리합니다.")
            if maintenance_active():
                return 0 if args.auto_check else 3
            root = installed_profile.profile_root(args.demo)
            guard = desktop_shell.ProfileGuard(root)
            resources.callback(guard.close)
            if not guard.acquire():
                if args.auto_check or args.minimized:
                    return 0
                if args.check_once or args.import_zip:
                    return 3
                if guard.request_open():
                    return 0
                raise RuntimeError("기존 실행이 준비 중이거나 예약 점검 중입니다. 잠시 후 다시 열어 주세요.")
            # Close the race with setup starting after the initial mutex lookup.
            if maintenance_active():
                return 0 if args.auto_check else 3
            root = installed_profile.prepare_profile(demo=args.demo, interactive=not unattended, source=args.import_zip)
            resources.callback(logging.shutdown)
            runtime = InstalledRuntime(resources, guard, root, message)
            return run(args, resources_dir, root, build, runtime)
    except installed_profile.ProfileRequired as exc:
        if not unattended and "취소" not in str(exc):
            message(str(exc))
        return 0 if "취소" in str(exc) else 1
    except Exception as exc:
        if not args.maintenance and not unattended:
            message(str(exc) if type(exc) is RuntimeError else
                    "설치 또는 저장 상태를 확인하지 못해 실행을 중단했습니다. 기존 데이터 폴더와 설치 파일을 확인하세요.")
        return 1


class InstalledRuntime:
    def __init__(self, resources, guard, root: Path, message):
        self.resources = resources
        self.guard = guard
        self.root = root
        self.message = message

    def prepare_schedule(self, cfg, args):
        if args.demo or args.auto_check or args.check_once:
            return
        from .desktop_tasks import migrate_owned
        previous = installed_profile.migrated_from(self.root)
        if previous and not migrate_owned(previous, cfg.get()["schedule"]):
            self.message("이전 폴더의 예약 또는 자동 시작 연결을 옮기지 못했습니다. 설정에서 자동 점검 상태를 확인하세요.")

    def run_web(self, app, start_scheduler, serve, args):
        """The engine belongs to the tray process. Browser tabs are disposable clients."""
        app.web_mode = True
        session = app.local_session = LocalSession(self.root / "state")
        httpd = serve(app, "127.0.0.1", 0)
        self.resources.callback(httpd.server_close)
        address = "http://127.0.0.1:" + str(httpd.server_port) + "/"
        browser = desktop_shell.BrowserTabs(lambda: address + "#ticket=" + session.issue())
        self.resources.callback(browser.close)
        engine = app.engine

        def open_screen():
            if session.stopped.is_set():
                return False
            if not browser.open():
                self.message("기본 웹 브라우저를 열 수 없습니다. 기본 앱을 확인한 뒤 트레이에서 ‘점검 화면 열기’를 선택하세요.")
                return False
            return True

        def request_stop():
            return session.stop_if_idle(engine)

        def quit_tray():
            settings = engine.cfg.get()["schedule"]
            if settings["enabled"] and settings.get("background", True) and app.background.get("registered"):
                if ctypes.WinDLL("user32").MessageBoxW(
                        None, "종료 후에도 Windows 예약 점검은 계속됩니다.\n프로그램을 종료할까요?",
                        "Netcheck Center", 0x124) != 6:
                    return
            if not request_stop():
                self.message(BUSY)

        def tray_lost():
            # A shell-less Windows session can still use the authenticated web
            # close button and can refocus through either installed shortcut.
            if session.stopped.is_set():
                return
            app.tray_available = False
            logging.warning("트레이 연결 실패. 웹 화면에서 종료할 수 있습니다.")
            if not open_screen():
                while not session.stopped.wait(0.5) and not request_stop():
                    pass

        tray = desktop_shell.TrayIcon(app.web_dir / "icon.ico", open_screen, quit_tray, tray_lost)
        self.resources.callback(tray.close)
        tray_available = tray.start()
        app.tray_available = tray_available
        worker = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": .1},
                                  name="netcheck-loopback", daemon=True)
        worker.start()
        self.resources.callback(httpd.shutdown)
        self.guard.listen(lambda: not session.stopped.is_set() and browser.open(), request_stop)
        # Avoid leaving active config writes behind when an update follows a save.
        sync = start_scheduler(app, demo=args.demo)
        pending = set()
        gate = threading.Lock()

        def saved(_):
            with gate:
                pending.difference_update([t for t in pending if not t.is_alive()])
                if not session.stopped.is_set():
                    thread = sync()
                    if thread:
                        pending.add(thread)

        app.on_config_saved = saved
        saved(None)
        logging.info("Netcheck Center v%s · 현재 PC 전용 · %s", app.version, address)
        if not tray_available:
            threading.Thread(target=tray_lost, daemon=True).start()
        elif not args.minimized:
            threading.Thread(target=open_screen, name="netcheck-browser", daemon=True).start()
        try:
            session.stopped.wait()
        except KeyboardInterrupt:
            while not request_stop():
                time.sleep(.2)
        with gate:
            for thread in pending:
                thread.join()
        return 0
