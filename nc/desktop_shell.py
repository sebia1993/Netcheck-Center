"""Windows shell integration. No visible application window or second UI loop in the browser."""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from .desktop_browser import BrowserTabs
from .desktop_guard import ProfileGuard

__all__ = ["BrowserTabs", "ProfileGuard", "TrayIcon"]

log = logging.getLogger("netcheck")
WINDOW_CLASS = "NetcheckCenter.Tray"
OPEN, QUIT = 101, 102
_NOTIFY, STATUS = 0x8001, 0x8002  # WM_APP messages on the hidden tray owner


class TrayIcon:
    """Own all HWND, menu and icon operations on one thread.

    Startup failure is reported through start(). A later permanent failure
    (including Explorer restart) calls on_failure so the application can
    offer a way back to the web page or shut down safely.
    """

    def __init__(self, icon_path: Path, on_open: Callable, on_quit: Callable, on_failure: Callable):
        self.path = Path(icon_path)
        self.on_open, self.on_quit, self.on_failure = on_open, on_quit, on_failure
        self._closed = threading.Event()
        self._ready = threading.Event()
        self._worker: threading.Thread | None = None
        self._registered = False
        self._commands = {OPEN: threading.Lock(), QUIT: threading.Lock()}

    def start(self) -> bool:
        if sys.platform != "win32" or self._closed.is_set():
            return False
        if self._worker is None:
            self._worker = threading.Thread(target=self._run, name="netcheck-tray", daemon=True)
            self._worker.start()
        if not self._ready.wait(8) or not self._registered:
            self.close()
            return False
        return True

    def close(self) -> None:
        self._closed.set()
        if self._worker is not None and self._worker is not threading.current_thread():
            self._worker.join(timeout=3)

    def _invoke(self, action: int) -> None:
        if self._closed.is_set() or action not in self._commands:
            return
        gate = self._commands[action]
        if not gate.acquire(blocking=False):
            return

        def invoke():
            try:
                if not self._closed.is_set():
                    (self.on_open if action == OPEN else self.on_quit)()
            except Exception:
                log.warning("트레이 메뉴 요청을 처리하지 못했습니다.")
            finally:
                gate.release()

        threading.Thread(target=invoke, name="netcheck-tray-command", daemon=True).start()

    def _run(self) -> None:
        try:
            self._pump()
        except Exception:
            log.exception("Windows 트레이를 사용할 수 없습니다.")
        finally:
            started = self._ready.is_set()
            self._registered = False
            self._ready.set()
            if started and not self._closed.is_set():
                self.on_failure()

    def _pump(self) -> None:
        import pywintypes
        import win32api
        import win32con as c
        import win32gui as gui

        instance = win32api.GetModuleHandle(None)
        created = gui.RegisterWindowMessage("TaskbarCreated")
        tooltip = "Netcheck Center · 점검 화면 열기"
        hwnd = icon = None
        owned = False

        def notify(operation: int) -> bool:
            try:
                flags = gui.NIF_MESSAGE | gui.NIF_ICON | gui.NIF_TIP
                result = gui.Shell_NotifyIcon(operation, (hwnd, 1, flags, _NOTIFY, icon, tooltip))
                return result is None or bool(result)
            except (OSError, pywintypes.error):
                return False

        def menu() -> None:
            handle = gui.CreatePopupMenu()
            try:
                gui.AppendMenu(handle, c.MF_STRING, OPEN, "점검 화면 열기")
                gui.AppendMenu(handle, c.MF_SEPARATOR, 0, "")
                gui.AppendMenu(handle, c.MF_STRING, QUIT, "프로그램 종료")
                try:
                    gui.SetForegroundWindow(hwnd)
                except (OSError, pywintypes.error):
                    pass
                x, y = gui.GetCursorPos()
                selected = gui.TrackPopupMenu(handle, c.TPM_RETURNCMD | c.TPM_RIGHTBUTTON,
                                              x, y, 0, hwnd, None)
                gui.PostMessage(hwnd, c.WM_NULL, 0, 0)
                self._invoke(selected)
            finally:
                gui.DestroyMenu(handle)

        def message(window, msg, wparam, lparam):
            if msg == created:
                self._registered = False  # Explorer lost its previous notification area
            elif msg == _NOTIFY and wparam == 1:
                if lparam == c.WM_LBUTTONUP:
                    self._invoke(OPEN)
                elif lparam == c.WM_RBUTTONUP:
                    menu()
            elif msg == c.WM_COMMAND:
                self._invoke(wparam & 0xffff)
            elif msg == STATUS:
                return int(self._registered and notify(gui.NIM_MODIFY))
            elif msg == c.WM_CLOSE:
                self._invoke(QUIT)
            elif msg == c.WM_DESTROY:
                gui.PostQuitMessage(0)
            else:
                return gui.DefWindowProc(window, msg, wparam, lparam)
            return 0

        wc = gui.WNDCLASS()
        wc.hInstance = instance
        wc.lpszClassName = WINDOW_CLASS
        wc.lpfnWndProc = message
        gui.RegisterClass(wc)
        try:
            # A top-level window receives TaskbarCreated. WS_VISIBLE is absent.
            hwnd = gui.CreateWindowEx(c.WS_EX_TOOLWINDOW, WINDOW_CLASS, f"Netcheck Center {os.getpid()}",
                                      c.WS_POPUP, 0, 0, 0, 0, 0, 0, instance, None)
            try:
                icon = gui.LoadImage(0, str(self.path), c.IMAGE_ICON, win32api.GetSystemMetrics(c.SM_CXSMICON),
                                     win32api.GetSystemMetrics(c.SM_CYSMICON), c.LR_LOADFROMFILE)
                owned = bool(icon)
            except (OSError, pywintypes.error):
                pass
            if not icon:
                icon = gui.LoadIcon(0, c.IDI_APPLICATION)
            retry_at = 0.0
            failures = 0
            while not self._closed.is_set() and not gui.PumpWaitingMessages():
                if not self._registered and time.monotonic() >= retry_at:
                    # A display scaling change can also broadcast TaskbarCreated
                    # without losing the icon. NIM_MODIFY recovers that case.
                    self._registered = notify(gui.NIM_ADD) or notify(gui.NIM_MODIFY)
                    if self._registered:
                        failures = 0
                        self._ready.set()
                    else:
                        failures += 1
                        if failures >= (30 if self._ready.is_set() else 10):
                            return
                        retry_at = time.monotonic() + .5
                self._closed.wait(.1)
        finally:
            if hwnd and gui.IsWindow(hwnd):
                notify(gui.NIM_DELETE)
                gui.DestroyWindow(hwnd)
            if owned:
                gui.DestroyIcon(icon)
            gui.UnregisterClass(WINDOW_CLASS, instance)
