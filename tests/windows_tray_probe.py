"""Verify a packaged Netcheck tray from a clean Windows user account, without the source tree."""
from __future__ import annotations

import ctypes
import time
from ctypes import wintypes

WINDOW_CLASS = "NetcheckCenter.Tray"
OPEN, QUIT, STATUS = 101, 102, 0x8002
WM_COMMAND = 0x0111
SMTO_ABORTIFHUNG = 2


def _user32():
    api = ctypes.WinDLL("user32", use_last_error=True)
    api.GetShellWindow.restype = wintypes.HWND
    api.FindWindowW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
    api.FindWindowW.restype = wintypes.HWND
    api.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    api.IsWindowVisible.argtypes = (wintypes.HWND,)
    message = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
    api.SendMessageTimeoutW.argtypes = message + (wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t))
    api.SendMessageTimeoutW.restype = ctypes.c_ssize_t
    api.PostMessageW.argtypes = message
    return api


def shell_pid() -> int | None:
    """The desktop can expose the parent logon's taskbar to a different user."""
    api = _user32()
    hwnd = api.FindWindowW("Shell_TrayWnd", None) if api.GetShellWindow() else None
    if not hwnd:
        return None
    owner = wintypes.DWORD()
    if not api.GetWindowThreadProcessId(hwnd, ctypes.byref(owner)) or not owner.value:
        raise AssertionError("unable to identify notification area owner")
    return owner.value


def available() -> bool:
    return shell_pid() is not None


def find(pid: int, timeout: float = 10) -> int:
    """Require an invisible owner window and a successful live Shell_NotifyIcon update."""
    api = _user32()
    deadline = time.monotonic() + timeout
    while True:
        hwnd = api.FindWindowW(WINDOW_CLASS, f"Netcheck Center {pid}")
        owner = wintypes.DWORD()
        if hwnd and api.GetWindowThreadProcessId(hwnd, ctypes.byref(owner)) and owner.value == pid:
            if api.IsWindowVisible(hwnd):
                raise AssertionError("tray owner window is visible")
            healthy = ctypes.c_size_t()
            if api.SendMessageTimeoutW(hwnd, STATUS, 0, 0, SMTO_ABORTIFHUNG, 1000, ctypes.byref(healthy)) and healthy.value:
                return hwnd
        if time.monotonic() >= deadline:
            raise AssertionError(f"no registered Netcheck tray for process {pid}")
        time.sleep(.1)


def _post(hwnd: int, action: int) -> None:
    if not _user32().PostMessageW(hwnd, WM_COMMAND, action, 0):
        raise ctypes.WinError(ctypes.get_last_error())


def open_window(hwnd: int) -> None:
    _post(hwnd, OPEN)


def quit_program(hwnd: int) -> None:
    _post(hwnd, QUIT)
