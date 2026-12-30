"""Bring an existing Netcheck tab forward, or open one in the default browser."""
from __future__ import annotations

import logging
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Callable

log = logging.getLogger("netcheck")

# Only inspect browser chrome. Bound the walk and the process lifetime so an
# unresponsive accessibility provider cannot block opening the dashboard.
# The UI Automation process receives a display label, never the launch ticket.
_SELECT = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$element = [Windows.Automation.AutomationElement]
$types = [Windows.Automation.ControlType]
$walker = [Windows.Automation.TreeWalker]::ControlViewWalker
foreach ($handle in $env:NC_TAB_WINDOWS.Split(',')) {
    try {
        $queue = [Collections.Queue]::new()
        $queue.Enqueue($element::FromHandle([IntPtr][Int64]$handle))
        $limit = 320
        while ($queue.Count -and $limit -gt 0) {
            $node = $queue.Dequeue()
            $limit--
            $kind = $node.Current.ControlType
            if ($kind -eq $types::Document) { continue }
            if ($kind -eq $types::TabItem) {
                if ($node.Current.Name.Contains($env:NC_TAB_MARKER)) {
                    $pattern = $node.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern)
                    $pattern.Select()
                    [Console]::WriteLine($handle)
                    exit 0
                }
                continue
            }
            $child = $walker.GetFirstChild($node)
            while ($child -and $queue.Count -lt $limit) {
                $queue.Enqueue($child)
                $child = $walker.GetNextSibling($child)
            }
        }
    } catch { continue }
}
exit 1
"""


def _choose_inactive_tab(windows: list[int], label: str) -> int | None:
    if not windows:
        return None
    shell = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    result = subprocess.run(
        [str(shell), "-NoProfile", "-NonInteractive", "-NoLogo", "-Command", _SELECT],
        env={**os.environ, "NC_TAB_MARKER": label, "NC_TAB_WINDOWS": ",".join(map(str, windows))},
        creationflags=0x08000000, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=5, check=False)
    if result.returncode or not result.stdout.strip().isdigit():
        return None
    hwnd = int(result.stdout.strip())
    return hwnd if hwnd in windows else None


def _activate_tab(label: str) -> bool:
    if sys.platform != "win32":
        return False
    import pywintypes
    import win32con
    import win32gui as gui
    import win32process

    candidates: dict[int, int] = {}
    active: list[int] = []

    def collect(hwnd, _):
        try:
            if gui.IsWindowVisible(hwnd) and gui.GetClassName(hwnd) in ("Chrome_WidgetWin_1", "MozillaWindowClass"):
                candidates[hwnd] = win32process.GetWindowThreadProcessId(hwnd)[1]
                if label in gui.GetWindowText(hwnd):
                    active.append(hwnd)
        except pywintypes.error:
            return  # window disappeared during enumeration

    gui.EnumWindows(collect, None)
    hwnd = active[0] if active else _choose_inactive_tab(list(candidates), label)
    if not hwnd or not gui.IsWindow(hwnd) or win32process.GetWindowThreadProcessId(hwnd)[1] != candidates[hwnd]:
        return False
    if gui.IsIconic(hwnd):
        gui.ShowWindow(hwnd, win32con.SW_RESTORE)
    try:
        gui.SetForegroundWindow(hwnd)
    except (pywintypes.error, OSError):
        gui.FlashWindow(hwnd, True)
    return True


class BrowserTabs:
    def __init__(self, make_url: Callable[[], str]):
        self.make_url = make_url
        self.marker = secrets.token_hex(8)
        self._closed = threading.Event()
        self._opened_at: float | None = None
        self._gate = threading.Lock()

    def open(self) -> bool:
        """The URL factory supplies a fresh one-time ticket only on fallback."""
        if self._closed.is_set():
            return False
        if not self._gate.acquire(blocking=False):
            return True  # a previous user action is already opening the tab
        try:
            if self._opened_at is not None:
                if time.monotonic() - self._opened_at < 1.5:
                    return True
                try:
                    if _activate_tab(f"[NC-{self.marker}]"):
                        return True
                except Exception:
                    log.debug("기존 브라우저 탭을 선택할 수 없어 새 탭으로 엽니다.")
            if self._closed.is_set():
                return False
            url = self.make_url()
            marked = url + ("&" if "#" in url else "#") + "window=" + self.marker
            if self._closed.is_set() or not webbrowser.open(marked):
                return False
            self._opened_at = time.monotonic()
            return True
        except Exception:
            # Never include the URL or launch exception in a log.
            log.warning("기본 브라우저를 열 수 없습니다.")
            return False
        finally:
            self._gate.release()

    def close(self) -> None:
        self._closed.set()
