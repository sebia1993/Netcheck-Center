"""One local engine per Windows user and profile, independent of TCP port.

The object namespace spans the user's Windows sessions. Control events carry
only open/stop requests and acknowledgements. No browser secrets go to disk.
"""
from __future__ import annotations

import hashlib
import logging
import os
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Callable

log = logging.getLogger("netcheck")


def current_sid() -> str:
    import win32api
    import win32con
    import win32security as security

    token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        owner = security.GetTokenInformation(token, security.TokenUser)[0]
        return security.ConvertSidToStringSid(owner)
    finally:
        token.Close()


def _identity() -> tuple[str, object]:
    import pywintypes
    import win32security as security

    sid = current_sid()
    attrs = pywintypes.SECURITY_ATTRIBUTES()
    attrs.bInheritHandle = False
    attrs.SECURITY_DESCRIPTOR = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f"O:{sid}D:P(A;;GA;;;{sid})", 1)
    return sid, attrs


def _verify_owner(handle, sid: str) -> None:
    import win32security as security

    sd = security.GetSecurityInfo(handle, security.SE_KERNEL_OBJECT, security.OWNER_SECURITY_INFORMATION)
    if security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) != sid:
        raise PermissionError("실행 중인 프로그램의 Windows 계정을 확인할 수 없습니다.")


def _object_name(profile: Path, sid: str) -> str:
    normalized = os.path.normcase(str(profile.resolve()))
    digest = hashlib.sha256(os.fsencode(normalized)).hexdigest()
    return f"Global\\NetcheckCenter.Desktop.{sid}.{digest}"


def _remaining_ms(deadline: float) -> int:
    return max(0, int(1000 * (deadline - time.monotonic())))


class ProfileGuard:
    """Acquire and close on the same thread. Only the actual server calls listen."""

    # Kernel mutexes allow their owning thread to enter recursively. A second
    # guard on that thread must still behave as a different launch.
    _held = threading.local()

    def __init__(self, profile: Path):
        if sys.platform != "win32":
            raise OSError("Windows 실행 잠금은 Windows에서만 사용할 수 있습니다.")
        import win32event

        self.sid, self.attrs = _identity()
        self.name = _object_name(profile, self.sid)
        self.owner = False
        self.worker: threading.Thread | None = None
        self.done = None
        self.mutex = win32event.CreateMutex(self.attrs, False, self.name)
        try:
            _verify_owner(self.mutex, self.sid)
        except Exception:
            self.mutex.Close()
            raise

    def acquire(self, timeout: float = 0) -> bool:
        import win32event as ev

        if self.owner:
            return True
        if not hasattr(self._held, "names"):
            self._held.names = set()
        if self.name in self._held.names:
            return False
        result = ev.WaitForSingleObject(self.mutex, max(0, int(timeout * 1000)))
        if result in (ev.WAIT_OBJECT_0, ev.WAIT_ABANDONED):
            self.owner = True
            self._held.names.add(self.name)
        return self.owner

    def _event(self, name, handles: ExitStack, *, create: bool):
        import win32con
        import win32event as ev

        path = self.name + "." + name
        if create:
            handle = ev.CreateEvent(self.attrs, False, False, path)
        else:
            # EVENT_MODIFY_STATE | SYNCHRONIZE | READ_CONTROL
            handle = ev.OpenEvent(0x0002 | win32con.SYNCHRONIZE | win32con.READ_CONTROL, False, path)
        handles.callback(handle.Close)
        _verify_owner(handle, self.sid)
        return handle

    def listen(self, on_open: Callable[[], bool], on_stop: Callable[[], bool]) -> None:
        import win32event as ev

        if not self.owner or self.worker is not None:
            raise RuntimeError("실행 잠금을 먼저 확보해야 합니다.")
        handles = ExitStack()
        try:
            self.done = ev.CreateEvent(None, True, False, None)
            handles.callback(self.done.Close)
            ok, refused, stop, show = (self._event(k, handles, create=True)
                                       for k in ("Accepted", "Refused", "Stop", "Open"))

            def serve() -> None:
                with handles:
                    while True:
                        cmd = ev.WaitForMultipleObjects([self.done, stop, show], False, ev.INFINITE)
                        if cmd == ev.WAIT_OBJECT_0:
                            return
                        try:
                            accepted = (on_stop if cmd == ev.WAIT_OBJECT_0 + 1 else on_open)()
                        except Exception:
                            log.warning("프로그램 실행 요청을 처리하지 못했습니다.")
                            accepted = False
                        ev.SetEvent(ok if accepted else refused)

            self.worker = threading.Thread(target=serve, name="netcheck-control", daemon=True)
            self.worker.start()
        except Exception:
            handles.close()
            self.worker = None
            raise

    def _request(self, command: str, deadline: float) -> bool:
        import pywintypes
        import win32event as ev

        # Only one caller may consume an acknowledgement. Retry while the first
        # launch still owns the mutex but hasn't finished opening the profile.
        with ExitStack() as stack:
            gate = ev.CreateMutex(self.attrs, False, self.name + ".Request")
            stack.callback(gate.Close)
            _verify_owner(gate, self.sid)
            if ev.WaitForSingleObject(gate, _remaining_ms(deadline)) not in (ev.WAIT_OBJECT_0, ev.WAIT_ABANDONED):
                return False
            stack.callback(ev.ReleaseMutex, gate)
            while _remaining_ms(deadline):
                if command == "Stop" and self.acquire():
                    return True
                with ExitStack() as call:
                    try:
                        request, ok, refused = (self._event(k, call, create=False)
                                                 for k in (command, "Accepted", "Refused"))
                    except pywintypes.error as exc:
                        if exc.winerror != 2:  # ERROR_FILE_NOT_FOUND
                            raise
                        time.sleep(.05)
                        continue
                    ev.ResetEvent(ok)
                    ev.ResetEvent(refused)
                    ev.SetEvent(request)
                    result = ev.WaitForMultipleObjects([ok, refused], False, _remaining_ms(deadline))
                    if result == ev.WAIT_TIMEOUT:
                        ev.ResetEvent(request)
                    return result == ev.WAIT_OBJECT_0
            return False

    def request_open(self, timeout: float = 12) -> bool:
        return not self.owner and self._request("Open", time.monotonic() + timeout)

    def request_stop(self, timeout: float = 15) -> bool:
        """Success means this caller owns the lock, not merely that it sent a signal."""
        deadline = time.monotonic() + timeout
        if self.acquire():
            return True
        return self._request("Stop", deadline) and self.acquire(_remaining_ms(deadline) / 1000)

    def close(self) -> None:
        import win32event as ev

        if self.worker is not None:
            if self.worker.is_alive():
                ev.SetEvent(self.done)
                self.worker.join()
            self.worker = None
        if self.owner:
            ev.ReleaseMutex(self.mutex)
            self._held.names.discard(self.name)
            self.owner = False
        if self.mutex is not None:
            self.mutex.Close()
            self.mutex = None
