"""Transfer only the imported ZIP's startup entries to this user's installed EXE."""
from __future__ import annotations

import ctypes
import logging
import os
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree

from . import installed_profile as profiles, wintask
from .desktop_guard import current_sid

log = logging.getLogger("netcheck")
_EXE = "NetcheckCenter.exe"
_STARTUP = "무선망 통합 점검.lnk"
_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"


def _account_matches(user: str) -> bool:
    sid = current_sid()
    if user.startswith("S-"):
        return user == sid
    if not user:
        return False
    import win32security

    account = win32security.LookupAccountName(None, user)[0]
    return win32security.ConvertSidToStringSid(account) == sid


def owned_task(xml: str, folder: Path) -> bool:
    """Exact packaged action and interactive user. Never trust the working directory alone."""
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError:
        return False
    principals = root.findall(_NS + "Principals")
    actions = root.findall(_NS + "Actions")
    if (root.tag != _NS + "Task" or len(principals) != 1 or len(principals[0]) != 1
            or len(actions) != 1 or len(actions[0]) != 1):
        return False
    principal, action = principals[0][0], actions[0][0]
    if (principal.tag != _NS + "Principal" or action.tag != _NS + "Exec"
            or actions[0].get("Context", "") != principal.get("id", "")
            or principal.findtext(_NS + "LogonType") != "InteractiveToken"
            or principal.findtext(_NS + "RunLevel", "LeastPrivilege") != "LeastPrivilege"
            or len(principal.findall(_NS + "UserId")) != 1 or len(action) != 3):
        return False
    command = Path(action.findtext(_NS + "Command", ""))
    workdir = Path(action.findtext(_NS + "WorkingDirectory", ""))
    return (folder.is_absolute() and workdir == folder and command == folder / _EXE
            and action.findtext(_NS + "Arguments") == "--auto-check"
            and _account_matches(principal.findtext(_NS + "UserId", "")))


def _startup_path() -> Path:
    name = ctypes.create_unicode_buffer(260)
    # CSIDL_STARTUP | CSIDL_FLAG_DONT_VERIFY. A new account may not have
    # launched Explorer yet. Do not create a folder just to test for an item.
    if ctypes.WinDLL("shell32").SHGetFolderPathW(None, 7 | 0x4000, None, 0, name) or not name.value:
        raise RuntimeError("시작프로그램 폴더를 찾을 수 없습니다.")
    return Path(name.value) / _STARTUP


def _link_owned(path: Path, folder: Path) -> bool:
    if path.drive.startswith("\\\\") or not profiles._directory(path.parent) or not profiles._plain(path):
        return False
    import win32security as security
    from win32com.client import Dispatch

    sd = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, security.OWNER_SECURITY_INFORMATION)
    if security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) != current_sid():
        return False
    shortcut = Dispatch("WScript.Shell").CreateShortcut(str(path))
    return (Path(shortcut.TargetPath) == folder / _EXE and Path(shortcut.WorkingDirectory) == folder
            and shortcut.Arguments == "--minimized")


def _stage_link(path: Path, folder: Path) -> None:
    from win32com.client import Dispatch

    shortcut = Dispatch("WScript.Shell").CreateShortcut(str(path))
    shortcut.TargetPath = str(folder / _EXE)
    shortcut.WorkingDirectory = str(folder)
    shortcut.Arguments = "--minimized"
    shortcut.WindowStyle = 1
    shortcut.Save()
    if not _link_owned(path, folder):
        raise RuntimeError("새 시작프로그램 바로가기를 확인할 수 없습니다.")


def _delete_task() -> None:
    result = wintask._schtasks("/Delete", "/TN", wintask.TASK_NAME, "/F")
    if result.returncode or wintask._registered_xml() is not None:
        raise RuntimeError("Windows 예약 작업을 해제하지 못했습니다.")


def _move_task(old_xml: str, folder: Path, schedule: dict) -> None:
    # Update in place. Deleting the old task first could lose the only working
    # schedule if registration of the replacement failed.
    if wintask._registered_xml() != old_xml:
        raise RuntimeError("이전 ZIP의 예약 작업이 이미 변경되었습니다.")
    try:
        if not schedule.get("enabled") or not schedule.get("background", True):
            _delete_task()
            return
        xml = wintask.build_xml(int(schedule["interval_minutes"]), bool(schedule.get("align_to_clock", True)),
                                str(folder / _EXE), "--auto-check", str(folder), user_id=current_sid())
        result = wintask._write_task(xml, replace=True)
        current = wintask._registered_xml()
        if result.returncode or not current or not owned_task(current, folder):
            raise RuntimeError("이전 ZIP의 예약 작업을 이전하지 못했습니다.")
    except Exception:
        # A timeout can occur after the scheduler has already changed the task.
        # Never overwrite an unexpected task during recovery.
        current = wintask._registered_xml()
        if current is None or (owned_task(current, folder) and current == wintask._registered_xml()):
            restored = wintask._write_task(old_xml, replace=current is not None)
            if restored.returncode:
                raise RuntimeError("기존 예약 작업 복구 상태를 확인하세요.")
        raise


def _handoff(previous: Path, folder: Path, schedule: dict) -> bool:
    old = wintask._registered_xml()
    if old is not None and not owned_task(old, previous):
        if not owned_task(old, folder):
            return False
        old = None
    link = _startup_path()
    source_link = _link_owned(link, previous)
    if not source_link and link.exists() and not _link_owned(link, folder):
        return False
    if not old and not source_link:
        return True
    if not profiles._directory(previous) or not profiles._plain(previous / _EXE):
        return False
    if not source_link:
        _move_task(old, folder, schedule)
        return True
    # Stage in a child directory of Startup. Only the final, validated file is
    # visible as a login item. Keep an exact copy to restore on task failure.
    with tempfile.TemporaryDirectory(dir=link.parent) as tmp:
        saved, staged = Path(tmp) / "previous.lnk", Path(tmp) / "next.lnk"
        saved.write_bytes(link.read_bytes())
        _stage_link(staged, folder)
        if not _link_owned(link, previous) or saved.read_bytes() != link.read_bytes():
            return False
        os.replace(staged, link)
        try:
            if old:
                _move_task(old, folder, schedule)
        except Exception:
            if _link_owned(link, folder):
                os.replace(saved, link)
            raise
    return True


def migrate_owned(previous: Path, schedule: dict) -> bool:
    """Consume one migration opportunity, including when no startup item exists.

    The desktop owner holds the profile guard. A task created later in an old
    ZIP directory must never be adopted automatically by a subsequent launch.
    """
    root = profiles.profile_root()
    try:
        if not wintask.installed or previous != profiles.migrated_from(root):
            return False
        folder = Path(sys.executable).parent
        if folder == previous or Path(sys.executable).name != _EXE:
            return False
        state = root / "state"
        if not profiles._directory(state):
            state.mkdir()
        marker = state / "startup-migration.json"
        if profiles._plain(marker):
            return True
        with marker.open("x", encoding="utf-8") as stream:
            stream.write('{"attempted":true}')
            stream.flush()
            os.fsync(stream.fileno())
        return _handoff(previous, folder, schedule)
    except Exception:
        log.warning("이전 ZIP의 시작프로그램 또는 예약 작업을 이전할 수 없습니다.", exc_info=True)
        return False


def remove_owned() -> None:
    """Preflight both items and leave other users' or installations' entries alone."""
    folder = Path(sys.executable).parent
    if not wintask.installed or Path(sys.executable).name != _EXE:
        raise RuntimeError("설치한 프로그램의 실행 경로를 확인할 수 없습니다.")
    xml = wintask._registered_xml()
    link = _startup_path()
    owned = _link_owned(link, folder)
    if xml is not None and owned_task(xml, folder):
        if wintask._registered_xml() != xml:
            raise RuntimeError("처리 중 Windows 예약 작업이 변경되었습니다.")
        _delete_task()
    if owned:
        if not _link_owned(link, folder):
            raise RuntimeError("처리 중 시작프로그램 바로가기가 변경되었습니다.")
        link.unlink()
