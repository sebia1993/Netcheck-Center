"""창을 닫아도 자동 점검: Windows 작업 스케줄러에 '점검 1회 실행' 작업을 등록합니다.

- 프로그램 창이 켜져 있으면 프로그램 안의 스케줄러가 점검하고, 작업 스케줄러가 깨운 실행은 바로 끝납니다.
- 창이 닫혀 있으면 작업 스케줄러가 정해진 시간마다 NetcheckCenter.exe --auto-check 를 실행해
  점검 → 엑셀 보고서 저장 → 완료 알림 후 종료합니다(창은 뜨지 않음).
- 관리자 권한이 필요 없고, 로그인한 사용자 계정으로 실행됩니다(저장한 접속 계정을 그대로 사용).
- PC가 절전 중이었으면 깨어난 뒤 바로 놓친 점검을 실행합니다.
"""

from __future__ import annotations

import csv
import logging
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from xml.sax.saxutils import escape

log = logging.getLogger("netcheck")
TASK_NAME = "NetcheckCenter AutoCheck"
installed = False  # installed entry point opts into SID and exact action checks
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def launch_command() -> tuple[str, str, str]:
    """(실행 파일, 인수, 작업 폴더)"""
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable)
        return str(exe), "--auto-check", str(exe.parent)
    app = Path(__file__).resolve().parent.parent / "app.py"
    py = Path(sys.executable)
    pyw = py.with_name("pythonw.exe")
    return str(pyw if pyw.exists() else py), f'"{app}" --auto-check', str(app.parent)


def build_xml(interval_minutes: int, align: bool, command: str, arguments: str, workdir: str,
              now: datetime | None = None, *, user_id: str | None = None) -> str:
    now = now or datetime.now()
    principal = f"\n      <UserId>{escape(user_id)}</UserId>" if user_id else ""
    if align:
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        start = (now + timedelta(minutes=interval_minutes)).replace(microsecond=0)
    limit = max(10, min(interval_minutes - 1, 55))
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>무선망 통합 점검: 프로그램 창을 닫아도 정해진 시간마다 BB·MM·WLC 점검 (프로그램 설정 → 자동 점검에서 끄기)</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <Repetition>
        <Interval>PT{int(interval_minutes)}M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>{start.strftime("%Y-%m-%dT%H:%M:%S")}</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">{principal}
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <WakeToRun>true</WakeToRun>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT{limit}M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(command)}</Command>
      <Arguments>{escape(arguments)}</Arguments>
      <WorkingDirectory>{escape(workdir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _schtasks(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["schtasks", *args], capture_output=True, timeout=30, creationflags=NO_WINDOW)


def _out(r: subprocess.CompletedProcess) -> str:
    raw = (r.stdout or b"") + (r.stderr or b"")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16").strip()
    for enc in ("utf-8", "cp949", "mbcs"):
        try:
            return raw.decode(enc).strip()
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", "replace").strip()


def _registered_xml() -> str | None:
    """Return None only for a confirmed absent task, never an unknown owner."""
    query = _schtasks("/Query", "/TN", TASK_NAME, "/XML")
    if not query.returncode:
        return _out(query)
    # 언어에 따라 오류 문구가 다르므로 이름 목록으로 작업이 실제 없는지 확인.
    listing = _schtasks("/Query", "/FO", "CSV", "/NH")
    names = {row[0].lstrip("\\").casefold() for row in csv.reader(_out(listing).splitlines()) if row}
    if listing.returncode or TASK_NAME.casefold() in names:
        msg = _out(query) or f"종료 코드 {query.returncode}"
        raise RuntimeError(f"Windows 예약 작업의 상태를 확인하지 못했습니다: {msg}")
    return None


def _task_folder() -> Path | None:
    xml = _registered_xml()
    if xml is None:
        return None
    folder = previous_folder(xml)
    if not folder or not folder.is_absolute():
        raise RuntimeError("기존 Windows 예약 작업의 실행 폴더를 확인할 수 없어 변경하지 않았습니다.")
    if installed:
        from .desktop_tasks import owned_task
        if not owned_task(xml, folder):
            raise RuntimeError("예약 작업의 계정 또는 실행 정보가 다릅니다.")
    return folder.resolve()


def _task_ownership(workdir: str) -> tuple[bool, dict | None]:
    """Only a confirmed absent or locally owned task permits automatic runs."""
    try:
        existing = _task_folder()
    except Exception as exc:
        log.warning("Windows 예약 소유 폴더 확인 실패: %s", exc)
        return False, {"ok": False, "registered": False, "supported": True, "ownership_unknown": True,
                       "message": f"Windows 예약 작업의 실행 폴더를 확인할 수 없어 자동 점검을 일시 정지했습니다. "
                                  f"작업 스케줄러 → 작업 스케줄러 라이브러리 → {TASK_NAME}의 동작에서 "
                                  "경로를 확인하세요. 삭제된 설치의 예약만 정리한 뒤 설정을 다시 저장하세요."}
    if existing is not None and existing != Path(workdir).resolve():
        return False, {"ok": False, "registered": False, "supported": True, "paused_by_other_installation": True,
                       "message": "다른 설치 폴더의 Windows 예약 작업이 있어 이 창의 자동 점검을 일시 정지했습니다. "
                                  "기존 폴더에서 예약을 끈 뒤 여기서 설정을 다시 저장하세요."}
    return existing is not None, None


def automatic_check_blocker() -> dict | None:
    """Read-only check for --auto-check; never modify an existing task."""
    if sys.platform != "win32":
        return None
    return _task_ownership(launch_command()[2])[1]


def _unregister(registered: bool, workdir: str) -> dict:
    """Only remove an existing task belonging to this installation."""
    if registered:
        result = _schtasks("/Delete", "/TN", TASK_NAME, "/F")
        if not result.returncode:
            registered, blocked = _task_ownership(workdir)
            if blocked:
                return blocked
        if result.returncode or registered:
            msg = (_out(result) or f"종료 코드 {result.returncode}") if result.returncode else "작업이 여전히 등록되어 있습니다."
            log.warning("작업 스케줄러 해제 실패: %s", msg)
            return {"ok": False, "registered": True, "supported": True,
                    "message": f"Windows 예약 작업을 해제하지 못했습니다: {msg}"}
        log.info("창을 닫았을 때 자동 점검(작업 스케줄러)을 해제했습니다")
    return {"ok": True, "registered": False, "supported": True, "message": ""}


def _write_task(xml: str, *, replace: bool) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory(prefix="nc-task-") as tmp:
        path = Path(tmp) / "task.xml"
        path.write_text(xml, encoding="utf-16")
        flags = ("/F",) if replace else ()
        return _schtasks("/Create", "/TN", TASK_NAME, "/XML", str(path), *flags)


def sync(schedule: dict) -> dict:
    """설정에 맞게 작업을 등록/갱신/삭제합니다. 결과: {ok, registered, message}"""
    if sys.platform != "win32":
        return {"ok": True, "registered": False, "supported": False, "message": ""}
    want = bool(schedule.get("enabled")) and bool(schedule.get("background", True))
    try:
        cmd, argv, wd = launch_command()
        existing, blocked = _task_ownership(wd)
        if blocked:
            return blocked
        if not want:
            return _unregister(existing, wd)
        user_id = None
        if installed:
            from .desktop_guard import current_sid
            user_id = current_sid()
        xml = build_xml(int(schedule.get("interval_minutes", 60)), bool(schedule.get("align_to_clock", True)),
                        cmd, argv, wd, user_id=user_id)
        r = _write_task(xml, replace=existing)
        registered, blocked = _task_ownership(wd)
        if blocked:
            return blocked
        if r.returncode != 0:
            msg = _out(r)
            log.warning("작업 스케줄러 등록 실패: %s", msg)
            return {"ok": False, "registered": False, "supported": True,
                    "message": f"Windows 작업 스케줄러에 등록하지 못했습니다: {msg}"}
        if not registered:
            raise RuntimeError("등록한 Windows 예약 작업의 실행 폴더를 확인하지 못했습니다.")
        log.info("작업 스케줄러 등록: %s %s (%s분마다)", cmd, argv, schedule.get("interval_minutes"))
        return {"ok": True, "registered": True, "supported": True, "message": ""}
    except Exception as exc:  # pragma: no cover - 방어
        log.warning("작업 스케줄러 처리 실패: %s", exc)
        return {"ok": False, "registered": False, "supported": True, "message": f"작업 스케줄러 처리 실패: {exc}"}


def query_xml() -> str:
    if sys.platform != "win32":
        return ""
    r = _schtasks("/Query", "/TN", TASK_NAME, "/XML")
    return _out(r) if r.returncode == 0 else ""


def previous_folder(xml: str | None = None) -> Path | None:
    """예전 버전이 작업 스케줄러에 등록해 둔 프로그램 폴더(WorkingDirectory). 새 버전으로 설정을 옮길 때 사용."""
    import re
    from xml.sax.saxutils import unescape

    xml = query_xml() if xml is None else xml
    m = re.search(r"<WorkingDirectory>([^<]+)</WorkingDirectory>", xml or "")
    if not m:
        return None
    p = Path(unescape(m.group(1)).strip())
    return p if p.is_dir() else None
