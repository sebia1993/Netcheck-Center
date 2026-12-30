"""Disposable Windows CI runner: EXE background Task Scheduler integration.

0) 새 설치는 빈 목록·예약 꺼짐이고 첫 수동 점검 후 재시작해도 예약이 꺼져 있는지
1) 자동 점검을 켜면 작업 스케줄러에 'NetcheckCenter AutoCheck'가 이 EXE로 등록되는지
2) 프로그램이 켜져 있을 때 작업 스케줄러 실행(--auto-check)은 점검하지 않고 바로 끝나는지
3) 설정에서 주기를 바꾸면 작업도 바뀌는지
4) 프로그램(창)이 꺼져 있을 때 --auto-check 가 창 없이 점검 → 기록 저장 → 엑셀 저장까지 하는지
5) 이전 폴더·설정 사본에서 새 폴더로 설정을 가져와도 기존 작업을 보존하는지
6) 설정에서 '창을 닫아도 자동 점검'을 끄면 작업이 지워지는지

    python tests/windows_task_check.py dist\\NetcheckCenter\\NetcheckCenter.exe
Only run this smoke on CI: it registers the application's fixed task name.
For a user's Windows PC use tools/verify_windows_task.ps1, which uses a unique
task and an isolated demo copy without touching production config or credentials.
"""
import base64
import csv
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path


def backdate_fixture_auto_runs(db, interval_minutes):
    """Make only disposable fixture auto runs old enough for a new scheduled run."""
    shift = int(interval_minutes) * 60 + 60
    with closing(sqlite3.connect(db)) as connection, connection:
        return connection.execute(
            "UPDATE runs SET started=started-?, finished=finished-? WHERE trigger='auto'",
            (shift, shift),
        ).rowcount


def scheduler_pending(snapshot):
    """COM reads State and LastTaskResult separately, sometimes across task exit."""
    # Even with TASK_STATE_READY, SCHED_S_TASK_RUNNING is not an exit code.
    return (int(snapshot["state"]) in (2, 4) or
            (int(snapshot["last_result"]) & 0xFFFFFFFF) == 0x41301)


def classify_task_execution(*, before, after, command_returncode, run_delta, report_delta, log_delta,
                            event_results=()):
    """Classify one /Run attempt; absence of app output never proves no logon.

    event_results must contain only this task's events newer than the request.
    LastTaskResult is an HRESULT on failure, sometimes exposed as a signed int.
    https://learn.microsoft.com/windows/win32/taskschd/task-scheduler-error-and-success-constants
    """
    result = int(after["last_result"]) & 0xFFFFFFFF
    previous_result = int(before["last_result"]) & 0xFFFFFFFF
    new_run = after["last_run_time"] > before["last_run_time"]  # snapshots use fixed UTC ISO format
    new_result = result != previous_result
    events = {int(value) & 0xFFFFFFFF for value in event_results}
    app_started = "[작업 스케줄러]" in log_delta

    def outcome(name, reason):
        return {"outcome": name, "reason": reason}

    if int(after["logon_type"]) != 3:
        return outcome("failed", "Registered task no longer has the expected InteractiveToken principal")
    if scheduler_pending(after):
        return outcome("pending", "Scheduler task is still queued or running")
    no_logon = 0x80041320  # SCHED_E_USER_NOT_LOGGED_ON, not a guessed explanation
    fresh_no_logon = (result == no_logon and (new_run or new_result)) or no_logon in events
    if fresh_no_logon and not app_started and run_delta == 0 and report_delta == 0:
        return outcome("blocked_no_session", "Fresh 0x80041320 SCHED_E_USER_NOT_LOGGED_ON for InteractiveToken")
    if command_returncode != 0:
        return outcome("failed", f"schtasks /Run returned {command_returncode}")
    if result not in (0, 0x41300, 0x41303, 0x41325) and (new_run or new_result):
        return outcome("failed", f"Scheduler returned 0x{result:08X}")
    if app_started and run_delta == 0 and any(marker in log_delta for marker in (
        "아직 안 돼 건너뜁니다", "그쪽 자동 점검에 맡깁니다",
        "자동 점검이 꺼져 있어", "점검할 장비가 없어",
    )):
        return outcome("started_skipped", "The app started but a recorded auto-check guard skipped it")
    if not new_run:
        return outcome("unverified", "LastRunTime did not advance; no successful scheduled launch is proved")
    if result != 0:
        return outcome("unverified", f"Scheduler has no completed successful action (0x{result:08X})")
    if run_delta != 1 or report_delta != 1 or "[작업 스케줄러] 점검 완료" not in log_delta:
        return outcome("failed", "Scheduler finished without one fresh auto DB row, workbook, and completion log")
    return outcome("completed", "Fresh Scheduler run completed with one auto DB row, workbook, and completion log")


def runs():
    if not DB.exists():
        return []
    con = sqlite3.connect(str(DB))
    try:
        return con.execute("SELECT id, trigger FROM runs ORDER BY id").fetchall()
    finally:
        con.close()


def task_xml(*, confirm_absence=False):
    r = subprocess.run(["schtasks", "/Query", "/TN", TASK, "/XML"], capture_output=True)
    if r.returncode != 0:
        if confirm_absence:
            listing = subprocess.run(["schtasks", "/Query", "/FO", "CSV", "/NH"], capture_output=True, timeout=30)
            assert listing.returncode == 0, "Windows 예약 작업 목록을 조회하지 못했습니다"
            raw = listing.stdout
            encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
            rows = csv.reader(raw.decode(encoding, "replace").splitlines())
            names = {row[0].lstrip("\\").casefold() for row in rows if row}
            assert TASK.casefold() not in names, "예약 작업이 있지만 XML을 조회하지 못했습니다"
        return ""
    raw = r.stdout
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    for enc in ("utf-8", "cp949", "mbcs"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            pass
    return raw.decode("utf-8", "replace")


def token():
    p = Path(ENV["LOCALAPPDATA"]) / "NetcheckCenter" / "instance.json"
    return json.loads(p.read_text(encoding="utf-8"))["token"]


def call(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers={"X-NC-Token": token(), "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def start_gui(exe=None, env=None):
    exe = exe or EXE
    p = subprocess.Popen([str(exe), "--no-browser"], cwd=exe.parent, env=env or ENV)
    for _ in range(90):
        if p.poll() is not None:
            raise AssertionError(f"프로그램 조기 종료: {p.returncode}")
        try:
            with urllib.request.urlopen(BASE + "/api/version", timeout=2):
                pass
            return p
        except Exception:
            time.sleep(1)
    p.kill()
    p.wait(30)
    raise AssertionError("프로그램이 시작되지 않았습니다")


def stop_gui(p):
    try:
        call("/api/quit", {})
    except Exception:
        pass
    try:
        p.wait(30)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(30)


def wait_xml(pred, what, secs=40):
    for _ in range(secs):
        x = task_xml()
        if pred(x):
            return x
        time.sleep(1)
    raise AssertionError(f"{what}: {task_xml()[:1500]}")


def auto_check():
    r = subprocess.run([str(EXE), "--auto-check"], cwd=work, env=ENV, timeout=600)
    return r.returncode


def idle_state():
    # Startup sync and manual checks both run in worker threads.
    for _ in range(90):
        state = call("/api/state")
        if state["background"] and not state["engine"]["running"]:
            return state
        time.sleep(1)
    raise AssertionError("작업 스케줄러 상태 또는 점검 완료를 확인하지 못했습니다")


def assert_unscheduled_profile(state, run_id=None):
    cfg, engine, bg = state["config"], state["engine"], state["background"]
    assert cfg.get("onboarding") is True and cfg["schedule"]["enabled"] is False, cfg["schedule"]
    assert engine["running"] is False and engine["next_run"] is None, engine
    assert bg["supported"] and bg["ok"] and bg["registered"] is False, bg
    assert state["latest_run_id"] == run_id, state["latest_run_id"]


def verify_first_start():
    gui = start_gui()
    try:
        state = idle_state()
        assert_unscheduled_profile(state)
        assert state["config"]["devices"] == [] and not state["config_restored"]
        assert not task_xml(confirm_absence=True) and not runs()
        cfg = call("/api/config", {
            "site_name": "작업 스케줄러 확인",
            "devices": [{"id": "bb1", "role": "BB", "name": "BB-TEST", "host": "127.0.0.1", "port": 1}],
            "schedule": {"enabled": False, "interval_minutes": 60, "align_to_clock": False, "background": True},
            "report": {"excel_auto": False, "notify": False, "open_after": False},
        })["config"]
        assert [(d["host"], d["port"]) for d in cfg["devices"]] == [("127.0.0.1", 1)]
        assert cfg["schedule"]["enabled"] is False and not runs()
        try:
            call("/api/config", {**cfg, "schedule": {**cfg["schedule"], "enabled": True}})
        except urllib.error.HTTPError as exc:
            with exc:
                assert exc.code == 400 and "첫 수동 점검" in json.load(exc)["error"]
        else:
            raise AssertionError("첫 수동 점검 전에 자동 점검을 켤 수 있습니다")
        assert_unscheduled_profile(call("/api/state"))
        assert call("/api/check", {})["started"]
        state = idle_state()
        manual = state["latest_run_id"]
        assert manual and runs() == [(manual, "manual")], runs()
        assert_unscheduled_profile(state, manual)
        assert not task_xml(confirm_absence=True)
    finally:
        stop_gui(gui)
    assert auto_check() == 0 and runs() == [(manual, "manual")]
    assert "자동 점검이 꺼져 있어" in LOG.read_text(encoding="utf-8")
    print("0) 신규 설치 빈 목록·예약 꺼짐, 저장 후 수동 점검 1회, 자동 실행 차단 OK")
    return manual, cfg["devices"]


def verify_migration(expected):
    old_xml = task_xml()
    assert old_xml and "PT30M" in old_xml
    upgrade = work.parent / "upgrade"
    shutil.copytree(SRC, upgrade, ignore=shutil.ignore_patterns("data", "data-demo", "보고서"))
    # With no backup the old task points to the source folder. With a backup,
    # the same EXE must instead restore the Windows user's encrypted settings.
    for restore in (False, True):
        (upgrade / "config" / "config.json").unlink(missing_ok=True)
        env = ENV if restore else dict(ENV, NC_STATE_DIR=str(work.parent / "no-backup"))
        gui = start_gui(upgrade / EXE.name, env)
        try:
            state = idle_state()
            cfg, bg = state["config"], state["background"]
            assert state["config_restored"] is restore and not cfg.get("onboarding")
            for key in ("site_name", "devices", "schedule"):
                assert cfg[key] == expected[key], key
            assert not bg["ok"] and not bg["registered"] and "다른 설치 폴더" in bg["message"], bg
            assert bg["paused_by_other_installation"] is True, bg
            assert state["engine"]["next_run"] is None and state["latest_run_id"] is None
            if not restore:
                # An enabled relative schedule with an empty DB normally fires in 5 seconds.
                time.sleep(6)
                state = call("/api/state")
                assert state["latest_run_id"] is None and not state["engine"]["running"]
            else:
                assert call("/api/check", {})["started"]
                state = idle_state()
                assert state["latest_run_id"] and state["engine"]["next_run"] is None
                assert state["config"]["schedule"] == expected["schedule"]
            assert task_xml() == old_xml, "새 폴더에서 이전 폴더의 예약을 변경했습니다"
        finally:
            stop_gui(gui)
    print("5) 이전 폴더 설정 이전·사용자 사본 복원, 기존 30분 예약 보존 OK")


def powershell_json(script):
    script = "$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false);\n" + script
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                            capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")[-2000:]
    return json.loads(result.stdout.decode("utf-8-sig"))


def scheduler_snapshot():
    # COM provides locale-independent numeric results (schtasks /Query /V does not).
    name = TASK.replace("'", "''")
    return powershell_json(f"""
$service = New-Object -ComObject 'Schedule.Service'
$service.Connect()
$task = $service.GetFolder('\\').GetTask('{name}')
[ordered]@{{
    last_run_time = $task.LastRunTime.ToUniversalTime().ToString('o')
    last_result = [long]$task.LastTaskResult
    state = [int]$task.State
    logon_type = [int]$task.Definition.Principal.LogonType
}} | ConvertTo-Json -Compress
""")


def scheduler_events(since):
    # Read only: do not enable/clear an event channel or change audit policy.
    name = ("\\" + TASK).replace("'", "''")
    return powershell_json(f"""
$start = [DateTimeOffset]::FromUnixTimeMilliseconds({int(since * 1000)}).LocalDateTime
$found = @()
try {{
    $events = Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-TaskScheduler/Operational'; StartTime=$start}} -MaxEvents 200 -ErrorAction Stop
    foreach ($event in $events) {{
        [xml]$xml = $event.ToXml()
        $data = @{{}}
        foreach ($item in $xml.Event.EventData.Data) {{ $data[$item.Name] = [string]$item.'#text' }}
        if ($data['TaskName'] -ne '{name}') {{ continue }}
        foreach ($key in @('ResultCode', 'ErrorCode', 'ErrorValue')) {{
            if ($data.ContainsKey($key)) {{
                $found += [ordered]@{{id=$event.Id; time=$event.TimeCreated.ToUniversalTime().ToString('o'); result=[long]$data[$key]}}
            }}
        }}
    }}
    [ordered]@{{available=$true; events=@($found)}} | ConvertTo-Json -Compress -Depth 4
}} catch {{
    [ordered]@{{available=$false; events=@(); reason='Operational event channel unavailable or has no matching events'}} | ConvertTo-Json -Compress
}}
""")


def verify_scheduler_run():
    # The preceding direct --auto-check just ran. Without this fixture change,
    # app.py correctly skips /Run for interval-300 seconds and no DB delta says
    # nothing about whether Task Scheduler launched the app.
    assert backdate_fixture_auto_runs(DB, 30) > 0, "No disposable auto-run fixture to make due"
    with closing(sqlite3.connect(DB)) as connection:
        last_auto = connection.execute("SELECT MAX(started) FROM runs WHERE trigger='auto'").fetchone()[0]
    assert time.time() - last_auto >= 30 * 60, "The synthetic fixture is not due"
    before = scheduler_snapshot()
    assert before["logon_type"] == 3, before  # keep production InteractiveToken semantics
    assert before["state"] not in (2, 4), before
    previous_runs = runs()
    previous_reports = set((work / "보고서").glob("*.xlsx"))
    log_offset = LOG.stat().st_size
    requested_at = time.time()
    request = subprocess.run(["schtasks", "/Run", "/TN", TASK], capture_output=True, timeout=30)
    print("   schtasks /Run return code:", request.returncode)
    print("   schtasks output:", (request.stdout + request.stderr).decode("mbcs", "replace").strip())
    deadline = time.monotonic() + 90
    while True:
        after = scheduler_snapshot()
        new_runs = [row for row in runs() if row[0] > max((old[0] for old in previous_runs), default=0)]
        new_reports = set((work / "보고서").glob("*.xlsx")) - previous_reports
        with LOG.open("rb") as handle:
            handle.seek(log_offset)
            log_delta = handle.read().decode("utf-8", "replace")
        evidence = dict(before=before, after=after, command_returncode=request.returncode,
                        run_delta=sum(row[1] == "auto" for row in new_runs),
                        report_delta=len(new_reports), log_delta=log_delta)
        result = classify_task_execution(**evidence)
        if result["outcome"] in ("completed", "blocked_no_session") or time.monotonic() >= deadline:
            break
        time.sleep(1)
    events = scheduler_events(requested_at)
    result = classify_task_execution(**evidence, event_results=[event["result"] for event in events["events"]])
    details = {"outcome": result, "before": before, "after": after,
               "request_returncode": request.returncode, "new_auto_rows": evidence["run_delta"],
               "new_reports": sorted(path.name for path in new_reports), "events": events,
               "log_delta": log_delta}
    print("   Scheduled trigger evidence:", json.dumps(details, ensure_ascii=False))
    Path("task_trigger_evidence.json").write_text(json.dumps(details, ensure_ascii=False, indent=2), encoding="utf-8")
    if result["outcome"] == "blocked_no_session":
        print("::warning::Actual scheduled trigger is BLOCKED, not passed: " + result["reason"])
    else:
        assert result["outcome"] == "completed", result
        print("   Actual scheduled trigger PASS: new LastRunTime + LastTaskResult 0 + auto DB row + workbook + completion log")
    return result["outcome"]


def main():
    global SRC, TASK, PORT, BASE, ENV, work, EXE, DB, LOG
    if sys.platform != "win32" or not os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("This fixed-task smoke is for disposable Windows CI only. Use tools/verify_windows_task.ps1 on your PC.")
    SRC = Path(sys.argv[1]).resolve().parent
    TASK = "NetcheckCenter AutoCheck"
    PORT = 8765
    BASE = f"http://127.0.0.1:{PORT}"
    work = Path(tempfile.mkdtemp(prefix="nc_task_")).resolve() / "NetcheckCenter"
    ENV = dict(os.environ, NC_NO_DIALOG="1", NC_ASSUME_YES="1",
               NC_STATE_DIR=str(work.parent / "profile"), LOCALAPPDATA=str(work.parent / "appdata"))
    shutil.copytree(SRC, work, ignore=shutil.ignore_patterns("data", "data-demo", "보고서"))
    EXE = work / "NetcheckCenter.exe"
    assert not (work / "config" / "config.json").exists(), "새 설치 패키지에 운영 설정이 있습니다"
    DB = work / "data" / "netcheck.sqlite3"
    LOG = work / "data" / "netcheck.log"


    assert not task_xml(confirm_absence=True), "이미 등록된 작업이 있어 검증을 중단합니다"
    try:
        manual, devices = verify_first_start()
        gui = start_gui()
        try:
            state = idle_state()
            assert_unscheduled_profile(state, manual)
            cfg = state["config"]
            assert cfg["devices"] == devices and not task_xml(confirm_absence=True) and runs() == [(manual, "manual")]
            print("   재시작 후 장비·첫 수동 결과 유지, 예약 꺼짐 OK")
            cfg["schedule"]["enabled"] = True
            cfg["report"]["excel_auto"] = True
            assert not call("/api/config", cfg)["config"].get("onboarding")
            x = wait_xml(lambda x: "--auto-check" in x, "작업이 등록되지 않음")
            # 임시 폴더가 짧은 이름(RUNNER~1)일 수 있어 폴더 이름과 실행 파일 이름으로 비교
            assert work.parent.name.lower() in x.lower() and "netcheckcenter.exe" in x.lower(), x
            assert "PT60M" in x or "PT1H<" in x, x   # Windows가 60분을 PT1H로 바꿔 저장
            timing = call("/api/state")["engine"]
            assert timing["next_run"] and 59 * 60 <= timing["next_run"] - timing["now"] <= 3600, timing
            assert runs() == [(manual, "manual")], "자동 점검을 켜자마자 실행되었습니다"
            print("1) 작업 스케줄러 등록 OK (이 EXE, 60분마다)")

            n = len(runs())
            assert auto_check() == 0
            assert len(runs()) == n, "프로그램이 켜져 있는데 작업 스케줄러 실행이 점검을 했습니다"
            assert "그쪽 자동 점검에 맡깁니다" in LOG.read_text(encoding="utf-8")
            print("2) 프로그램이 켜져 있으면 작업 스케줄러 실행은 바로 끝남 OK")

            cfg = call("/api/state")["config"]
            cfg["schedule"]["interval_minutes"] = 30
            cfg["schedule"]["align_to_clock"] = False  # no timer race during this on-demand smoke
            saved = call("/api/config", cfg)["config"]
            wait_xml(lambda x: "PT30M" in x, "주기 변경이 작업에 반영되지 않음")
            st = call("/api/state")
            print("3) 주기 변경 반영 OK (30분), 화면 상태:", st.get("background"))
            assert st["background"].get("registered"), st.get("background")
        finally:
            stop_gui(gui)
        time.sleep(2)

        n = len(runs())
        code = auto_check()
        rs = runs()
        print("   --auto-check 종료 코드:", code, "기록:", rs[-3:])
        assert code == 0 and len(rs) == n + 1 and rs[-1][1] == "auto", "창이 닫혀 있을 때 점검하지 않았습니다"
        reports = list((work / "보고서").glob("*.xlsx"))
        assert reports, "엑셀 보고서가 저장되지 않았습니다"
        print("4) 창이 닫혀 있으면 창 없이 점검 + 엑셀 저장 OK:", reports[-1].name)

        trigger_outcome = verify_scheduler_run()
        verify_migration(saved)

        gui = start_gui()
        try:
            state = idle_state()
            assert state["background"]["registered"] and state["config"]["schedule"] == saved["schedule"]
            cfg = state["config"]
            cfg["schedule"]["background"] = False
            call("/api/config", cfg)
            wait_xml(lambda x: x == "", "끄기를 했는데 작업이 남아 있음")
            assert not task_xml(confirm_absence=True)
            print("6) '창을 닫아도 자동 점검' 끄면 작업 삭제 OK")
        finally:
            stop_gui(gui)
        print("등록/주기/직접 실행/해제 확인 PASS; actual scheduled trigger:", trigger_outcome)
    finally:
        if work.parent.name.lower() in task_xml().lower():
            subprocess.run(["schtasks", "/Delete", "/TN", TASK, "/F"], capture_output=True)


if __name__ == "__main__":
    main()
