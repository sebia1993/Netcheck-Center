"""Native Windows Task Scheduler stop/recovery at precise product boundaries.

Disposable hosted CI only. Real source app.main --demo --auto-check, SQLite
and workbook write, scheduled Python action (not an instrumented EXE).
No external equipment/account; unique InteractiveToken test task per phase.
"""
import argparse
from contextlib import closing, contextmanager, ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.windows_task_check import powershell_json, scheduler_pending

PHASES = {"collection": 0, "before_commit": 0, "after_commit": 1, "excel_write": 1}
COMPLETE = "[작업 스케줄러] 점검 완료"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def ready(root, phase):
    temporary = root / "arrived.tmp"
    temporary.write_text(json.dumps({"pid": os.getpid(), "phase": phase, "reached_at_utc": utc_now()}), encoding="utf-8")
    temporary.replace(root / "arrived.json")
    while True:
        time.sleep(.05)


def worker(root, phase):
    # All paths and credentials isolated before importing actual app.
    os.environ.update(LOCALAPPDATA=str(root / "private"), CI="1",
                      NC_NO_DIALOG="1", NC_ASSUME_YES="1")
    import app
    import nc.demo as demo
    import nc.excel as excel
    from nc.store import Store
    from nc.config import FIXED
    cfg = root / "data-demo" / "config.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    if not cfg.exists():
        cfg.write_text(json.dumps({
            "site_name": "synthetic scheduler interruption",
            "devices": [demo.DEMO_CONFIG["devices"][0]],
            "removed_fixed_slots": list(FIXED),
            "schedule": {"enabled": True, "background": True, "interval_minutes": 15},
            "report": {"excel_auto": True, "notify": False, "open_after": False},
        }), encoding="utf-8")
    # Remove synthetic wire delays only; run the real parser, engine, DB,
    # report generation and app entrypoint. No actual SSH connection exists.
    original_init = demo.DemoWorld.__init__
    def fast_demo(self, speed=1.0):
        original_init(self, speed=0.0)

    original_run = demo.DemoSession.run
    def collect(self, command, timeout):
        if phase == "collection":
            ready(root, phase)
        return original_run(self, command, timeout)

    original_atomic = Store.atomic
    @contextmanager
    def atomic(self, *args, **kwargs):
        with original_atomic(self, *args, **kwargs):
            yield
            if phase == "before_commit":
                ready(root, phase)
        if phase == "after_commit":
            ready(root, phase)

    original_file = excel.tempfile.NamedTemporaryFile
    @contextmanager
    def temp_file(*args, **kwargs):
        with original_file(*args, **kwargs) as file:
            if (phase != "excel_write" or kwargs.get("suffix") != ".tmp"
                    or Path(file.name).parent.resolve() != (root / "보고서").resolve()):
                yield file
                return
            class PartialWrite:
                name = file.name
                def write(self, data):
                    assert len(data) > 2
                    file.write(data[:len(data)//2])
                    file.flush()
                    os.fsync(file.fileno())
                    ready(root, phase)
                def __getattr__(self, name):
                    return getattr(file, name)
            yield PartialWrite()

    with ExitStack() as stack:
        stack.enter_context(patch("app.base_dirs", return_value=(ROOT, root)))
        stack.enter_context(patch.object(demo.DemoWorld, "__init__", fast_demo))
        stack.enter_context(patch.object(demo.DemoSession, "run", collect))
        stack.enter_context(patch.object(Store, "atomic", atomic))
        stack.enter_context(patch.object(excel.tempfile, "NamedTemporaryFile", temp_file))
        stack.enter_context(patch.object(sys, "argv", ["app.py", "--demo", "--auto-check"]))
        return app.main()


def database(root):
    return root / "data-demo" / "netcheck.sqlite3"


def snapshot(root):
    with closing(sqlite3.connect(database(root))) as db:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        rows = db.execute("SELECT id, trigger FROM runs ORDER BY id").fetchall()
        digests = {}
        for rid, trigger in rows:
            content = []
            for table, key in (("runs", "id"), ("device_results", "run_id"), ("raw_outputs", "run_id"),
                               ("events", "run_id"), ("vrrp_history", "run_id")):
                content.extend(db.execute(f"SELECT * FROM {table} WHERE {key}=? ORDER BY rowid", (rid,)))
            digests[rid] = hashlib.sha256(repr(content).encode()).hexdigest()
        return dict(rows=rows, digests=digests)


def report_hashes(root):
    files = {}
    for path in (root / "보고서").glob("*.xlsx"):
        with ZipFile(path) as archive:
            assert archive.testzip() is None
            assert "xl/workbook.xml" in archive.namelist()
        files[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def make_due(root, ids):
    # Explicit test-only fixture clock preparation, not a runtime wall-clock
    # mock or a production scheduling policy change. Only requested rows.
    with closing(sqlite3.connect(database(root))) as db, db:
        for rid in ids:
            assert db.execute("UPDATE runs SET started=started-960,finished=finished-960 WHERE id=?", (rid,)).rowcount == 1


def logfile(root):
    return (root / "data-demo" / "netcheck.log").read_text(encoding="utf-8")


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def ps(script):
    return powershell_json(script)


def task_status(name):
    return ps(f"""
$s=New-Object -ComObject 'Schedule.Service';$s.Connect()
$t=$s.GetFolder('\\').GetTask({ps_quote(name)})
[ordered]@{{state=[int]$t.State;last_result=[long]$t.LastTaskResult;last_run_time=$t.LastRunTime.ToUniversalTime().ToString('o');logon_type=[int]$t.Definition.Principal.LogonType}} | ConvertTo-Json -Compress
""")


def register(name, root, phase, nonce):
    from nc.wintask import build_xml
    cmd = subprocess.list2cmdline([str(Path(__file__).resolve()), "--worker", str(root),
                                   phase, nonce, "native"])
    xml = root / (name + ".xml")
    xml.write_text(build_xml(15, False, sys.executable, cmd, str(ROOT)), encoding="utf-16")
    # Random unique name, no /F and no lookup/deletion of the product task.
    result = subprocess.run(["schtasks", "/Create", "/TN", name, "/XML", str(xml)],
                            capture_output=True, timeout=30)
    assert result.returncode == 0, "Isolated scheduler XML registration failed"
    try:
        actual = ps(f"""
    $s=New-Object -ComObject 'Schedule.Service';$s.Connect()
    $t=$s.GetFolder('\\').GetTask({ps_quote(name)})
    [xml]$xml=$t.Xml
    [ordered]@{{execution_limit=$t.Definition.Settings.ExecutionTimeLimit;logon_type=[int]$t.Definition.Principal.LogonType;run_level=[int]$t.Definition.Principal.RunLevel;multiple_instances=[int]$t.Definition.Settings.MultipleInstances;interval=[string]$xml.Task.Triggers.TimeTrigger.Repetition.Interval;allow_demand=$t.Definition.Settings.AllowDemandStart;wake=$t.Definition.Settings.WakeToRun;allow_battery=(-not $t.Definition.Settings.DisallowStartIfOnBatteries);continue_battery=(-not $t.Definition.Settings.StopIfGoingOnBatteries);start_available=$t.Definition.Settings.StartWhenAvailable;network_required=$t.Definition.Settings.RunOnlyIfNetworkAvailable;enabled=$t.Definition.Settings.Enabled}} | ConvertTo-Json -Compress
    """)
        expected={"execution_limit":"PT14M","logon_type":3,"run_level":0,
                  "multiple_instances":2,"interval":"PT15M","allow_demand":True,"wake":True,"allow_battery":True,
                  "continue_battery":True,"start_available":True,"network_required":False,"enabled":True}
        assert actual==expected, actual
    except Exception:
        task_command(name,"Unregister")
        raise
    return actual


def task_command(name, verb):
    assert verb in ("Start", "Stop", "Unregister")
    extra = " -Confirm:$false" if verb == "Unregister" else ""
    return ps(f"{verb}-ScheduledTask -TaskName {ps_quote(name)}{extra} | Out-Null; @{{ok=$true}} | ConvertTo-Json -Compress")


def wait_until(test, seconds, label):
    deadline = time.monotonic()+seconds
    while time.monotonic()<deadline:
        value=test()
        if value:
            return value
        time.sleep(.1)
    raise AssertionError("Timed out: "+label)


def native_finish(name, prior):
    def finished():
        s=task_status(name)
        return s if not scheduler_pending(s) and s["last_run_time"] > prior["last_run_time"] else None
    return wait_until(finished, 60, "native scheduler fresh terminal state")


def verify_phase(root, phase, native=True):
    nonce=uuid4().hex
    (root/"fixture-marker.json").write_text(json.dumps({"nonce":nonce,"purpose":"scheduler-interruption"}),encoding="utf-8")
    mode="native" if native else "portable"
    cmd = [sys.executable, str(Path(__file__).resolve()), "--worker", str(root)]
    def worker_cmd(phase):return [*cmd,phase,nonce,mode]
    timeline={}
    subprocess.run(worker_cmd("normal"), check=True, timeout=60, capture_output=True)
    baseline = snapshot(root)
    make_due(root, [baseline["rows"][-1][0]])
    baseline = snapshot(root)
    assert baseline["rows"][-1][1]=="auto"
    old_reports = report_hashes(root)
    assert len(old_reports)==1
    old_log = logfile(root)
    name = f"NetcheckCenter-CI-Interrupt-{uuid4().hex}"
    if native:
        import ctypes
        from ctypes import wintypes
        k=ctypes.WinDLL("kernel32",use_last_error=True)
        k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
        k.OpenProcess.restype=wintypes.HANDLE
        k.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
        k.WaitForSingleObject.restype=wintypes.DWORD
        k.CloseHandle.argtypes=[wintypes.HANDLE]
        registered=False
        handle=None
        try:
            registration=register(name, root, phase, nonce);registered=True
            before=task_status(name); assert before["logon_type"] == 3
            timeline["start_requested_utc"]=utc_now()
            task_command(name,"Start")
            arrival=wait_until(lambda:(root/"arrived.json").exists(),60,"phase receipt")
            receipt=json.loads((root/"arrived.json").read_text())
            assert receipt["phase"]==phase and arrival
            timeline["phase_reached_utc"]=receipt["reached_at_utc"]
            running=task_status(name)
            assert running["state"]==4 and running["last_run_time"]>before["last_run_time"],running
            handle=k.OpenProcess(0x00100000,False,receipt["pid"]) # SYNCHRONIZE only
            assert handle and k.WaitForSingleObject(handle,0)==258,"worker not active"
            if phase=="excel_write":
                partial=list((root/"보고서").glob("*.tmp"))
                assert len(partial)==1 and partial[0].stat().st_size>0
            timeline["stop_requested_utc"]=utc_now()
            task_command(name,"Stop")
            assert k.WaitForSingleObject(handle,15000)==0,"Stop-ScheduledTask did not terminate exact worker"
            timeline["worker_exited_observed_utc"]=utc_now()
            after=native_finish(name,before)
            assert int(after["last_result"]) & 0xffffffff !=0,after
        finally:
            if handle:k.CloseHandle(handle)
            if registered:
                try:
                    if task_status(name)["state"] in (2,4):task_command(name,"Stop")
                finally:task_command(name,"Unregister")
    else:
        # Portable fixture qualification only, never native scheduler proof.
        registration=None
        with subprocess.Popen(worker_cmd(phase),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as process:
            try:
                wait_until(lambda:(root/"arrived.json").exists(),60,"phase receipt")
                timeline["phase_reached_utc"]=json.loads((root/"arrived.json").read_text())["reached_at_utc"]
            finally:
                timeline["stop_requested_utc"]=utc_now();process.kill();process.wait(10)
                timeline["worker_exited_observed_utc"]=utc_now()
        before=running=after=None
    interrupted=snapshot(root)
    timeline["db_and_report_checked_utc"]=utc_now()
    added=PHASES[phase]
    assert len(interrupted["rows"])==len(baseline["rows"])+added
    assert all(interrupted["digests"][rid]==digest for rid,digest in baseline["digests"].items())
    assert report_hashes(root)==old_reports
    stopped_log=logfile(root)[len(old_log):]
    assert "[작업 스케줄러] 창이 닫혀 있어 백그라운드로 점검합니다" in stopped_log
    assert COMPLETE not in stopped_log
    # Only the newly committed interrupted run may need fixture aging for
    # the next legitimate due execution. Preserve all previous row digests.
    if added:make_due(root,[interrupted["rows"][-1][0]])
    restart_baseline=snapshot(root)
    (root/"arrived.json").unlink()
    if native:
        next_name=name+"-Next"
        next_registration=register(next_name, root, "normal", nonce)
        try:
            next_before=task_status(next_name);timeline["recovery_started_utc"]=utc_now();task_command(next_name,"Start")
            next_after=native_finish(next_name,next_before)
            assert next_after["last_result"]==0,next_after
        finally:
            try:
                if task_status(next_name)["state"] in (2,4):task_command(next_name,"Stop")
            finally:task_command(next_name,"Unregister")
    else:
        timeline["recovery_started_utc"]=utc_now()
        subprocess.run(worker_cmd("normal"),check=True,timeout=60,capture_output=True)
        next_registration=None
        next_before=next_after=None
    timeline["recovery_finished_utc"]=utc_now()
    final=snapshot(root)
    assert len(final["rows"])==len(restart_baseline["rows"])+1 and final["rows"][-1][1]=="auto"
    assert all(final["digests"][rid]==digest for rid,digest in restart_baseline["digests"].items())
    files=report_hashes(root)
    assert len(files)==len(old_reports)+1 and all(files[n]==v for n,v in old_reports.items())
    assert logfile(root)[len(old_log)+len(stopped_log):].count(COMPLETE)==1
    return {"phase":phase,"native":native,"timeline":timeline,"registration":registration,"next_registration":next_registration,"before":before,"running":running,"after":after,
            "next_before":next_before,"next_after":next_after,
            "interrupted_committed":added,"old_history_unchanged":True,"old_workbook_unchanged":True,
            "interrupted_normal_completion":False,"next_auto_rows":1,"next_workbooks":1}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--worker",nargs=4)
    parser.add_argument("--portable-fixture",action="store_true")
    parser.add_argument("--output",default="scheduler_interruption_evidence.json")
    args=parser.parse_args()
    if args.worker:
        root=Path(args.worker[0]).resolve()
        if (root.parent != Path(tempfile.gettempdir()).resolve() or
                not root.name.startswith("nc_scheduler_interrupt_") or
                args.worker[1] not in (*PHASES, "normal")):
            raise SystemExit("Worker requires a disposable isolated fixture")
        marker=json.loads((root/"fixture-marker.json").read_text())
        if marker!={"nonce":args.worker[2],"purpose":"scheduler-interruption"}:
            raise SystemExit("Invalid fixture marker")
        if args.worker[3] not in ("native","portable"):
            raise SystemExit("Invalid fixture mode")
        if args.worker[3]=="native" and sys.platform!="win32":
            raise SystemExit("Native fixture requires Windows")
        return worker(root,args.worker[1])
    if not args.portable_fixture and (sys.platform!="win32" or os.environ.get("CI","").lower()!="true" or os.environ.get("GITHUB_ACTIONS","").lower()!="true"):
        raise SystemExit("Native task interruption is disposable Windows CI only")
    evidence=[]
    for phase in PHASES:
        with tempfile.TemporaryDirectory(prefix="nc_scheduler_interrupt_") as td:
            record=verify_phase(Path(td), phase, native=not args.portable_fixture)
        evidence.append(record)
        Path(args.output).write_text(json.dumps(evidence,indent=2),encoding="utf-8")
        print(json.dumps(record),flush=True)
    return 0


if __name__=="__main__":
    sys.exit(main())
