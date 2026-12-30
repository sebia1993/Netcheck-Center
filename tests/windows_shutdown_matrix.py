"""Opt-in disposable Windows runner: actual app.py window and version replacement boundaries.

Synthetic transport and phase barriers only. No frozen test-mode hooks are
shipped; the normal packaged EXE qualification is a separate required result.
Run: python -m tests.windows_shutdown_matrix
"""
import contextlib
import ctypes
from ctypes import wintypes
import json
import hashlib
from datetime import datetime, timezone
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[1]
PHASES=("collecting","before-commit","after-commit","excel")
MODES=("window","replacement")


def child(root,phase,mode,version,port):
    """Run the real entry point; patch only fixture isolation and barriers."""
    import app
    from nc import appwindow,demo,engine
    from nc.collector import DeviceCollection, CmdResult
    from nc.store import Store
    os.environ.update(LOCALAPPDATA=str(root/"LocalAppData"),APPDATA=str(root/"AppData"),
        NC_STATE_DIR=str(root/"backup"),NC_NO_DIALOG="1",NC_ASSUME_YES="1",
        NC_VERSION_OVERRIDE=version,CI="true")
    app.base_dirs=lambda:(ROOT,root)
    demo.seed_history=lambda *_:None
    original_atomic=Store.atomic
    original_replace=Path.replace
    original_launch=appwindow.launch
    # Portable control labels the exact app process, separate from native windows.
    (root/f"{mode}.pid").write_text(str(os.getpid()),encoding="ascii")

    def pause(tag):
        if phase!=tag:return
        (root/"arrived").write_text(json.dumps({"phase":tag,"pid":os.getpid()}),encoding="ascii")
        while True:time.sleep(.05)

    def collect(driver,device,*args,**kwargs):
        pause("collecting")
        return DeviceCollection(device["id"],False,results={"fixture-raw": CmdResult(
            "fixture-raw","Synthetic raw","fixture-command","synthetic historical evidence",True)})

    @contextlib.contextmanager
    def atomic(store,*args,**kwargs):
        with original_atomic(store,*args,**kwargs):
            yield
            pause("before-commit")
        pause("after-commit")

    def replace(path,target):
        if Path(target).suffix.lower()==".xlsx" and path.suffix==".tmp":
            pause("excel")
        return original_replace(path,target)

    def launch(*args,**kwargs):
        proc=original_launch(*args,**kwargs)
        (root/"window-browser.pid").write_text(str(proc.pid),encoding="ascii")
        return proc

    engine.collect_device=collect
    Store.atomic=atomic
    Path.replace=replace
    appwindow.launch=launch
    if mode=="next-slot":
        # Advance only synthetic time, not the Windows schedule or its
        # execution limit. Native task is still launched by Task Scheduler.
        wall=time.time
        time.time=lambda:wall()+3600
    args={"window":[],"replacement":[],"new":["--no-browser"],
          "scheduled":["--auto-check"],"next-slot":["--auto-check"],"seed":["--check-once"],
          "next-manual":["--check-once"]}[mode]
    sys.argv=["app.py","--demo","--port",str(port),*args]
    return app.main()


def require(value,message):
    if not value:raise RuntimeError(message)


def wait(predicate,description,timeout=40):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        result=predicate()
        if result:return result
        time.sleep(.1)
    raise RuntimeError(description)


def cmd(root,phase,mode,version,port):
    return [sys.executable,"-m","tests.windows_shutdown_matrix","--child",str(root),
            phase,mode,version,str(port)]


def local_http(root,port,path,body=None):
    import urllib.request
    marker=json.loads((root/"LocalAppData/NetcheckCenter/instance-demo.json").read_text())
    payload=None if body is None else json.dumps(body).encode()
    req=urllib.request.Request(f"http://127.0.0.1:{port}{path}",data=payload,
        headers={"X-NC-Token":marker["token"],"Content-Type":"application/json"})
    with urllib.request.urlopen(req,timeout=2) as r:return json.load(r)


def version_ready(root,port,version):
    try:return local_http(root,port,"/api/version").get("version")==version
    except (OSError,ValueError,KeyError):return False


def process_alive(pid):
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.OpenProcess.restype=wintypes.HANDLE
    kernel.OpenProcess.argtypes=(wintypes.DWORD,wintypes.BOOL,wintypes.DWORD)
    kernel.WaitForSingleObject.argtypes=(wintypes.HANDLE,wintypes.DWORD)
    kernel.CloseHandle.argtypes=(wintypes.HANDLE,)
    handle=kernel.OpenProcess(0x100000,False,pid)
    if not handle:
        if ctypes.get_last_error()==87:return False
        raise RuntimeError("exact process termination could not be confirmed")
    try:
        status=kernel.WaitForSingleObject(handle,0)
        require(status in (0,258),"unexpected process wait result")
        return status==258
    finally:kernel.CloseHandle(handle)


def close_exact_window(browser_pid):
    """WM_CLOSE only a visible title-bearing HWND of our recorded browser pid."""
    u=ctypes.windll.user32
    handles=[]
    callback_type=ctypes.WINFUNCTYPE(wintypes.BOOL,wintypes.HWND,wintypes.LPARAM)
    u.EnumWindows.argtypes=(callback_type,wintypes.LPARAM)
    u.GetWindowThreadProcessId.argtypes=(wintypes.HWND,ctypes.POINTER(wintypes.DWORD))
    u.IsWindowVisible.argtypes=(wintypes.HWND,)
    u.GetWindowTextLengthW.argtypes=(wintypes.HWND,)
    u.GetWindowTextW.argtypes=(wintypes.HWND,wintypes.LPWSTR,ctypes.c_int)
    @callback_type
    def collect(hwnd,_):
        pid=wintypes.DWORD()
        u.GetWindowThreadProcessId(hwnd,ctypes.byref(pid))
        if pid.value==browser_pid and u.IsWindowVisible(hwnd):
            size=u.GetWindowTextLengthW(hwnd)
            title=ctypes.create_unicode_buffer(size+1)
            u.GetWindowTextW(hwnd,title,size+1)
            if "무선망 통합 점검" in title.value:handles.append(hwnd)
        return True
    u.EnumWindows(collect,0)
    if len(handles)!=1:return False
    u.PostMessageW.argtypes=(wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM)
    require(u.PostMessageW(handles[0],0x0010,0,0),"WM_CLOSE failed")
    return int(handles[0])


def read_pid(path):
    try:
        value=int(path.read_text(encoding="ascii"))
        return value if value>0 else None
    except (OSError,ValueError):return None


def setup(root,scheduled):
    from nc.config import ConfigStore
    data=root/"data-demo";data.mkdir()
    cfg=ConfigStore(data/"config.json")
    cfg.save({"devices":[{"id":"fixture","role":"BB","host":"192.0.2.1"}],
              "schedule":{"enabled":scheduled,"background":True,"interval_minutes":15,"align_to_clock":False},
              "report":{"excel_auto":True,"notify":False,"open_after":False}})
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    subprocess.run(cmd(root,"normal","seed","1.0.0",port),cwd=ROOT,check=True,timeout=30,
                   stdout=subprocess.DEVNULL)
    # Nonempty prior event/VRRP fixtures make preservation assertions nonvacuous.
    from app import open_store
    store=open_store(data)
    try:
        run=store.list_runs()[0]
        stamp=run["finished"]
        store.add_events([(stamp,run["id"],"fixture","info","fixture-history","synthetic prior event")])
        store.add_vrrp([dict(device_id="fixture",device_name="fixture",grp="1",old="backup",
            new="master",detected=stamp,run_id=run["id"],source="synthetic",
            text="synthetic prior VRRP event")])
    finally:store._db.close()
    return port


HISTORY_TABLES={"runs":("id","id"),"device_results":("run_id","device_id"),
                "raw_outputs":("run_id","device_id,cmd_id"),
                "events":("run_id","id"),"vrrp_history":("run_id","id")}


def now():
    return datetime.now(timezone.utc).isoformat()


def history_rows(store,run_ids):
    # Include every column, including encrypted bytes and actual schema
    # extensions. No historical row content is emitted.
    result={}
    for rid in run_ids:
        result[rid]={}
        for table,(scope,order) in HISTORY_TABLES.items():
            rows=tuple(tuple(row) for row in store._db.execute(
                f"SELECT * FROM {table} WHERE {scope}=? ORDER BY {order}",(rid,)))
            result[rid][table]={"count":len(rows),"sha256":hashlib.sha256(repr(rows).encode()).hexdigest()}
    return result


def read_state(root):
    from app import open_store
    store=open_store(root/"data-demo")
    try:
        require(store._db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","SQLite integrity failure")
        rows=store.list_runs()
        history=history_rows(store,[row["id"] for row in rows])
    finally:store._db.close()
    reports={p.name:p.read_bytes() for p in (root/"보고서").glob("*.xlsx")}
    for name in reports:
        with ZipFile(root/"보고서"/name) as archive:require(archive.testzip() is None,"workbook invalid")
    return tuple(row["id"] for row in rows),reports,history


def matrix_case(root,mode,phase,progress):
    require(mode in MODES and phase in PHASES,"unknown native window case")
    port=setup(root,False)
    before_ids,before_files,before_history=read_state(root)
    require(len(before_ids)==len(before_files)==1,"exact initial run/report required")
    require(all(info["count"]>0 for info in before_history[before_ids[0]].values()),
            "nonempty prior history required for every table")
    progress.update(started_at=now(),prior_history=before_history,prior_integrity="ok")
    old=None;new=None
    try:
        old=subprocess.Popen(cmd(root,phase,mode,"1.0.0",port),cwd=ROOT)
        wait(lambda:version_ready(root,port,"1.0.0"),"old actual application unavailable")
        progress["old_ready_at"]=now()
        progress["old_version"]="1.0.0"
        if mode=="window":
            wait(lambda:read_pid(root/"window-browser.pid"),"actual Edge app process not launched")
        local_http(root,port,"/api/check",{})
        def arrived():
            try:
                marker=json.loads((root/"arrived").read_text())
                return marker if marker.get("phase")==phase and type(marker.get("pid")) is int else None
            except (ValueError,OSError):return None
        evidence=wait(arrived,"exact synthetic inspection did not reach requested boundary")
        pid=evidence["pid"]
        require(process_alive(pid) and old.pid==pid,"unexpected inspection process")
        progress.update(boundary_at=now(),old_pid=pid,old_owner_verified=True)
        if mode=="window":
            browser_pid=read_pid(root/"window-browser.pid")
            hwnd=wait(lambda:close_exact_window(browser_pid),"exact native window unavailable for WM_CLOSE")
            progress.update(hwnd=hwnd,browser_pid=browser_pid,exit_requested_at=now(),hwnd_owner_verified=True)
            require(old.wait(45)==0,"window-close process did not exit normally")
        else:
            # Do not arrange the old exit via an HTTP test call. The new
            # actual app.main binds the SAME occupied port, then invokes the
            # product take_over(version mismatch) path and its own approved quit.
            progress["exit_requested_at"]=now()
            new=subprocess.Popen(cmd(root,"normal","new","1.9.1",port),cwd=ROOT)
            wait(lambda:version_ready(root,port,"1.9.1"),"actual replacement did not acquire old instance port")
            marker=json.loads((root/"LocalAppData/NetcheckCenter/instance-demo.json").read_text())
            require(marker.get("pid")==new.pid,"replacement instance owner mismatch")
            progress.update(new_pid=new.pid,new_version="1.9.1",replacement_owner_verified=True,replacement_ready_at=now())
            require(old.wait(35)==0,"prior version did not exit normally")
            local_http(root,port,"/api/quit",{}) # only close the independently verified new instance
            require(new.wait(15)==0,"replacement did not exit normally")
        require(not process_alive(pid),"old process remains live")
        progress["old_exit_verified_at"]=now()
        after_ids,after_files,after_history=read_state(root)
        committed=phase in ("after-commit","excel")
        require(len(after_ids)==len(before_ids)+int(committed),"unexpected DB commit boundary")
        require(set(before_ids)<=set(after_ids),"previous history missing")
        require(all(after_history[rid]==proof for rid,proof in before_history.items()),"prior historical content changed")
        progress.update(interrupted_history=after_history,interrupted_integrity="ok",snapshot_at=now())
        require(after_files==before_files,"completed report changed or interrupted report published")
        logs=(root/"data-demo/netcheck.log").read_text(encoding="utf-8")
        require("[작업 스케줄러] 점검 완료" not in logs,"interrupted run reported normal success")
        if mode=="window":require("프로그램 창이 닫혀 종료합니다" in logs,"no actual WindowWatch exit evidence")
        if mode=="replacement":require("종료합니다" in logs,"no prior application shutdown evidence")
        subprocess.run(cmd(root,"normal","next-manual","1.9.1",port),cwd=ROOT,check=True,
                       timeout=30,stdout=subprocess.DEVNULL)
        final_ids,final_files,final_history=read_state(root)
        require(len(final_ids)==len(after_ids)+1,"fresh next run not exactly once")
        require(all(final_history[rid]==proof for rid,proof in after_history.items()),"prior/interrupted historical content changed on restart")
        progress.update(final_history=final_history,final_integrity="ok",next_run_verified_at=now())
        require(len(final_files)==len(before_files)+1,"fresh next workbook not exactly once")
        require(all(final_files.get(name)==value for name,value in before_files.items()),"old workbook differs")
        return {**progress,"exit_mode":mode,"boundary":phase,"previous_db":len(before_ids),
                "interrupted_db_committed":committed,"interrupted_report_completed":False,
                "next_run_count":len(final_ids)-len(after_ids),"next_report_count":len(final_files)-len(before_files),
                "native_exit":True,"result":"pass"}
    finally:
        # Prefer the candidate's own cleanup, and send quit only when the
        # instance record is the exact process we launched for this case.
        for proc in (new,old):
            if proc is not None and proc.poll() is None:
                try:
                    marker=json.loads((root/"LocalAppData/NetcheckCenter/instance-demo.json").read_text())
                    if marker.get("pid")==proc.pid:
                        local_http(root,port,"/api/quit",{})
                        proc.wait(12)
                except (OSError,ValueError,subprocess.TimeoutExpired):pass
                if proc.poll() is None:proc.kill();proc.wait(10)
        browser_pid=read_pid(root/"window-browser.pid")
        if browser_pid is not None:
            close_exact_window(browser_pid)


def main():
    if len(sys.argv)>1 and sys.argv[1]=="--child":
        root,phase,mode,version,port=sys.argv[2:]
        return child(Path(root),phase,mode,version,int(port))
    # Never close real interactive windows on a workstation.
    if sys.platform!="win32" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("CI","").lower()!="true":
        print("Native matrix not run: disposable GitHub-hosted Windows required")
        return 77
    results=[]
    for mode in MODES:
        for phase in PHASES:
            with TemporaryDirectory(prefix="netcheck-native-shutdown-",ignore_cleanup_errors=True) as td:
                progress={"exit_mode":mode,"boundary":phase,"case_started_at":now()}
                try:result=matrix_case(Path(td),mode,phase,progress)
                except BaseException as exc:
                    result={**progress,"exit_mode":mode,"boundary":phase,"result":"failed","category":type(exc).__name__,
                            "reason":str(exc) if isinstance(exc,RuntimeError) else "native phase failed"}
                result["case_finished_at"]=now()
                print(json.dumps(result,ensure_ascii=False),flush=True)
                results.append(result)
                destination=Path("shutdown_matrix_05_evidence.json")
                temporary=destination.with_suffix(".tmp")
                temporary.write_text(json.dumps(results,ensure_ascii=False,indent=2),encoding="utf-8")
                temporary.replace(destination)
    require(len(results)==8 and all(r["result"]=="pass" for r in results),"native shutdown matrix incomplete")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
