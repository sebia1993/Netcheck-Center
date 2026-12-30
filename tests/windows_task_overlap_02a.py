"""02-A independent source/native Task Scheduler overlap, disposable Windows CI ONLY.

Actual app.main, owned Edge app-mode HWND, HTTP, internal auto scheduler, SQLite, workbook, native DPAPI,
InteractiveToken task and /Run. Only fixture SSH/identity adapter, isolated profile,
unique task action and initial scheduler release gate are substituted. Not EXE proof.
Run: python tests/windows_task_overlap_02a.py
"""
from pathlib import Path
import contextlib
import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error
import uuid
from collections import Counter
from zipfile import ZipFile

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
from tests import windows_task_check as native

CASES = ('general','topology','apply','restore','register')
HOSTS = ('192.0.2.1','192.0.2.2')


def wait_until(fn, label, seconds=60):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        result=fn()
        if result:return result
        time.sleep(.1)
    raise AssertionError(label)


def child(root, task, mode, port):
    import app
    from nc import wintask, appwindow
    from nc.credentials import Credential, CredentialStore
    from nc.engine import Engine
    from nc.store import Store
    from nc.switch_identity import SwitchIdentity
    from unittest.mock import patch
    assert root.name.startswith('nc_overlap_') and (root/'fixture.marker').is_file()
    assert task.startswith('NetcheckCenter 02A Test ') and mode in ('gui','task')
    os.environ['LOCALAPPDATA']=str(root/'private')
    os.environ['NC_NO_DIALOG']='1'
    os.environ['CI']='1'
    trace=root/(mode+'-trace.jsonl')
    import threading
    trace_lock=threading.Lock()
    def record(kind,host,command=None):
        # Only synthetic endpoints accepted. No usernames/passwords/token/output.
        assert host in HOSTS
        with trace_lock, trace.open('a',encoding='utf-8') as f:
            f.write(json.dumps([kind,host,command,time.time_ns()])+"\n")
    class Session:
        def __init__(self,host):self.host=host
        def run(self,command,timeout):
            record('command',self.host,command)
            return 'HPE Comware Software, Version 7.1\nSynthetic fixture output'
        def close(self):record('close',self.host)
    class Driver:
        def open(self,device,account,ssh):
            assert account.username=='synthetic-fixture'
            record('open',device['host'])
            return Session(device['host'])
    def load_virtual(self, profiles):
        self._persistent=False
        self.set('shared',Credential('synthetic-fixture','fixture-only-password'),False)
    actual_app=app.App
    def make_app(*args,**kwargs):
        result=actual_app(*args,**kwargs)
        def inspect(endpoint,account,ssh):
            assert endpoint.host==HOSTS[1]
            record('inspect',endpoint.host)
            return SwitchIdentity('comware','SYNTHETIC-B','HPE FF 5940',None,'7.1','verified')
        result.switch_inspector=inspect
        original_post=result.handle_post
        def observe_post(path,body):
            reply=original_post(path,body)
            if path=='/api/heartbeat' and reply[0]==200 and result.watch and result.watch.window_open:
                (root/'edge-heartbeat').touch()
            return reply
        result.handle_post=observe_post
        return result
    actual_sync=wintask.sync
    def observe_sync(schedule):
        result=actual_sync(schedule)
        if result.get('registered'):
            with (root/'task-sync.log').open('a',encoding='utf-8') as f:f.write('registered\n')
        return result
    original_loop=Engine._scheduler_loop
    def released_loop(self):
        wait_until(lambda:(root/'arm').is_file(),'fixture automatic scheduler not armed',90)
        return original_loop(self)
    original_atomic=Store.atomic
    @contextlib.contextmanager
    def held_atomic(self,*args,**kwargs):
        # Gate before real transaction (no Store/Engine lock held). Only GUI's
        # first automatic write is held; actual /Run must finish before release.
        if not (root/'held').exists():
            (root/'held').touch()
            wait_until(lambda:(root/'release').is_file(),'fixture DB hold not released',90)
        with original_atomic(self,*args,**kwargs):yield
    script=Path(__file__).resolve()
    launch=(sys.executable,subprocess.list2cmdline([str(script),'--child',str(root),task,'task',str(port)]),str(root))
    args=['app.py','--port',str(port)] if mode=='gui' else ['app.py','--auto-check']
    actual_launch=appwindow.launch
    actual_find=appwindow.find_browser
    def require_edge():
        browser=actual_find()
        if not browser or Path(browser).name.casefold()!='msedge.exe':
            (root/'edge-unavailable').touch()
            raise RuntimeError('Native Edge app-mode window unavailable')
        return browser
    def observe_launch(browser,url,profile):
        assert Path(browser).name.casefold()=='msedge.exe'
        assert profile.resolve()==(root/'data/window').resolve()
        proc=actual_launch(browser,url,profile)
        (root/'edge-launch.json').write_text(json.dumps({'pid':proc.pid,'launched_ns':time.time_ns()}),encoding='utf-8')
        return proc
    with contextlib.ExitStack() as stack:
        for obj,name,val in ((app,'base_dirs',lambda:(SOURCE,root)),(app,'NetmikoDriver',Driver),
            (app,'App',make_app),(app,'CredentialStore',lambda **kw:CredentialStore(persistent=False)),
            (CredentialStore,'load_saved',load_virtual),(wintask,'sync',observe_sync),
            (wintask,'TASK_NAME',task),(wintask,'launch_command',lambda:launch),(sys,'argv',args)):
            stack.enter_context(patch.object(obj,name,val))
        if mode=='gui':
            stack.enter_context(patch.object(appwindow,'find_browser',require_edge))
            stack.enter_context(patch.object(appwindow,'launch',observe_launch))
            stack.enter_context(patch.object(Engine,'_scheduler_loop',released_loop))
            stack.enter_context(patch.object(Store,'atomic',held_atomic))
        return app.main()


def call(root,port,path,body=None,expected=200):
    token=json.loads((root/'private/NetcheckCenter/instance.json').read_text(encoding='utf-8'))['token']
    base=f'http://127.0.0.1:{port}'
    request=urllib.request.Request(base+path,data=json.dumps(body).encode() if body is not None else None,
        headers={'X-NC-Token':token,'Content-Type':'application/json','Origin':base})
    try:
        with urllib.request.urlopen(request,timeout=15) as response:code,data=response.status,json.load(response)
    except urllib.error.HTTPError as response:code,data=response.code,json.load(response)
    assert code==expected,(path,expected,code,data.get('status'))
    return data


def changed_topology(cfg):
    proposed=copy.deepcopy(cfg['topology']);proposed['positions']={'seocho':{'fixture-a':[.1,.07]}}
    return proposed


def portable_preview(api,cfg):
    raw=json.loads(api('/api/portable-config',{'action':'export','devices':True,'commands':False,'topology':True,'model_keys':None})['text'])
    raw['sections']['topology']=changed_topology(cfg)
    review=api('/api/portable-config',{'action':'preview','text':json.dumps(raw)})
    assert any(x['section']=='topology' and x['status']=='changed' for x in review['differences'])
    return {'action':'apply','receipt':review['receipt'],'revision':review['revision'],
            'choices':[{'section':'topology','id':'layout','choice':'file'}]}


def mutate_idle(api,case):
    cfg=api('/api/state')['config'];initial=copy.deepcopy(cfg)
    if case in ('apply','restore'):
        action=portable_preview(api,cfg)
        result=api('/api/portable-config',action);assert result['changed']
        cfg=api('/api/state')['config'];assert cfg['topology']!=initial['topology']
        if case=='restore':
            status=api('/api/portable-config',{'action':'status'});assert status['restore_available']
            result=api('/api/portable-config',{'action':'restore','revision':status['revision'],'confirmed':True});assert result['changed']
            assert api('/api/state')['config']['topology']==initial['topology']
    elif case=='register':
        window='a'*32
        result=api('/api/switch-registration',{'action':'preview','window':window,'host':HOSTS[1],'port':22})
        assert result['status']=='review'
        saved=api('/api/switch-registration',{'action':'confirm','window':window,'host':HOSTS[1],'port':22,'receipt':result['receipt']})
        assert saved['status']=='registered'
        assert len(api('/api/state')['config']['devices'])==2


def mutate_active(api,case):
    cfg=api('/api/state')['config'];before=copy.deepcopy(cfg)
    assert api('/api/state')['engine']['running']
    if case=='general':
        cfg['site_name']='Synthetic changed site';api('/api/config',cfg)
        assert api('/api/state')['config']['site_name']==cfg['site_name']
    elif case=='topology':
        proposed=changed_topology(cfg);api('/api/config',{'action':'topology_save','expected':cfg['topology'],'topology':proposed})
        assert api('/api/state')['config']['topology']==proposed
    elif case=='apply':
        # Still request a real explicit reviewed apply while running, but
        # preserve 409, no mutation; change name to produce a genuine delta.
        raw=json.loads(api('/api/portable-config',{'action':'export','devices':True,'commands':False,'topology':True,'model_keys':None})['text'])
        raw['sections']['devices'][0]['name']='Synthetic not applied'
        r=api('/api/portable-config',{'action':'preview','text':json.dumps(raw)})
        api('/api/portable-config',{'action':'apply','receipt':r['receipt'],'revision':r['revision'],
            'choices':[{'section':'devices','id':'fixture-a','choice':'file'}]},409)
        # This restore point is genuinely available after the idle apply.
        status=api('/api/portable-config',{'action':'status'});assert status['restore_available']
        api('/api/portable-config',{'action':'restore','revision':status['revision'],'confirmed':True},409)
    elif case=='restore':
        r=api('/api/portable-config',{'action':'status'})
        api('/api/portable-config',{'action':'restore','revision':r['revision'],'confirmed':True},409)
    else:
        # Guard precedes network inspection, even for an otherwise valid new endpoint.
        api('/api/switch-registration',{'action':'preview','window':'a'*32,'host':'192.0.2.3','port':22},409)
    if case not in ('general','topology'):assert api('/api/state')['config']==before


def trace(root,mode):
    file=root/(mode+'-trace.jsonl')
    return [json.loads(s) for s in file.read_text(encoding='utf-8').splitlines()] if file.exists() else []


def proof(rows,expected_hosts):
    opens=Counter(row[1] for row in rows if row[0]=='open');closes=Counter(row[1] for row in rows if row[0]=='close')
    assert opens==closes==Counter(expected_hosts),(opens,closes,expected_hosts)
    commands={host:[row[2] for row in rows if row[0]=='command' and row[1]==host] for host in expected_hosts}
    assert all(commands.values()),commands
    return commands


def native_run(root, expect_deferred, record):
    before=native.scheduler_snapshot();assert before['logon_type']==3 and before['state'] not in (2,4)
    offset=native.LOG.stat().st_size;when=time.time()
    record('task_request',before=before,requested_at_ns=int(when*1e9))
    request=subprocess.run(['schtasks','/Run','/TN',native.TASK],capture_output=True,timeout=30)
    def completed():
        value=native.scheduler_snapshot()
        if native.scheduler_pending(value):return None
        if value['last_run_time']>before['last_run_time']:return value
        if (int(value['last_result'])&0xffffffff)==0x80041320 and value['last_result']!=before['last_result']:return value
    try:after=wait_until(completed,'native scheduled action not proved',90)
    except AssertionError:
        record('task_wait_failed',after=native.scheduler_snapshot(),request_returncode=request.returncode,
               events=native.scheduler_events(when))
        raise
    with native.LOG.open('rb') as f:f.seek(offset);log=f.read().decode('utf-8','replace')
    events=native.scheduler_events(when)
    record('task_exit_observed',after=after,request_returncode=request.returncode,events=events,
           app_entry_deferred='그쪽 자동 점검에 맡깁니다' in log,
           app_entry_completed='[작업 스케줄러] 점검 완료' in log)
    if expect_deferred:
        result=native.classify_task_execution(before=before,after=after,command_returncode=request.returncode,
            run_delta=0,report_delta=0,log_delta=log,event_results=[x['result'] for x in events['events']])
        assert result['outcome']=='started_skipped',result
        assert after['last_run_time']>before['last_run_time'] and after['last_result']==0
        assert '그쪽 자동 점검에 맡깁니다' in log and not trace(root,'task')
    else:
        result=native.classify_task_execution(before=before,after=after,command_returncode=request.returncode,
            run_delta=sum(r[1]=='auto' for r in native.runs())-1,report_delta=len(list((root/'보고서').glob('*.xlsx')))-1,
            log_delta=log,event_results=[x['result'] for x in events['events']])
        assert result['outcome']=='completed',result
    return {'outcome':result['outcome'],'last_run_advanced':after['last_run_time']>before['last_run_time'],
            'last_result':after['last_result'],'requested_at_ns':int(when*1e9),'last_run_time':after['last_run_time'],
            'completed_at_ns':time.time_ns(),'logon_type':after['logon_type'],'request_returncode':request.returncode}


def owned_edge_window(root):
    """Require exact launched PID + visible product HWND in the actual desktop."""
    from nc import appwindow
    import ctypes
    from ctypes import wintypes
    try: launched=json.loads((root/'edge-launch.json').read_text(encoding='utf-8'))
    except (OSError,ValueError):return None
    owner=launched['pid']
    if appwindow._process_exe(owner)!='msedge.exe':return None
    for hwnd in appwindow._find_windows(browser_only=True):
        pid=wintypes.DWORD()
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd,ctypes.byref(pid))
        if pid.value==owner:
            return {'pid':owner,'hwnd':int(hwnd),'launched_ns':launched['launched_ns'],'observed_ns':time.time_ns()}
    return None


def exact_window_closed(proof):
    import ctypes
    from ctypes import wintypes
    if not ctypes.windll.user32.IsWindow(proof['hwnd']):return True
    pid=wintypes.DWORD()
    ctypes.windll.user32.GetWindowThreadProcessId(proof['hwnd'],ctypes.byref(pid))
    return pid.value!=proof['pid']


def case_run(case,report):
    detail={'case':case,'status':'started','phases':{}}
    report(detail)
    def phase(name,**evidence):
        detail['phases'][name]={'at_ns':time.time_ns(),**evidence};report(detail)
    with tempfile.TemporaryDirectory(prefix='nc_overlap_') as td:
        root=Path(td).resolve();(root/'fixture.marker').touch();(root/'config').mkdir()
        (root/'config/config.json').write_text(json.dumps({'devices':[{'id':'fixture-a','host':HOSTS[0],'role':'BB','name':'Synthetic A'}],
            'schedule':{'enabled':True,'background':True,'interval_minutes':60,'align_to_clock':False},
            'ssh':{'retries':0,'batch':False},'report':{'excel_auto':True,'notify':False,'open_after':False}}),encoding='utf-8')
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        task='NetcheckCenter 02A Test '+uuid.uuid4().hex
        native.TASK=task;native.DB=root/'data/netcheck.sqlite3';native.LOG=root/'data/netcheck.log'
        gui=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'--child',str(root),task,'gui',str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def api(path,body=None,expected=200):return call(root,port,path,body,expected)
        try:
            def ready():
                if (root/'edge-unavailable').exists():raise AssertionError('Native Edge app-mode window unavailable')
                try:return api('/api/state')['background'].get('registered')
                except (OSError,ValueError,KeyError):return False
            wait_until(ready,'isolated GUI/task not ready',60)
            def window_ready():
                if (root/'edge-unavailable').exists():raise AssertionError('Native Edge app-mode window unavailable')
                return owned_edge_window(root) if (root/'edge-heartbeat').exists() else None
            initial_window=wait_until(window_ready,'Native Edge PID/HWND plus actual browser heartbeat not proved',60)
            phase('native_window_ready',window=initial_window)
            mutate_idle(api,case);phase('idle_mutation_verified')
            (root/'arm').touch();wait_until(lambda:(root/'held').exists(),'GUI automatic pre-DB hold not reached',40)
            assert not native.runs() and not list((root/'보고서').glob('*.xlsx'))
            phase('pre_db_hold',gui_trace=trace(root,'gui'))
            sync_log=root/'task-sync.log'
            initial_sync=len(sync_log.read_text(encoding='utf-8').splitlines())
            mutate_active(api,case);phase('active_mutation_attempt_verified')
            if case=='general':
                wait_until(lambda:len(sync_log.read_text(encoding='utf-8').splitlines())>initial_sync,
                           'actual native general-save task refresh incomplete')
            expected_hosts=[d['host'] for d in api('/api/state')['config']['devices'] if d['enabled']]
            def exact_action():
                xml=native.task_xml()
                return '--child' in xml and task in xml and root.name.casefold() in xml.casefold()
            wait_until(exact_action,'isolated task action not ready')
            prior_window=owned_edge_window(root);assert prior_window and prior_window['hwnd']==initial_window['hwnd'] and prior_window['pid']==initial_window['pid']
            phase('overlap_request_ready',window=prior_window)
            overlap=native_run(root,True,lambda name,**kw:phase('overlap_'+name,**kw))
            after_window=owned_edge_window(root);assert after_window and after_window['hwnd']==prior_window['hwnd'] and after_window['pid']==prior_window['pid']
            phase('overlap_deferred',window=after_window,scheduled=overlap,task_trace=trace(root,'task'))
            assert not native.runs() and not list((root/'보고서').glob('*.xlsx'))
            (root/'release').touch()
            wait_until(lambda:len(native.runs())==1 and len(list((root/'보고서').glob('*.xlsx')))==1,'GUI DB/workbook not published')
            assert native.runs()[0][1]=='auto'
            first=proof(trace(root,'gui'),expected_hosts)
            phase('gui_committed',gui_trace=trace(root,'gui'))
            first_book=next((root/'보고서').glob('*.xlsx'));first_bytes=first_book.read_bytes()
            with ZipFile(first_book) as z:assert z.testzip() is None
            api('/api/quit',{});gui.wait(30);assert gui.returncode==0
            wait_until(lambda:exact_window_closed(initial_window),'Owned native window did not close on application Quit',15)
            phase('gui_closed_by_app_quit',window_closed=True,exit_code=gui.returncode)
            assert native.backdate_fixture_auto_runs(native.DB,60)==1
            # Distinct native due cycle, original workbook content retained.
            time.sleep(1.1)
            phase('closed_control_request_ready')
            closed=native_run(root,False,lambda name,**kw:phase('closed_'+name,**kw))
            phase('closed_control_completed',scheduled=closed,task_trace=trace(root,'task'))
            assert len(native.runs())==2 and all(r[1]=='auto' for r in native.runs())
            assert first_book.read_bytes()==first_bytes
            books=list((root/'보고서').glob('*.xlsx'));assert len(books)==2
            for book in books:
                with ZipFile(book) as z:assert z.testzip() is None
            second=proof(trace(root,'task'),expected_hosts);assert first==second,(first,second)
            detail.update(status='case_passed_pending_cleanup',overlap=overlap,closed=closed,connections_per_cycle=len(first),commands=first,
                db_rows_per_cycle=1,workbooks_per_cycle=1,guarded_active_mutation=case in ('apply','restore','register'))
            report(detail);return detail
        except BaseException as exc:
            detail.update(status='failed',error_type=type(exc).__name__,gui_trace=trace(root,'gui'),task_trace=trace(root,'task'))
            report(detail);raise
        finally:
            (root/'release').touch()
            if gui.poll() is None:
                # Give the product its normal shutdown path first, even in a failure.
                try:api('/api/quit',{});gui.wait(15)
                except (OSError,subprocess.TimeoutExpired,ValueError,AssertionError):
                    gui.terminate();gui.wait(10)
            # Normal app.quit owns the window shutdown. Failure cleanup may
            # close only the exact visible launched PID/HWND, never unrelated Edge.
            remaining=owned_edge_window(root)
            if remaining:
                import ctypes
                from ctypes import wintypes
                post=ctypes.windll.user32.PostMessageW
                post.argtypes=[wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM]
                post(remaining['hwnd'],0x0010,0,0) # WM_CLOSE
                try:wait_until(lambda:exact_window_closed(remaining),'Fixture Edge window cleanup failed',10)
                except AssertionError:
                    if owned_edge_window(root) and not exact_window_closed(remaining):
                        subprocess.run(['taskkill','/PID',str(remaining['pid']),'/T','/F'],capture_output=True,timeout=15)
                    wait_until(lambda:exact_window_closed(remaining),'Fixture Edge window cleanup failed',10)
            # Exact unique task only. Never delete a product/user task.
            subprocess.run(['schtasks','/End','/TN',task],capture_output=True,timeout=30)
            subprocess.run(['schtasks','/Delete','/TN',task,'/F'],capture_output=True,timeout=30)
            if native.task_xml():
                detail.update(status='failed',error_type='FixtureTaskCleanupFailure');report(detail)
                raise AssertionError('unique fixture task cleanup failed')
            if detail['status']=='case_passed_pending_cleanup':
                detail['status']='passed';phase('fixture_cleanup_complete')


if __name__=='__main__':
    if sys.platform!='win32':
        raise SystemExit('Native overlap is restricted to disposable Windows CI')
    if len(sys.argv)>1 and sys.argv[1]=='--child':
        # Windows Scheduler's InteractiveToken process need not inherit the
        # CI shell environment. Child admission is the dedicated marker/name
        # checked by child(), never the product task or profile.
        raise SystemExit(child(Path(sys.argv[2]),sys.argv[3],sys.argv[4],int(sys.argv[5])))
    if not os.environ.get('CI') or os.environ.get('GITHUB_ACTIONS')!='true':
        raise SystemExit('Native overlap is restricted to disposable Windows CI')
    results={}
    destination=Path('task_overlap_02a_evidence.json')
    def report(item):
        results[item['case']]=copy.deepcopy(item)
        temporary=destination.with_suffix('.tmp')
        temporary.write_text(json.dumps(list(results.values()),ensure_ascii=False,indent=2),encoding='utf-8')
        temporary.replace(destination)
    for case in CASES:
        try:case_run(case,report)
        except Exception as exc:
            item=results.get(case,{"case":case})
            item.update(status="failed",error_type=type(exc).__name__)
            report(item)
            print(f"{case}: {type(exc).__name__}",flush=True)
    print(json.dumps(list(results.values()),ensure_ascii=False,indent=2))
    assert len(results)==len(CASES) and all(v["status"]=="passed" for v in results.values()),"Native overlap incomplete"
