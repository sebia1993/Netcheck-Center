"""Controllable synthetic transport open and response races; no network."""
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import time
from unittest import TestCase
from unittest.mock import patch
from nc.config import ConfigStore
from nc.credentials import CredentialStore,Credential
from nc.engine import Engine
from nc.store import Store
from nc.server import App
from nc.collector import NO_BATCH


class LateSsh(TestCase):
    def exercise(self,*,whole,batch,late_response=False):
        with TemporaryDirectory() as tmp:
            root=Path(tmp);cfg=ConfigStore(root/"cfg.json")
            cfg.save({"devices":[dict(id="bb",host="192.0.2.1",role="BB",platform="comware")],
                      "ssh":{"batch":batch,"retries":0},"report":{"excel_auto":True,"notify":False,"folder":str(root/"reports")}})
            creds=CredentialStore(persistent=False);creds.set("shared",Credential("fixture","private"),False)
            store=Store(root/"obs.db");old_gate=threading.Event();old_enter=threading.Event()
            new_gate=threading.Event();new_enter=threading.Event();old_closed=threading.Event()
            trace=[];opens=0;lock=threading.Lock()
            def record(idx,kind,commands=()):
                with lock:
                    trace.append((idx,kind,tuple(commands),time.monotonic()))
            class Session:
                def __init__(self,idx):self.idx=idx
                def send(self,kind,commands):
                    record(self.idx,kind,commands)
                    if self.idx==1 and late_response:
                        old_enter.set()
                        if not old_gate.wait(10):raise AssertionError("release missing")
                    return f"synthetic response {self.idx}"
                def run(self,cmd,timeout):return self.send("individual",[cmd])
                def run_batch(self,cmds,timeout):
                    self.send("batch",cmds)
                    return {c:f"synthetic response {self.idx}" for c in cmds}
                def close(self):
                    record(self.idx,"close")
                    if self.idx==1:old_closed.set()
                def abort(self):record(self.idx,"abort")
            class Driver:
                def open(self,*args):
                    nonlocal opens
                    with lock:opens+=1;idx=opens
                    if idx==1 and not late_response:
                        old_enter.set()
                        if not old_gate.wait(10):raise AssertionError("release missing")
                    if idx==2:
                        new_enter.set()
                        if not new_gate.wait(10):raise AssertionError("release missing")
                    return Session(idx)
            e=Engine(cfg,store,creds,Driver());e.device_grace=0
            old=[];new=[]
            a=threading.Thread(target=lambda:old.append(e.run_blocking("old")))
            b=threading.Thread(target=lambda:new.append(e.run_blocking("new")))
            # Only the first fixture deadline is reduced, normal control unchanged.
            with patch("nc.engine.device_time_limit",side_effect=lambda *_:300 if whole or opens else .1):
                try:
                    prior_batch=set(NO_BATCH);NO_BATCH.clear()
                    a.start();self.assertTrue(old_enter.wait(5))
                    if whole:self.assertTrue(e.abandon_stuck_run(force=True))
                    else:a.join(5);self.assertFalse(a.is_alive())
                    # The send and cancel can share one Windows clock tick.
                    # Keep timestamps as evidence, but use ordered events for admission.
                    record(0,"cancel-confirmed")
                    b.start();self.assertTrue(new_enter.wait(5))
                    old_gate.set();self.assertTrue(old_closed.wait(5))
                    new_gate.set();b.join(5);a.join(5)
                    self.assertFalse(a.is_alive() or b.is_alive())
                    self.assertIsNotNone(new[0])
                    self.assertEqual([row["trigger"] for row in store.list_runs()],
                                     ["new"] if whole else ["new","old"])
                    self.assertEqual(App(e,root).state()["latest_run_id"],new[0])
                    self.assertEqual(store.latest_fleet_run_id(),new[0])
                    self.assertEqual(len(list((root/"reports").glob("*.xlsx"))),1 if whole else 2)
                    self.assertTrue(Path(e.last_report).is_file())
                    self.assertEqual(store.get_raw(new[0],"bb","version")["output"],"synthetic response 2")
                    from openpyxl import load_workbook
                    wb=load_workbook(e.last_report,read_only=True)
                    try:
                        values=[str(c) for sheet in wb for row in sheet.values for c in row if c is not None]
                        self.assertFalse(any("synthetic response 1" in c for c in values))
                    finally:wb.close()
                    self.assertTrue(any(r[0]==2 and r[1] in ("batch","individual") for r in trace))
                    boundary=next(i for i,r in enumerate(trace) if r[1]=="cancel-confirmed")
                    late=[r[:3] for r in trace[boundary+1:] if r[0]==1 and r[1] in ("batch","individual")]
                    self.assertEqual(late,[],trace)
                finally:
                    old_gate.set();new_gate.set();a.join(8)
                    if b.ident:b.join(8)
                    NO_BATCH.clear();NO_BATCH.update(prior_batch)
                    store._db.close()
    def test_abandoned_open_batch(self):self.exercise(whole=True,batch=True)
    def test_abandoned_open_individual(self):self.exercise(whole=True,batch=False)
    def test_device_timeout_open_batch(self):self.exercise(whole=False,batch=True)
    def test_device_timeout_open_individual(self):self.exercise(whole=False,batch=False)
    def test_abandoned_response_individual(self):self.exercise(whole=True,batch=False,late_response=True)
    def test_abandoned_response_batch(self):self.exercise(whole=True,batch=True,late_response=True)

    def test_device_timeout_response_individual(self):self.exercise(whole=False,batch=False,late_response=True)
    def test_device_timeout_response_batch(self):self.exercise(whole=False,batch=True,late_response=True)

    def test_netmiko_late_establish_does_not_prepare_or_probe(self):
        from nc.collector import NetmikoDriver,collect_device
        from nc.engine import _abort_session
        from nc.commands import commands_for
        from nc.config import normalize_device
        entered=threading.Event();release=threading.Event();sent=[];closed=[]
        class Conn:
            def _modify_connection_params(self):pass
            def establish_connection(self):
                entered.set()
                if not release.wait(5):raise AssertionError("missing release")
            def _try_session_preparation(self):
                self.write_channel("screen-length disable")
            def write_channel(self,data):sent.append(data)
            def disconnect(self):closed.append(True)
        def factory(**kwargs):
            conn=Conn()
            if kwargs.get("auto_connect",True):
                conn._modify_connection_params();conn.establish_connection();conn._try_session_preparation()
            return conn
        d=normalize_device(dict(id="bb",host="192.0.2.1",role="BB",platform="comware"),0)
        holder={}
        with patch("netmiko.ConnectHandler",side_effect=factory),patch("nc.collector.probe_connection") as probe:
            t=threading.Thread(target=lambda:collect_device(NetmikoDriver(),d,commands_for("BB",platform="comware"),
                Credential("synthetic","secret"),{"retries":0,"batch":False},holder=holder))
            t.start();self.assertTrue(entered.wait(4))
            _abort_session(holder);release.set();t.join(5)
            self.assertFalse(t.is_alive());self.assertEqual(sent,[]);self.assertTrue(closed)
            probe.assert_not_called()
