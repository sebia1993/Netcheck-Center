"""Stable barriers for competing real IFNET and local account operations."""
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from nc.config import ConfigStore
from nc.credentials import CredentialStore, Credential
from nc.engine import Engine
from nc.server import App
from nc.store import Store
from nc.ifnet_history import advance,pending
from tests.test_ifnet_history import event,stream,PORT


class ObservedLock:
    def __init__(self,lock,name,trace,hook):
        self.lock,self.name,self.trace,self.hook=lock,name,trace,hook
    def acquire(self,blocking=True,timeout=-1):
        t=threading.current_thread().name
        self.trace.append((t,self.name,"attempt"))
        # Bounded only in the test to collect a deadlock trace and clean up.
        acquired=self.lock.acquire(blocking, min(timeout,2) if timeout>=0 else (2 if blocking else -1))
        if not acquired:raise TimeoutError(f"{t} waits for {self.name}; {self.trace}")
        self.trace.append((t,self.name,"held"))
        try:self.hook(t,self.name)
        except BaseException:
            self.lock.release();raise
        return True
    def release(self):return self.lock.release()
    def __enter__(self):self.acquire();return self
    def __exit__(self,*args):self.release()


class IfnetLockOrder(TestCase):
    def run_case(self,first):
        with TemporaryDirectory() as tmp:
            root=Path(tmp);cfg=ConfigStore(root/"cfg.json")
            cfg.save({"devices":[dict(id="bb",host="192.0.2.1",role="BB",platform="comware")]})
            d=cfg.get()["devices"][0];reg=cfg.account_target_revision(d)
            store=Store(root/"obs.db")
            try:
                creds=CredentialStore(persistent=False);creds.set("shared",Credential("test","fixture"),False)
                sent=[]
                class MockDriver:
                    def open(self,*args):
                        sent.append("open")
                        raise AssertionError("ack must never contact a device")
                eng=Engine(cfg,store,creds,MockDriver());app=App(eng,root)
                base=advance(None,"",observed=1,interface_states={PORT:"UP"})
                one=advance(base,event(100,"PHY","DOWN"),observed=2,interface_states={})
                with store.atomic():store.save_ifnet_state(d,reg,one)
                target=pending(one)[0]["target"]
                code,detail=app._ifnet_detail("bb",target);self.assertEqual(code,200)
                two=advance(one,stream(event(100,"PHY","DOWN"),event(109,"LINK","DOWN"),
                    event(110,"PHY","DOWN",port="Ten-GigabitEthernet1/0/3")),observed=3,interface_states={})
                with store.atomic():store.save_ifnet_state(d,reg,two)
                body={k:detail[k] for k in ("device","target","event_ids","receipt")}
                trace=[];first_held=threading.Event();other_attempt=threading.Event();other_held=threading.Event()
                first_lock=[];results={};errors={}
                second="account" if first=="ack" else "ack"
                def hook(t,name):
                    if t==first and not first_lock:
                        first_lock.append(name);first_held.set()
                        if not other_attempt.wait(2):raise AssertionError("other request did not attempt")
                        if other_first and other_first[0]!=name and not other_held.wait(2):
                            raise AssertionError("other request did not hold separate lock")
                    if t==second:
                        other_held.set()
                other_first=[]
                class Lock(ObservedLock):
                    def acquire(self,*args,**kwargs):
                        if threading.current_thread().name==second and not other_first:
                            other_first.append(self.name);other_attempt.set()
                        return super().acquire(*args,**kwargs)
                cfg._lock=Lock(cfg._lock,"config",trace,hook)
                store._lock=Lock(store._lock,"store",trace,hook)
                def run(kind):
                    try:
                        # Reverse ordering models ack after its normal admission;
                        # actual admission itself takes the engine lock first.
                        results[kind]=((app.handle_post("/api/ifnet/ack",body) if first=="ack" else app._ifnet_ack(body))
                            if kind=="ack" else eng.device_account_states())
                    except BaseException as e:errors[kind]=str(e)
                a=threading.Thread(target=run,args=(first,),name=first)
                b=threading.Thread(target=run,args=(second,),name=second)
                a.start();self.assertTrue(first_held.wait(2));b.start();a.join(6);b.join(6)
                self.assertFalse(a.is_alive() or b.is_alive(),trace)
                self.assertEqual(errors,{},trace)
                self.assertEqual(results["ack"],(200,{"ok":True,"count":1}))
                self.assertEqual(results["account"],{"bb":"common"},trace)
                self.assertEqual(app.handle_post("/api/ifnet/ack",body)[0],409)
                remaining={e["id"] for row in pending(store.ifnet_state(d,reg)) for e in row["events"]}
                self.assertEqual(remaining,{e["id"] for row in pending(two) for e in row["events"]}-set(body["event_ids"]))
                self.assertEqual(sent,[])
            finally:store._db.close()
    def test_recheck_conflict_and_next_exact_target(self):
        from nc.collector import ConnectFailure
        from time import monotonic,sleep
        from unittest.mock import patch
        with TemporaryDirectory() as tmp:
            root=Path(tmp);cfg=ConfigStore(root/"cfg.json")
            cfg.save({"devices":[dict(id="bb",host="192.0.2.1",role="BB",platform="comware")],
                      "ssh":{"retries":0}})
            d=cfg.get()["devices"][0];reg=cfg.account_target_revision(d)
            store=Store(root/"obs.db")
            try:
                creds=CredentialStore(persistent=False);creds.set("shared",Credential("test","fixture"),False)
                sends=[]
                class MockDriver:
                    def open(self,device,*args):
                        sends.append(device["id"])
                        raise ConnectFailure("timeout","synthetic")
                eng=Engine(cfg,store,creds,MockDriver());app=App(eng,root)
                base=advance(None,"",observed=1,interface_states={PORT:"UP"})
                state=advance(base,event(100,"PHY","DOWN"),observed=2,interface_states={})
                with store.atomic():store.save_ifnet_state(d,reg,state)
                _,detail=app._ifnet_detail("bb",pending(state)[0]["target"])
                body={k:detail[k] for k in ("device","target","event_ids","receipt")}
                entered=threading.Event();proceed=threading.Event();results=[]
                real=app._post
                def pause(path,body):
                    if path=="/api/ifnet/ack":entered.set();self.assertTrue(proceed.wait(3))
                    return real(path,body)
                with patch.object(app,"_post",side_effect=pause):
                    worker=threading.Thread(target=lambda:results.append(app.handle_post("/api/ifnet/ack",body)))
                    worker.start();self.assertTrue(entered.wait(2))
                    try:
                        self.assertFalse(eng.start_device_recheck("bb",authorized=lambda:True))
                        self.assertEqual(sends,[])
                    finally:proceed.set();worker.join(4)
                self.assertEqual(results,[(200,{"ok":True,"count":1})])
                self.assertEqual(sends,[])
                self.assertTrue(eng.start_device_recheck("bb",authorized=lambda:True))
                end=monotonic()+4
                while eng.running and monotonic()<end:sleep(.01)
                self.assertFalse(eng.running)
                self.assertEqual(sends,["bb"])
                self.assertEqual(pending(store.ifnet_state(d,reg)),[])
            finally:store._db.close()

    def test_ack_first(self):self.run_case("ack")
    def test_account_first(self):self.run_case("account")
