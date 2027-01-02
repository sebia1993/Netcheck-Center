"""Retention overlap must not turn non-empty source output into empty success."""
from http.client import HTTPConnection
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import time
from urllib.parse import urlencode
from unittest import TestCase
from unittest.mock import patch

from openpyxl import load_workbook
from nc.config import ConfigStore
from nc.collector import CmdResult,DeviceCollection
from nc.credentials import CredentialStore
from nc.engine import Engine
from nc.excel import build_workbook
from nc.server import App,serve,_Server
from nc.store import Store
from nc.remote import RemoteAccess, make_remote_handler


class ReportSnapshot(TestCase):
    def setUp(self):
        root=Path(self.enterContext(TemporaryDirectory()))
        self.root=root
        self.cfg=ConfigStore(root/"config.json")
        cfg=self.cfg.get()
        cfg["report"].update(folder=str(root/"reports"),notify=False,open_after=False)
        self.cfg.save(cfg)
        self.store=Store(root/"db.sqlite3"); self.addCleanup(self.store._db.close)
        self.pruner=Store(root/"db.sqlite3");self.addCleanup(self.pruner._db.close)
        self.engine=Engine(self.cfg,self.store,CredentialStore(persistent=False),object())
        self.app=App(self.engine,Path(__file__).resolve().parents[1]/"web")
        self.output="SYNTHETIC-LONG\n"+"📝"*30000+"\nEND"
        self.evaluation={"summary":{"overall":"ok","counts":{"ok":1}},"devices":{"bb":{
            "id":"bb","name":"Synthetic BB","role":"BB","host":"192.0.2.10","connected":True,
            "status":"ok","metrics":{},"checks":[]}}}
        collections={"bb":DeviceCollection("bb",True,results={
            "long":CmdResult("long","Synthetic long","display version",self.output,True),
            "empty":CmdResult("empty","Synthetic empty","display clock","",True)})}
        now=time.time();self.rid=self.store.save_run(now-40*86400,now-40*86400+1,"manual",self.evaluation,collections,None)
        self.newer=self.store.save_run(now,now+1,"manual",self.evaluation,collections,None)
        run=self.store.get_run(self.rid)
        self.expected=self.rows(build_workbook(run,cfg["site_name"],cfg["thresholds"],lambda d,c:self.store.get_raw(self.rid,d,c)))
        self.assertTrue(any(r[4] and r[1]=="Synthetic long" for r in self.expected))
        self.assertEqual([r[4] for r in self.expected if r[1]=="Synthetic empty"],[None])
        self.pruned=[]

    @staticmethod
    def rows(content):
        book=load_workbook(BytesIO(content),read_only=True)
        try:return list(book["원본 출력"].values)
        finally:book.close()

    def _server(self):
        server=serve(self.app,"127.0.0.1",0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,kwargs={"poll_interval":.02},daemon=True).start()
        self.addCleanup(server.shutdown)
        return server

    def _after_metadata(self, rid=None):
        run=self.original_get_run(rid)
        if run and run["id"]==self.rid and not self.pruned:
            self.pruner.prune(30)
            self.pruned.append(True)
            self.assertIsNone(self.pruner.get_run(self.rid))
            self.assertIsNotNone(self.pruner.get_run(self.newer))
        return run

    def _request(self,server,path,*,token,body=None):
        conn=HTTPConnection("127.0.0.1",server.server_port,timeout=15)
        try:
            conn.request("POST" if body is not None else "GET",path,json.dumps(body) if body is not None else None,
                         {"X-NC-Token":token,"Content-Type":"application/json"})
            r=conn.getresponse(); return r.status,r.read()
        finally:conn.close()

    def _assert_export(self,raw):
        actual=self.rows(raw)
        long_rows=[r for r in actual if r[1]=="Synthetic long"]
        empty_rows=[r for r in actual if r[1]=="Synthetic empty"]
        print("export evidence: long chunks",[(r[3],len(r[4] or ""),r[5]) for r in long_rows],
              "empty",[(r[3],r[4]) for r in empty_rows],flush=True)
        self.assertEqual("".join(r[4] or "" for r in long_rows),self.output)
        self.assertEqual(actual,self.expected)
        self.assertEqual(self.pruned,[True])

    def test_local_http_download_after_concurrent_retention(self):
        server=self._server(); self.original_get_run=self.store.get_run
        path="/report.xlsx?"+urlencode({"id":self.rid,"t":self.app.token})
        with patch.object(self.store,"get_run",side_effect=self._after_metadata):
            status,raw=self._request(server,path,token=self.app.token)
        self.assertEqual(status,200);self._assert_export(raw)
        self.assertEqual(self._request(server,path,token=self.app.token)[0],404)

    def test_local_http_save_after_concurrent_retention(self):
        server=self._server();self.original_get_run=self.store.get_run
        with patch.object(self.store,"get_run",side_effect=self._after_metadata):
            status,raw=self._request(server,"/api/excel_save",token=self.app.token,body={"id":self.rid})
        self.assertEqual(status,200)
        path=Path(json.loads(raw)["path"])
        self.assertTrue(path.is_relative_to(self.root))
        self._assert_export(path.read_bytes())

    def test_remote_html_distinguishes_inline_and_download_for_legacy_run(self):
        ra = RemoteAccess(self.app, self.root / "remote.json")
        ra.set_password("synthetic-only")
        token, _ = ra.login("127.0.0.1", "synthetic-only")
        server = _Server(("127.0.0.1", 0), make_remote_handler(ra))
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        path = "/report?" + urlencode({"id": self.rid, "t": token})
        run = self.store.get_run(self.rid)
        stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime(run["started"]))
        name = f'attachment; filename="netcheck_report_{stamp}_r{self.rid}.html"'
        for suffix, expected in (("", None), ("&download=1", name)):
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=15)
            try:
                conn.request("GET", path + suffix)
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Disposition"), expected)
                self.assertIn("<h1>당시 사업장명 미기록", response.read().decode())
            finally:
                conn.close()

    def test_remote_authenticated_download_after_concurrent_retention(self):
        ra=RemoteAccess(self.app,self.root/"remote.json");ra.set_password("synthetic-only")
        token,_=ra.login("127.0.0.1","synthetic-only")
        server=_Server(("127.0.0.1",0),make_remote_handler(ra))
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever,kwargs={"poll_interval":.02},daemon=True).start()
        self.addCleanup(server.shutdown)
        path="/report.xlsx?"+urlencode({"id":self.rid,"t":token})
        self.original_get_run=self.store.get_run
        with patch.object(self.store,"get_run",side_effect=self._after_metadata):
            status,raw=self._request(server,path,token=token)
        self.assertEqual(status,200);self._assert_export(raw)
        self.assertEqual(self._request(server,path,token=token)[0],404)

    def test_automatic_report_after_concurrent_retention(self):
        self.original_get_run=self.store.get_run
        with patch.object(self.store,"get_run",side_effect=self._after_metadata):
            self.engine._after_run(self.cfg.get(),self.rid,self.engine._gen)
        path=Path(self.engine.last_report)
        self.assertTrue(path.is_relative_to(self.root))
        self._assert_export(path.read_bytes())

    def test_snapshot_releases_store_lock_before_workbook(self):
        from threading import Event
        entered,done=Event(),Event()
        def prune():
            entered.set()
            self.store.prune(30)
            done.set()
        original=self.store.get_run
        def interleaved(rid=None):
            run=original(rid)
            Thread(target=prune,daemon=True).start()
            self.assertTrue(entered.wait(2))
            # Same-store prune is not allowed to complete inside capture.
            self.assertFalse(done.is_set())
            return run
        with patch.object(self.store,"get_run",side_effect=interleaved):
            run,raw=self.store.report_snapshot(self.rid)
        # Rendering must not retain DB locks or reread the pruned source.
        self.assertTrue(done.wait(3))
        self.assertIsNone(self.store.get_run(self.rid))
        self.assertFalse(self.store._db.in_transaction)
        self.assertEqual(self.rows(build_workbook(run,"",self.cfg.get()["thresholds"],raw))[4:],self.expected[4:])

    def test_read_snapshot_does_not_end_existing_write_transaction(self):
        with self.store.atomic():
            self.store.save_baselines({"bb":{"sample":8}})
            run,raw=self.store.report_snapshot(self.rid)
            self.assertTrue(self.store._db.in_transaction)
            self.assertEqual(raw("bb","long")["output"],self.output)
        self.assertEqual(self.store.baselines(),{"bb":{"sample":8}})
        self.assertFalse(self.store._db.in_transaction)
