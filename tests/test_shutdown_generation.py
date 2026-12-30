"""Deterministic local interruption at pre/post commit boundaries."""
from pathlib import Path
from contextlib import ExitStack, contextmanager
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from threading import Event

from nc.config import ConfigStore
from nc.credentials import CredentialStore
from nc.collector import DeviceCollection
from nc.engine import Engine
from nc.store import Store


class ShutdownGeneration(TestCase):
    def test_cancel_before_commit_and_restart_preserves_history(self):
        with TemporaryDirectory() as td, ExitStack() as cleanup:
            path=Path(td)
            cfg=ConfigStore(path/"config.json")
            cfg.save({"devices":[{"id":"test","role":"BB","host":"192.0.2.1"}]})
            db=Store(path/"runs.db")
            cleanup.callback(db._db.close)
            def engine():
                value=Engine(cfg,db,CredentialStore(persistent=False),object(),demo=True)
                value.demo_quiet=True
                return value
            e=engine()
            with patch("nc.engine.collect_device",return_value=DeviceCollection("test",False)):
                prior=e.run_blocking("auto")
                self.assertIsNotNone(prior)
                arrived,resume=Event(),Event()
                original=db.prune
                def pause(*args):
                    result=original(*args)
                    arrived.set()
                    self.assertTrue(resume.wait(5))
                    return result
                with ThreadPoolExecutor(max_workers=1) as pool,patch.object(db,"prune",side_effect=pause):
                    future=pool.submit(e.run_blocking,"auto")
                    try:
                        self.assertTrue(arrived.wait(5))
                        e.stop()
                    finally:
                        resume.set()
                    self.assertIsNone(future.result(5))
                self.assertEqual([r["id"] for r in db.list_runs()],[prior])
                self.assertIsNone(e.run_blocking("auto"))
                next_id=engine().run_blocking("auto")
                self.assertIsNotNone(next_id)
                self.assertEqual(len(db.list_runs()),2)

    def test_stop_at_commit_boundary_reports_actual_db_result_without_publishing(self):
        with TemporaryDirectory() as td, ExitStack() as cleanup:
            root=Path(td)
            cfg=ConfigStore(root/"config.json")
            cfg.save({"devices":[{"id":"test","role":"BB","host":"192.0.2.1"}],
                      "report":{"excel_auto":True,"notify":False,"folder":str(root/"reports")}})
            db=Store(root/"runs.db")
            cleanup.callback(db._db.close)
            def engine():
                return Engine(cfg,db,CredentialStore(persistent=False),object(),demo=True)
            e=engine()
            arrived,resume=Event(),Event()
            original=db.atomic
            @contextmanager
            def gate(*args,**kwargs):
                with original(*args,**kwargs):
                    yield
                    # All rows written and generation checked, COMMIT not yet executed.
                    arrived.set()
                    self.assertTrue(resume.wait(5))
            with patch("nc.engine.collect_device",return_value=DeviceCollection("test",False)):
                previous=e.run_blocking("auto")
                report=Path(e.last_report)
                before=report.read_bytes()
                with patch.object(db,"atomic",side_effect=gate),ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(e.run_blocking,"auto")
                    try:
                        self.assertTrue(arrived.wait(5))
                        e.stop()
                    finally:
                        resume.set()
                    current=future.result(5)
                self.assertIsNotNone(current)
                self.assertEqual([r["id"] for r in db.list_runs()],[current,previous])
                self.assertEqual(e.last_error,"점검 결과 저장 후 종료했습니다.")
                self.assertEqual(e.last_report,str(report))
                self.assertEqual(report.read_bytes(),before)
                self.assertEqual(list((root/"reports").glob("*.xlsx")),[report])
                self.assertIsNone(e.run_blocking("auto"))
                self.assertIsNotNone(engine().run_blocking("auto"))
                self.assertEqual(len(db.list_runs()),3)

    def test_scheduled_result_records_partial_report_failure_separately(self):
        import app,logging
        from unittest.mock import Mock
        import sys
        from pathlib import Path
        with TemporaryDirectory() as td:
            root=Path(td)
            cfg=root/"config/config.json"
            cfg.parent.mkdir()
            cfg.write_text('{"devices":[{"id":"test","role":"BB","host":"192.0.2.1"}],"schedule":{"enabled":true}}')
            store=Mock()
            store.list_runs.return_value=[]
            e=Mock()
            e.run_bounded.return_value=17
            e.last_report=""
            e.last_error="엑셀 보고서를 저장하지 못했습니다"
            with patch.dict("os.environ",{"LOCALAPPDATA":str(root/"private")}), \
                 patch.object(sys,"argv",["app.py","--auto-check"]),patch("app.base_dirs",return_value=(root,root)), \
                 patch("nc.instance.running_instance",return_value=None),patch("nc.credentials.CredentialStore.load_saved"), \
                 patch("nc.wintask._task_folder",return_value=None), \
                 patch("app.open_store",return_value=store),patch("app.Engine",return_value=e), \
                 patch("app.NetmikoDriver",return_value=object()), \
                 patch("app.RotatingFileHandler",return_value=logging.NullHandler()), \
                 patch("app.logging.basicConfig"),patch("app.logging.shutdown"),patch("app.logging.info") as log:
                self.assertEqual(app.main(),1)
                # Existing run ID remains a committed DB result, not a
                # successful report. Avoid claiming full scheduled completion.
                self.assertTrue(any("저장" in str(c) for c in log.call_args_list))

    def test_process_termination_precommit_postcommit_and_workbook_publication(self):
        import os,subprocess,sys,time
        from zipfile import ZipFile
        script=r"""
import sys,time
from pathlib import Path
from unittest.mock import patch
from nc.config import ConfigStore
from nc.credentials import CredentialStore
from nc.collector import DeviceCollection
from nc.engine import Engine
from nc.store import Store
root=Path(sys.argv[1]); phase=sys.argv[2]
cfg=ConfigStore(root/"config.json")
cfg.save({"devices":[{"id":"test","role":"BB","host":"192.0.2.1"}],
          "report":{"excel_auto":True,"notify":False,"open_after":False}})
store=Store(root/"runs.db")
e=Engine(cfg,store,CredentialStore(persistent=False),object(),demo=True)
e.reports_dir=root/"reports"
def pause():
    (root/"arrived").touch()
    while True:time.sleep(.05)
orig_prune=store.prune
orig_after=e._after_run
orig_replace=Path.replace
def prune(*a,**k):
    value=orig_prune(*a,**k)
    if phase=="before":pause()
    return value
def after(*a,**k):
    if phase=="after":pause()
    return orig_after(*a,**k)
def replace(path,target):
    if phase=="excel" and Path(target).suffix==".xlsx" and path.suffix==".tmp":pause()
    return orig_replace(path,target)
store.prune=prune
e._after_run=after
with patch("nc.engine.collect_device",return_value=DeviceCollection("test",False)),patch.object(Path,"replace",replace):
    rid=e.run_blocking("auto")
    if rid is None:raise RuntimeError("fixture run failed")
store._db.close()
"""
        for phase,added in (("before",0),("after",1),("excel",1)):
            with self.subTest(phase=phase), TemporaryDirectory() as td:
                root=Path(td)
                cmd=[sys.executable,"-c",script,str(root)]
                env={**os.environ,"LOCALAPPDATA":str(root/"private")}
                subprocess.run([*cmd,"normal"],env=env,check=True,timeout=10)
                original={p.name:p.read_bytes() for p in (root/"reports").glob("*.xlsx")}
                self.assertTrue(original)
                with subprocess.Popen([*cmd,phase],env=env) as p:
                    try:
                        deadline=time.monotonic()+10
                        while not (root/"arrived").exists():
                            self.assertIsNone(p.poll())
                            self.assertLess(time.monotonic(),deadline)
                            time.sleep(.01)
                    finally:
                        p.kill()
                        p.wait(5)
                reopened=Store(root/"runs.db")
                try:
                    self.assertEqual(len(reopened.list_runs()),1+added)
                    self.assertEqual(reopened._db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
                finally:reopened._db.close()
                for name,content in original.items():
                    self.assertEqual((root/"reports"/name).read_bytes(),content)
                subprocess.run([*cmd,"normal"],env=env,check=True,timeout=10)
                reopened=Store(root/"runs.db")
                try:self.assertEqual(len(reopened.list_runs()),2+added)
                finally:reopened._db.close()
                for workbook in (root/"reports").glob("*.xlsx"):
                    with ZipFile(workbook) as archive:self.assertIsNone(archive.testzip())
