"""Two isolated Python processes converge on the same migrated identity."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import json
import subprocess
import sys

_SCRIPT=r"""
from pathlib import Path
import os,sys,time
from nc.config import ConfigStore
path,prepared,started,release=map(Path,sys.argv[1:])
if os.environ.get("ROLE")=="first":
    original=ConfigStore._replace_config
    def pause(self,*a,**kw):
        prepared.touch()
        deadline=time.monotonic()+10
        while not release.exists():
            if time.monotonic()>=deadline: raise RuntimeError("fixture barrier")
            time.sleep(.01)
        original(self,*a,**kw)
    ConfigStore._replace_config=pause
else:
    started.touch()
cfg=ConfigStore(path)
print(cfg.account_target_revision(cfg.get()["devices"][0]))
"""


class InitialRegistrationTest(TestCase):
    def test_legacy_two_processes_choose_one_persistent_registration(self):
        import os,time
        from nc.config import ConfigStore
        with TemporaryDirectory() as td:
            root=Path(td)
            path,prepared,started,release=(root/n for n in ("config.json","prepared","started","release"))
            path.write_text(json.dumps({"devices":[{"id":"test-a","host":"192.0.2.42","role":"BB","platform":"comware"}],
                                        "site_name":"preserved site"}),encoding="utf-8")
            cmd=[sys.executable,"-c",_SCRIPT,*map(str,(path,prepared,started,release))]
            def wait(flag):
                deadline=time.monotonic()+5
                while not flag.exists():
                    self.assertLess(time.monotonic(),deadline)
                    time.sleep(.01)
            with subprocess.Popen(cmd,stdout=subprocess.PIPE,text=True,env={**os.environ,"ROLE":"first"}) as a:
                try:
                    wait(prepared)
                    with subprocess.Popen(cmd,stdout=subprocess.PIPE,text=True,env={**os.environ,"ROLE":"second"}) as b:
                        try:
                            wait(started)
                            try: b.wait(.75)
                            except subprocess.TimeoutExpired: pass
                        finally:
                            release.touch()
                        b_id=b.communicate(timeout=5)[0].strip()
                        self.assertEqual(b.returncode,0)
                finally:
                    release.touch()
                a_id=a.communicate(timeout=5)[0].strip()
                self.assertEqual(a.returncode,0)
            cfg=ConfigStore(path)
            self.assertRegex(a_id,r"^[a-f0-9]{32}$")
            self.assertEqual(b_id,a_id)
            self.assertEqual(cfg.account_target_revision(cfg.get()["devices"][0]),a_id)
            self.assertEqual(cfg.get()["site_name"],"preserved site")
