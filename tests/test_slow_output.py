"""백본(Comware) 출력이 중간에 멈추거나(2초 이상) '---- More ----'로 나뉘어도 끝까지 읽는지.

예전에는 2초 조용하면 출력이 끝났다고 보고 다음 명령으로 넘어가, 남은 출력이 다음 명령 결과에 섞이고
'출력을 해석하지 못했습니다'가 여러 항목에 떴습니다."""
import json
import tempfile
import time
import unittest
from pathlib import Path

from nc.collector import NetmikoDriver
from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.store import Store
from tests.mock_ssh import MockDevice
from tests.test_e2e_ssh import comware

PAUSE = "\x00PAUSE(3.5)\x00"
MORE = "\x00MORE\x00"


def slow_comware():
    base = comware({})

    def resp(cmd):
        out = base(cmd)
        if cmd == "display ospf peer":           # 표 머리글 뒤에서 3.5초 멈춤
            i = out.index(" Router ID")
            return out[:i] + PAUSE + out[i:]
        if cmd == "display interface brief":     # 화면 나눔이 남아 있는 장비
            lines = out.split("\n")
            return "\n".join(lines[:8]) + MORE + "\n" + "\n".join(lines[8:])
        if cmd == "display link-aggregation summary":
            return PAUSE + out                    # 응답 시작이 늦음
        return out
    return resp


class SlowOutput(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bb = MockDevice("<BB-3>", slow_comware())
        cfg = {"devices": [{"id": "bb3", "name": "BB-3", "role": "BB", "host": "127.0.0.1", "port": self.bb.port}],
               "ssh": {"bb_connect_timeout": 10, "bb_command_timeout": 30, "retries": 0}}
        (self.tmp / "config.json").write_text(json.dumps(cfg))
        creds = CredentialStore(persistent=False)
        creds.set("shared", Credential("op", "pw"), False)
        creds.set("backbone", Credential("op", "pw"), False)
        store = Store(self.tmp / "db.sqlite")
        self.addCleanup(store.close)
        self.engine = Engine(ConfigStore(self.tmp / "config.json"), store, creds, NetmikoDriver())
        self.addCleanup(self.engine.stop)

    def tearDown(self):
        self.bb.close()

    def test_reads_to_prompt(self):
        t0 = time.time()
        run = self.engine.store.get_run(self.engine.run_blocking("manual"))
        d = run["devices"]["bb3"]
        self.assertTrue(d["connected"], d.get("error"))
        ck = {c["key"]: c for c in d["checks"]}
        self.assertEqual(ck["ospf"]["level"], "ok", ck["ospf"])
        self.assertIn("인접 3개", ck["ospf"]["summary"])
        self.assertEqual(ck["interface"]["level"], "ok", ck["interface"])
        self.assertIn("lagg", ck)
        self.assertNotEqual(ck["lagg"]["level"], "unknown", ck["lagg"])
        for c in d["checks"]:
            self.assertNotIn("해석하지 못했습니다", c["summary"], c)
        # 다른 명령의 출력이 섞이지 않음
        raw = self.engine.store.get_raw(run["id"], "bb3", "ospf")["output"]
        self.assertIn("10.255.0.2", raw)                     # 멈춘 뒤의 마지막 줄까지 읽음
        iface = self.engine.store.get_raw(run["id"], "bb3", "interface")["output"]
        self.assertNotIn("More", iface)
        self.assertNotIn("OSPF Process", iface)
        self.assertLess(time.time() - t0, 60)


class BatchSplit(unittest.TestCase):
    """한꺼번에 보낸 명령의 출력 나누기"""

    def sess(self):
        from nc.collector import NetmikoSession

        class C:
            base_prompt = "BB-3"
        return NetmikoSession(C(), timing=True)

    def test_split(self):
        raw = ("display version\r\nComware 7\r\n<BB-3>display ospf peer\r\n Area: 0.0.0.0\r\n peer line\r\n"
               "<BB-3>display fan\r\n Fan 1: Normal\r\n<BB-3>")
        out = self.sess()._split_batch(raw, ["display version", "display ospf peer", "display fan"])
        self.assertEqual(out["display version"], "Comware 7")
        self.assertEqual(out["display ospf peer"], " Area: 0.0.0.0\n peer line")
        self.assertEqual(out["display fan"], " Fan 1: Normal")

    def test_echo_all_first_falls_back(self):
        # 장비가 붙여 넣은 명령을 한꺼번에 먼저 찍어 버리면(출력과 섞임) 나누지 않고 하나씩 실행
        raw = "display version\r\ndisplay ospf peer\r\ndisplay fan\r\nComware 7\r\n<BB-3> Area: 0.0.0.0\r\n<BB-3>"
        self.assertIsNone(self.sess()._split_batch(raw, ["display version", "display ospf peer", "display fan"]))


if __name__ == "__main__":
    unittest.main()
