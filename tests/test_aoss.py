"""ArubaOS-Switch 백본(서울·태평 Aruba 3810M, KB.16.x): 출력 해석 + 가짜 3810M에 실제 SSH 접속해 점검.

출력 모양은 ArubaOS-Switch 16.x 기준 예시입니다. 실제 장비 출력이 다르면 fixtures/aoss_*.txt 를
실제 출력(IP·이름은 가림)으로 바꾸고 nc/aoss.py 해석을 맞추면 됩니다.
"""
import json
import tempfile
import time
import unittest
from pathlib import Path

from nc import aoss as A
from nc import parsers as P
from nc.collector import NetmikoDriver
from nc.config import ConfigStore, normalize_device
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.store import Store
from tests.mock_ssh import MockDevice

FX = Path(__file__).parent / "fixtures"
r = lambda f: (FX / f).read_text(encoding="utf-8")

AOSS_TABLE = {
    "show system": "aoss_show_system.txt",
    "show cpu": "aoss_show_cpu.txt",
    "show interfaces brief": "aoss_interfaces_brief.txt",
    "show lacp": "aoss_lacp.txt",
    "show ip ospf neighbor": "aoss_ospf.txt",
    "show vrrp": "aoss_vrrp.txt",
    "show system power-supply": "aoss_power.txt",
    "show system fans": "aoss_fans.txt",
    "show logging -r": "aoss_logging_r.txt",
}


def aoss_responder(state):
    def resp(cmd):
        if cmd in ("no page", "terminal width 511", "terminal length 1000"):
            return ""
        f = AOSS_TABLE.get(cmd)
        if not f:
            return "Invalid input: " + cmd.split()[-1]
        out = r(f)
        if state.get("port_down") and cmd == "show interfaces brief":
            out = out.replace("  3            SFP+SR    | No        Yes     Up", "  3            SFP+SR    | No        Yes     Down")
        if state.get("port_down") and cmd == "show logging -r":
            out = out.replace("----  Reverse event Log listing: Events Since Boot  ----",
                              "----  Reverse event Log listing: Events Since Boot  ----\n"
                              "W 10/23/26 11:02:41 00077 ports: port 3 is now off-line")
        return out
    return resp


class Parse(unittest.TestCase):
    def test_system_cpu_memory(self):
        s = A.parse_system(r("aoss_show_system.txt"))
        self.assertEqual(s["version"], "KB.16.01.0009")
        self.assertEqual(s["uptime"], 128 * 86400)
        self.assertEqual(s["mem"]["total_kb"], 1001840640 // 1024)        # 장비는 바이트 → KB
        self.assertEqual(s["mem"]["free_kb"], 762371072 // 1024)          # Buffers Free 가 아니라 Memory Free
        c = A.parse_cpu(r("aoss_show_cpu.txt"))
        self.assertEqual((c["5s"], c["1m"], c["5m"]), (5.0, 4.0, 4.0))

    def test_ports_lacp_ospf_vrrp_hw(self):
        self.assertEqual(A.parse_interfaces(r("aoss_interfaces_brief.txt"))["5"], "ADM")
        self.assertEqual(A.parse_lacp(r("aoss_lacp.txt")), {"Trk1": {"selected": 2, "unselected": 0}})
        self.assertEqual(A.parse_ospf(r("aoss_ospf.txt"))[0]["state"], "Full")
        self.assertEqual(A.parse_vrrp(r("aoss_vrrp.txt"))[0]["interface"], "Vlan10")
        self.assertTrue(all(x["state"] == "Normal" for x in A.parse_power(r("aoss_power.txt"))))
        self.assertEqual(len(A.parse_fans(r("aoss_fans.txt"))), 3)
        self.assertEqual(A.parse_power("  2                           Not Present      -- ---------  0  0")[0]["state"], "Absent")
        self.assertEqual(A.parse_power("  1     JL085A    CN1  Failed   AC 120V/240V  0  250")[0]["state"], "Fault")

    def test_event_log(self):
        logs = P.parse_logbuffer(r("aoss_logging_r.txt"))
        self.assertEqual([x["severity_name"] for x in logs], ["정보", "경고", "정보", "치명"])
        rel = P.related_logs("interface", ["5: DOWN"], logs)
        self.assertIn("off-line", rel[0]["text"])

    def test_port_errors(self):
        text = ("  Port         Total Bytes    Total Frames   Errors Rx Drops Tx  Ctrl Limit\n"
                "  ------------ -------------- -------------- --------- --------- ---- -----\n"
                "  1            1,234,567      12,345         0         0         off  0\n"
                "  5            9,876          98             3         1         off  0\n"
                "  Trk1         55,555,555     444,444        12        0         off  0\n")
        self.assertEqual(A.parse_port_errors(text), {"1": 0, "5": 3, "Trk1": 12})

    def test_config(self):
        d = normalize_device({"role": "BB", "name": "서울 백본", "host": "192.0.2.60", "site": "서울", "platform": "aos-s"}, 0)
        self.assertEqual((d["site"], d["platform"], d["id"]), ("서울", "aos-s", "bb-192-0-2-60"))
        self.assertEqual(normalize_device({"role": "BB", "host": "192.0.2.1"}, 0)["platform"], "comware")
        # 사업장·OS는 고르지 않음: 기본 서초(Comware), 서울·태평은 ArubaOS-Switch 고정, 예전 이름도 읽음
        self.assertEqual(normalize_device({"role": "BB", "host": "192.0.2.1"}, 0)["site"], "서초")
        self.assertEqual(normalize_device({"role": "WLC", "host": "192.0.2.9", "site": "서울"}, 0)["site"], "서초")
        old = normalize_device({"role": "BB", "host": "192.0.2.70", "site": "태평로", "platform": "comware"}, 0)
        self.assertEqual((old["site"], old["platform"]), ("태평", "aos-s"))


class DevNetwork(unittest.TestCase):
    """개발망(서초와 같이 운영): 백본 2대 3810M(KB.16.10.0011), IN 7240XM ×2, OUT 7220 ×2 — IP만 넣으면 나머지는 고정"""

    def test_fixed_slots(self):
        from nc.config import FIXED
        bb = normalize_device({"role": "WLC", "host": "192.0.2.81", "slot": "dev-bb1", "site": "서초"}, 0)
        self.assertEqual((bb["role"], bb["site"], bb["platform"]), ("BB", "개발망", "aos-s"))   # 슬롯이 정함
        w = normalize_device({"role": "WLC", "host": "198.51.100.33", "slot": "dev-out1", "cluster": "IN"}, 0)
        self.assertEqual((w["site"], w["cluster"], w["cluster_primary"]), ("개발망", "개발 OUT", False))   # 단독 운영
        self.assertEqual(FIXED["dev-out1"]["model"], "Aruba7220")
        self.assertEqual(FIXED["dev-bb2"]["version"], "KB.16.10.0011")
        # 슬롯 없는 일반 장비는 개발망이라고 써도 서초
        self.assertEqual(normalize_device({"role": "WLC", "host": "198.51.100.40", "site": "개발망"}, 0)["site"], "서초")

    def test_demo_clusters_and_mm(self):
        from tests.test_vrrp_stability import temporary_demo
        from nc.demo import seed_history
        with temporary_demo() as (_, eng, w):
            seed_history(eng, w, runs=2)
            run = eng.store.get_run()
            cl = {c["name"]: (c["members"], c["model"], c["standalone"]) for c in run["summary"]["clusters"]}
            self.assertEqual(cl["개발 IN"], (2, "Aruba7240XM", True))
            self.assertEqual(cl["개발 OUT"], (2, "Aruba7220", True))
            self.assertFalse(cl["IN"][2])
            # MM 관리 밖: MM 보고 상태·클러스터 점검 없음, 클러스터 명령도 보내지 않음
            keys = {c["key"] for c in run["devices"]["dev-in1"]["checks"]}
            self.assertFalse(keys & {"mm_status", "cluster", "clients"})
            self.assertNotIn("membership", {c["cmd_id"] for c in run["devices"]["dev-in1"]["commands"]})
            self.assertEqual(run["devices"]["dev-in1"]["status"], "ok")
            # 개발망 IN 2호기: VRRP는 Master만 판정(내려 둔 그룹은 주의 안 띄움)
            v = next(c for c in run["devices"]["dev-in2"]["checks"] if c["key"] == "vrrp")
            self.assertEqual(v["level"], "ok", v)
            self.assertIn("내려 둔 그룹 2개 제외", v["summary"])
            self.assertEqual(run["devices"]["dev-in2"]["metrics"]["vrrp"], {"Vlan31/31": "Master"})
            # 개발망 백본은 OSPF를 쓰지 않아 OSPF 명령·항목 없음(서울 백본은 그대로)
            self.assertNotIn("ospf", {c["key"] for c in run["devices"]["dev-bb1"]["checks"]})
            self.assertNotIn("ospf", {c["cmd_id"] for c in run["devices"]["dev-bb1"]["commands"]})
            self.assertIn("ospf", {c["key"] for c in run["devices"]["snu-bb"]["checks"]})
            self.assertEqual(run["devices"]["dev-bb1"]["metrics"]["version"], "KB.16.10.0011")
            self.assertEqual(run["devices"]["dev-bb1"]["status"], "ok")


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = {}
        banner = ("\r\nHPE Aruba 3810M 16SFP+ 2-slot Switch\r\nSoftware revision KB.16.01.0009\r\n\r\n"
                  "(C) Copyright 2016 Hewlett Packard Enterprise Development LP\r\n\r\nPress any key to continue\r\n")
        self.sw = MockDevice("SNU-BB-01# ", aoss_responder(self.state), motd=banner)
        cfg = {"devices": [{"id": "snu-bb", "name": "서울 백본", "role": "BB", "host": "127.0.0.1", "port": self.sw.port,
                            "site": "서울", "platform": "aos-s"}],
               "ssh": {"bb_connect_timeout": 20, "bb_command_timeout": 20, "retries": 0}}
        (self.tmp / "config.json").write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
        creds = CredentialStore(persistent=False)
        creds.set("shared", Credential("op", "pw"), False)
        self.store = Store(self.tmp / "db.sqlite")
        self.addCleanup(self.store.close)
        self.engine = Engine(ConfigStore(self.tmp / "config.json"), self.store, creds, NetmikoDriver())
        self.addCleanup(self.engine.stop)

    def tearDown(self):
        self.sw.close()

    def test_full_check_then_port_down(self):
        t0 = time.time()
        run = self.store.get_run(self.engine.run_blocking("manual"))
        d = run["devices"]["snu-bb"]
        self.assertTrue(d["connected"], d.get("error"))
        self.assertEqual((d["site"], d["platform"]), ("서울", "aos-s"))
        ck = {c["key"]: c for c in d["checks"]}
        for k in ("uptime", "cpu", "memory", "interface", "lagg", "ospf", "vrrp", "power", "fan", "log"):
            self.assertIn(k, ck)
        self.assertEqual(ck["cpu"]["level"], "ok")
        self.assertEqual(d["metrics"]["cpu"], 4.0)
        self.assertEqual(d["metrics"]["mem"], 23.9)
        self.assertEqual(d["metrics"]["version"], "KB.16.01.0009")
        self.assertEqual(ck["ospf"]["level"], "ok")
        self.assertEqual(ck["lagg"]["level"], "ok")
        self.assertEqual(ck["vrrp"]["level"], "ok")
        sent = self.sw.received
        self.assertIn("show system", sent)
        self.assertFalse(any(c.startswith("display") for c in sent))          # Comware 명령을 보내지 않음
        self.assertLess(sum(1 for c in sent if c == "show system"), 2)         # show system 한 번(메모리도 여기서)
        # 다음 점검: 포트 3 Down → 장애 + 장비 로그의 발생 시각
        self.state["port_down"] = True
        run = self.store.get_run(self.engine.run_blocking("manual"))
        ck = {c["key"]: c for c in run["devices"]["snu-bb"]["checks"]}
        self.assertEqual(ck["interface"]["level"], "crit")
        self.assertIn("3", ck["interface"]["summary"])
        self.assertIn("off-line", ck["interface"]["logs"][0]["text"])
        self.assertLess(time.time() - t0, 60)


if __name__ == "__main__":
    unittest.main()
