"""관리자 확인 목록: RADIUS 인증 서버 판정, WLC 포트 링크 이벤트, 백본 링크 CRC(30개 이상) → 지우기(장비 명령)."""
import unittest
from pathlib import Path

from nc import parsers as P
from nc.collector import CmdResult
from nc.config import ConfigError, check_clear_command, validate
from nc.demo import seed_history
from nc.evaluate import eval_radius
from nc.remote import REMOTE_POST
from tests.test_vrrp_stability import temporary_demo

TABLE = """Server                 Port  Tmout  AvgRspTm  Tot Rq  Tot Rsp  Rd Err  Uptime     SEQ
------                 ----  -----  --------  ------  -------  ------  ------     ---
ISE-01                 1812  0      42        8000    8000     0       12:3:20    210/209
ISE-02                 1812  40     380       1000    960      0       12:3:20    188/187"""

VERTICAL = """RADIUS Server Statistics
                         ISE-01  ISE-02
                         ------  ------
Acc-Requests             800     900
Acc-Accepts              700     800
Acc-Rejects              90      50
Acc-Challenges           10      0
Timeouts                 0       50
AvgRspTm                 40      2500"""


def res(text):
    return CmdResult("radius", "RADIUS", "show aaa authentication-server radius statistics", text, True)


TH = validate({})["thresholds"]


class RadiusParse(unittest.TestCase):
    def test_table(self):
        s = {x["server"]: x for x in P.parse_radius_stats(TABLE)}
        self.assertEqual((s["ISE-02"]["timeouts"], s["ISE-02"]["requests"], s["ISE-02"]["avg_ms"]), (40, 1000, 380))

    def test_vertical(self):
        s = {x["server"]: x for x in P.parse_radius_stats(VERTICAL)}
        self.assertEqual(s["ISE-02"]["timeouts"], 50)
        self.assertEqual(s["ISE-01"]["responses"], 800)       # 승인+거부+챌린지

    def test_levels(self):
        """판정: 장비 숫자 그대로 Tmout > Acc + Rej 이면 주의, 아니면 정상"""
        c = eval_radius(res(TABLE), TH, {}, {}, {})              # Acc·Rej 열이 없는 표: Tot Rsp(960) vs Tmout 40 → 정상
        self.assertEqual(c["level"], "ok")
        self.assertFalse(c["items"])
        c = eval_radius(res(VERTICAL), TH, {}, {}, {})           # ISE-02: Acc 800 + Rej 50 = 850 vs Tmout 50 → 정상
        self.assertEqual(c["level"], "ok")
        bad = VERTICAL.replace("Timeouts                 0       50", "Timeouts                 0       851")
        c = eval_radius(res(bad), TH, {}, {}, {})                # 851 > 850 → 주의
        self.assertEqual(c["level"], "warn")
        self.assertEqual([i["target"] for i in c["items"]], ["ISE-02"])
        self.assertEqual(c["table"]["cols"], ["Server", "Acc", "Rej", "Acc+Rej", "Tmout", "AvgRspTm", "Tot Rq", "판정"])
        self.assertEqual(c["table"]["rows"][1][3:5], ["850", "851"])
        # 관리자가 지운 뒤(지운 시점 값 기준)로는 그 이후 늘어난 값으로 비교
        ack = {"ISE-02": {"accepts": 800, "rejects": 50, "timeouts": 851}}
        c = eval_radius(res(bad), TH, {"radius_ack": ack}, {}, {})
        self.assertEqual(c["level"], "ok")

    def test_real_aruba_format(self):
        """실제 ArubaOS 형식: 머리글 사이 공백 1칸(Acct Rq Raw Rq … Acc Rej … Tmout AvgRspTm Tot Rq …)"""
        text = (Path(__file__).parent / "fixtures" / "aruba_radius_stats.txt").read_text(encoding="utf-8")
        s = {x["server"]: x for x in P.parse_radius_stats(text)}
        self.assertEqual((s["ISE-02"]["accepts"], s["ISE-02"]["rejects"], s["ISE-02"]["timeouts"], s["ISE-02"]["avg_ms"]),
                         (3100, 1900, 200, 410))
        self.assertEqual(s["cppm-198.51.100.32"]["challenges"], 4142)       # Chal은 결과에 안 넣음
        m = {}
        c = eval_radius(res(text), TH, {}, {}, m)
        # cppm: Acc 725 + Rej 0 = 725 vs Tmout 91 → 정상 / ISE-02: 5,000 vs 200 → 정상
        self.assertEqual(c["level"], "ok")
        self.assertEqual(m["radius"]["ISE-02"]["answers"], 5000)
        bad = text.replace("3100 1900 0        0    0       200 ", "3100 1900 0        0    0       5001")
        m = {}
        c = eval_radius(res(bad), TH, {}, {}, m)
        self.assertEqual(m["radius"]["ISE-02"]["level"], "warn")
        self.assertIn("Tmout 5,001 > Acc+Rej 5,000", m["radius"]["ISE-02"]["why"])
        self.assertEqual(m["radius"]["cppm-198.51.100.32"]["level"], "ok")

    def test_port_and_crc_parse(self):
        ev = P.parse_port_link_events("Port     Link Up  Link Down  Last Change\nGE0/0/0  1        0          25 days\nGE0/0/1  6  5  1 hours")
        self.assertEqual(ev, {"GE0/0/0": [1, 0], "GE0/0/1": [6, 5]})
        crc = P.parse_crc_comware("Ten-GigabitEthernet1/0/5\nCurrent state: UP\n Input:  0 input errors\n         42 CRC, 0 frame\n"
                                  "Vlan-interface10\n         9 CRC")
        self.assertEqual(crc, {"Ten-GigabitEthernet1/0/5": 42})


class ClearCommand(unittest.TestCase):
    def test_whitelist(self):
        self.assertEqual(check_clear_command("reset  counters interface {target}"), "reset counters interface {target}")
        self.assertEqual(check_clear_command("clear port link-event"), "clear port link-event")
        for bad in ("reboot", "reset saved-configuration", "clear counters; reboot", "clear all | save",
                    "display interface", "clear {x}", "reset counters interface {target} && reload", "clear config"):
            with self.assertRaises(ConfigError, msg=bad):
                check_clear_command(bad)
        with self.assertRaises(ConfigError):
            validate({"admin_clear": {"radius": "reload"}})

    def test_remote_cannot_clear(self):
        self.assertNotIn("/api/admin/clear", REMOTE_POST)


class AdminFlow(unittest.TestCase):
    def test_crc_radius_port_items_and_clear(self):
        with temporary_demo() as (_, eng, w):
            seed_history(eng, w, runs=24)
            run = eng.store.get_run()
            ck = lambda d, k: next(c for c in eng.store.get_run()["devices"][d]["checks"] if c["key"] == k)
            crc = ck("bb2", "crc")
            self.assertEqual(crc["level"], "warn")
            self.assertEqual(crc["items"][0]["target"], "Ten-GigabitEthernet1/0/5")
            self.assertEqual(ck("wlc6", "radius")["level"], "warn")
            self.assertEqual(ck("wlc6", "radius")["items"][0]["target"], "ISE-02")
            self.assertEqual(ck("wlc7", "port")["items"][0]["target"], "GE0/0/1")
            self.assertFalse(ck("bb1", "crc").get("items"))
            self.assertIsNotNone(run)

            r = eng.admin_clear("bb2", "crc")                   # 기본: Comware 'reset counters interface …'
            self.assertTrue(r["ok"], r)
            self.assertEqual(r["ran"][0]["command"], "reset counters interface Ten-GigabitEthernet1/0/5")
            r = eng.admin_clear("wlc6", "radius")               # 기본: 'clear aaa authentication-server radius statistics'
            self.assertTrue(r["ok"] and r["device_command"], r)
            self.assertEqual([x["command"] for x in r["ran"]], ["clear aaa authentication-server radius statistics"])
            r = eng.admin_clear("wlc7", "port")                 # 기본: 'clear port link-event'
            self.assertEqual([x["command"] for x in r["ran"]], ["clear port link-event"])
            eng.run_blocking("manual")
            self.assertEqual(ck("bb2", "crc")["level"], "ok")
            self.assertFalse(ck("wlc7", "port").get("items"))
            self.assertIn("관리자 확인", " ".join(e["text"] for e in eng.store.list_events(limit=20)))
            self.assertFalse(eng.admin_clear("bb2", "crc")["ok"])    # 이미 지움
            self.assertFalse(eng.admin_clear("bb2", "cpu")["ok"])    # 지울 수 없는 항목


class ClearAll(unittest.TestCase):
    def test_clear_every_controller_and_backbone(self):
        """관리자 확인 '전체 장비 지우기': 주의가 뜬 장비만이 아니라 접속된 모든 컨트롤러·백본을 지움"""
        with temporary_demo() as (_, eng, w):
            seed_history(eng, w, runs=24)
            sent: list[tuple[str, str]] = []
            real_open = w.open

            def spy_open(dev, cred, ssh):
                sess = real_open(dev, cred, ssh)
                run0 = sess.run
                sess.run = lambda cmd, timeout, _d=dev["id"]: (sent.append((_d, cmd)), run0(cmd, timeout))[1]
                return sess
            w.open = spy_open
            r = eng.admin_clear_all()
            self.assertTrue(r["ok"], r)
            # 컨트롤러 12대(서초 8·개발망 4) · 백본 8대(서초 4 + 3810M 4: 서울·태평·개발망 1·2호기)
            self.assertEqual((r["controllers"], r["backbones"]), (12, 8))
            by = {}
            for d, c in sent:
                by.setdefault(d, []).append(c)
            self.assertEqual(by["wlc1"], ["clear aaa authentication-server radius statistics", "clear port link-event"])
            self.assertEqual(by["dev-in2"], ["clear aaa authentication-server radius statistics", "clear port link-event"])
            self.assertEqual(by["bb1"], ["reset counters interface"])      # 대상 없이 = 모든 인터페이스
            for b in ("snu-bb", "tpr-bb", "dev-bb1", "dev-bb2"):                # 3810M 백본 모두 global
                self.assertEqual(by[b], ["clear statistics global"], b)
            self.assertNotIn("mm1", by)
            w.open = real_open
            eng.run_blocking("manual")
            e = next(c for c in eng.store.get_run()["devices"]["tpr-bb"]["checks"] if c["key"] == "crc")
            self.assertEqual(e["label"], "포트 수신 에러")
            self.assertEqual(eng.store.get_run()["devices"]["tpr-bb"]["metrics"]["crc"]["5"], 0)
            ck = lambda d, k: next(c for c in eng.store.get_run()["devices"][d]["checks"] if c["key"] == k)
            self.assertFalse(ck("bb2", "crc").get("items"))
            self.assertFalse(ck("wlc7", "port").get("items"))
            # 지운 뒤 숫자는 장비에 보이는 그대로(지운 뒤 쌓인 값): ISE-01 Acc 260 = 한 회차 분량
            self.assertEqual(eng.store.get_run()["devices"]["wlc1"]["metrics"]["radius"]["ISE-01"]["accepts"], 260)
        self.assertNotIn("/api/admin/clear_all", REMOTE_POST)  # 휴대폰 화면에서는 불가

    def test_aoss_clear_default_filled_once(self):
        self.assertEqual(validate({"admin_clear": {"crc_aoss": ""}})["admin_clear"]["crc_aoss"], "clear statistics global")
        self.assertEqual(validate({"admin_clear": {"crc_aoss": "clear statistics {target}"}})["admin_clear"]["crc_aoss"],
                         "clear statistics global")                       # v1.6.13 포트별 명령 → global
        # 새 버전에서 사용자가 일부러 비웠으면 그대로
        self.assertEqual(validate({"admin_clear": {"crc_aoss": ""}, "admin_clear_v3": True})["admin_clear"]["crc_aoss"], "")

    def test_old_radius_thresholds_dropped(self):
        t = validate({"thresholds": {"radius_timeout_warn": 1, "radius_timeout_crit": 5}})["thresholds"]
        self.assertNotIn("radius_timeout_warn", t)


if __name__ == "__main__":
    unittest.main()
