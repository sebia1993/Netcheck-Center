"""장애가 '언제' 일어났는지(장비 로그 매칭, 처음 발견·직전 정상) + 모바일 보기(로그인·권한·잠금)."""
import http.cookiejar
import json
import socket
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from nc import parsers as P
from nc.demo import INCIDENT_AT, seed_history
from nc.remote import RemoteAccess, check_password, hash_password
from nc.server import App
from tests.test_vrrp_stability import temporary_demo

LOGS = """Log buffer: Enabled
%Oct 22 12:58:29:000 2026 BB-3 OSPF/5/OSPF_NBR_CHG: OSPF 1 Neighbor 10.0.1.1(Vlan-interface101) changed from FULL to INIT.
%Oct 22 12:57:54:000 2026 BB-3 LAGG/5/LAGG_INACTIVE_PHYSTATE: Member port XGE1/0/2 of aggregation group BAGG20 changed to the inactive state, because the physical state of the port is down.
%Oct 22 12:57:53:000 2026 BB-3 IFNET/3/PHY_UPDOWN: Physical state on the interface Ten-GigabitEthernet1/0/2 changed to down.
%Oct 22 11:00:00:000 2026 BB-3 IFNET/3/PHY_UPDOWN: Physical state on the interface Ten-GigabitEthernet1/0/7 changed to down.
%Oct 22 09:00:00:000 2026 BB-3 SHELL/5/SHELL_LOGIN: op logged in from 192.0.2.50."""


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class WhenItHappened(unittest.TestCase):
    def test_interface_log_matches_short_name(self):
        logs = P.parse_logbuffer(LOGS, 100)
        r = P.related_logs("interface", ["XGE1/0/2: DOWN"], logs)
        self.assertEqual([x["time"][:15] for x in r], ["Oct 22 12:57:53"])  # 1/0/7 은 다른 포트라 제외
        self.assertEqual(time.localtime(r[0]["ts"]).tm_min, 57)

    def test_ospf_and_lacp(self):
        logs = P.parse_logbuffer(LOGS, 100)
        self.assertIn("12:58:29", P.related_logs("ospf", ["10.255.0.1 (Vlan101) Init"], logs)[0]["time"])
        self.assertIn("12:57:54", P.related_logs("lagg", ["BAGG20: Selected 2 → 1"], logs)[0]["time"])
        self.assertEqual(P.related_logs("vrrp", ["Vlan20/20: Master → Backup"], logs), [])

    def test_demo_events_have_times(self):
        with temporary_demo() as (_, eng, w):
            seed_history(eng, w, runs=INCIDENT_AT + 3)
            ev = {e["text"]: e for e in eng.store.list_events(100)}
            down = next(e for k, e in ev.items() if "인터페이스: 기준 대비 Down" in k)
            self.assertAlmostEqual(down["occ_ts"], w.incident_ts, delta=2)      # 장비 로그의 실제 발생 시각
            self.assertLess(down["last_ok"], down["ts"])                          # 직전 정상 점검 ~ 발견 점검
            up = next(e for k, e in ev.items() if "인터페이스 정상 복귀" in k)
            self.assertAlmostEqual(up["occ_ts"], w.recover_ts, delta=2)           # 복구 시각
            run = eng.store.get_run(INCIDENT_AT + 2)                               # 2회째 장애: since 유지
            c = next(c for c in run["devices"]["bb3"]["checks"] if c["key"] == "interface")
            self.assertEqual(c["since"], down["ts"])


class Remote(unittest.TestCase):
    def setUp(self):
        self.tmp, self.eng, _ = self.enterContext(temporary_demo())
        self.eng.run_blocking("manual")
        self.app = App(self.eng, Path(__file__).resolve().parent.parent / "web", version="t")
        self.ra = RemoteAccess(self.app, self.tmp / "remote_auth.json")
        self.addCleanup(self.ra.stop)
        self.app.remote = self.ra
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"

    def _opener(self):
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def _login(self, op, pw):
        data = urllib.parse.urlencode({"password": pw}).encode()
        try:
            r = op.open(self.base + "/login", data=data, timeout=10)
            return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def test_password_hash(self):
        rec = hash_password("abcdef")
        self.assertTrue(check_password("abcdef", rec))
        self.assertFalse(check_password("abcdeg", rec))
        self.assertNotIn("abcdef", json.dumps(rec))

    def test_needs_password_to_start(self):
        self.ra.sync({"remote": {"enabled": True, "port": self.port}})
        self.assertFalse(self.ra.status()["running"])
        with self.assertRaises(ValueError):
            self.ra.set_password("123")

    def test_login_view_and_limits(self):
        code, _ = self.app.handle_post("/api/remote/password", {"password": "secret99"})
        self.assertEqual(code, 200)
        self.ra.sync({"remote": {"enabled": True, "port": self.port}})
        self.assertTrue(self.ra.status()["running"])
        self.assertFalse((self.tmp / "remote_auth.json").read_text().count("secret99"))

        op = self._opener()
        r = op.open(self.base + "/", timeout=10)        # 로그인 전 → 로그인 화면
        self.assertIn("비밀번호", r.read().decode())
        code, body = self._login(op, "wrong")
        self.assertEqual(code, 401)
        code, body = self._login(op, "secret99")
        self.assertEqual(code, 200)
        self.assertIn("window.NC_REMOTE = true", body)
        tok = body.split('window.NC_TOKEN = "')[1].split('"')[0]

        def api(path, payload=None):
            req = urllib.request.Request(self.base + path, data=json.dumps(payload).encode() if payload is not None else None,
                                         headers={"X-NC-Token": tok, "Content-Type": "application/json"})
            try:
                with op.open(req, timeout=20) as r:
                    return r.status, json.loads(r.read() or b"{}")
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read() or b"{}")

        code, st = api("/api/state")
        self.assertEqual(code, 200)
        self.assertTrue(st["remote_view"])
        self.assertEqual(st["credentials"], {})                       # 계정 정보 숨김
        self.assertNotIn("credential_version", st)
        self.assertEqual(api("/api/run")[0], 200)
        self.assertEqual(api("/api/vrrp")[0], 200)
        for path in ("/api/config", "/api/credentials", "/api/console", "/api/quit", "/api/remote/password"):
            self.assertEqual(api(path, {})[0], 403, path)                  # 이 PC에서만
        self.assertIn(api("/api/check", {})[0], (200, 202))              # 지금 점검은 가능
        r = op.open(f"{self.base}/report.xlsx?t={tok}", timeout=30)
        self.assertEqual(r.read()[:2], b"PK")                            # 엑셀 받기
        self.assertEqual(api("/api/logout", {})[0], 200)
        self.assertEqual(api("/api/state")[0], 401)

        # 비밀번호 5번 틀리면 잠금(맞는 비밀번호도 잠시 막힘)
        op2 = self._opener()
        for _ in range(5):
            self._login(op2, "nope")
        code, body = self._login(op2, "secret99")
        self.assertEqual(code, 401)
        self.assertIn("막았습니다", body)

        self.ra.sync({"remote": {"enabled": False, "port": self.port}})   # 끄면 바로 닫힘
        with self.assertRaises(OSError):
            urllib.request.urlopen(self.base + "/login", timeout=3)


if __name__ == "__main__":
    unittest.main()
