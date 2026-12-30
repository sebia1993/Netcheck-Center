"""WLC 추가 점검(로그·VRRP·포트·ACL·RADIUS·AP 분배)이 점검 항목에 보이는지, 필터 빈 출력, 동시 점검 속도."""
import json
import time
import unittest
from datetime import datetime

from nc import parsers as P
from nc.collector import run_spec
from nc.commands import CommandSpec, WLC_COMMANDS
from nc.config import validate
from nc.demo import seed_history
from tests.test_vrrp_stability import temporary_demo

OFFICIAL_SHOW_VRRP = """Virtual Router 1:
    Description
    Admin State UP, VR State BACKUP
    IP Address 0.0.0.0, MAC Address 00:00:5e:00:01:01, vlan 99
    Priority 100, Advertisement 1 sec, Preemption Disable Delay 0
    Hold time 45 sec
    Auth type NONE ********
    tracking is not enabled"""


class Parsers(unittest.TestCase):
    def test_vrrp_official_example(self):
        g = P.parse_vrrp_aruba(OFFICIAL_SHOW_VRRP)
        self.assertEqual(g, [{"vrid": "1", "state": "Backup", "admin": "UP", "vlan": "99", "ip": "0.0.0.0"}])

    def test_log_groups_new_since_last_check(self):
        now = time.time()
        f = lambda mins: datetime.fromtimestamp(now - mins * 60).strftime("%b %d %H:%M:%S")
        text = "\n".join([
            f"{f(5)}  nanny[1]: <303022> <CRIT> |nanny|  new crit",
            f"{f(120)}  nanny[1]: <303022> <CRIT> |nanny|  old crit",
            f"{f(7)}  vrrpd[1]: <312210> <WARN> |vrrpd|  VRRP state transitioned from BACKUP to MASTER",
            f"{f(9)}  x[1]: <300000> <ALRT> |x|  alert",
            f"{f(9)}  a[1]: <13352> <INFO> |authmgr|  ok",
            f"{f(9)}  s[1]: <501106> <NOTI> |stm|  nothing",
        ])
        g = P.parse_aruba_log_groups(text, now - 3600)
        self.assertEqual((g["wlog_crit"]["total"], g["wlog_crit"]["new"]), (2, 1))
        self.assertEqual(g["wlog_vrrp"]["new"], 1)
        self.assertEqual(g["wlog_alert"]["new"], 1)
        self.assertEqual(g["wlog_13352"]["new"], 1)

    def test_filtered_empty_output_is_ok(self):
        class S:
            def run(self, cmd, timeout):
                return ""
        r = run_spec(S(), CommandSpec("x", "x", ("show log all | include VRRP state transitioned",)), {})
        self.assertTrue(r.ok)
        self.assertEqual(r.error, "")
        r = run_spec(S(), CommandSpec("y", "y", ("show vrrp",)), {})
        self.assertFalse(r.ok)              # 필터 없는 명령이 비면 여전히 실패

    def test_removed_commands(self):
        cmds = [c for s in WLC_COMMANDS for c in s.commands]
        for gone in ("show ap bss-table", "show ap active", "show user", "show datapath utilization"):
            self.assertNotIn(gone, cmds)
        self.assertEqual(sum(1 for s in WLC_COMMANDS for c in s.commands if c.startswith("show log all")), 1)
        self.assertTrue(all(s.optional for s in WLC_COMMANDS if s.id not in ("version", "cpu", "memory")))


class InCheckList(unittest.TestCase):
    def test_wlc_items_visible(self):
        with temporary_demo(lambda c: c.setdefault("extra_commands", {}).update(WLC=["show clock"])) as (_, eng, w):
            seed_history(eng, w, runs=24)
            run = eng.store.get_run()
            keys = {c["key"]: c for c in run["devices"]["wlc6"]["checks"]}
            for k in ("wlog_alert", "wlog_crit", "wlog_vrrp", "wlog_13352", "vrrp", "port", "acl", "radius"):
                self.assertIn(k, keys)
            self.assertNotIn("extra1",keys)
            self.assertEqual(eng.cfg.get()["extra_commands"]["WLC"],["show clock"])
            self.assertEqual(keys["wlog_crit"]["level"], "warn")              # 지난 점검 이후 새 CRIT
            self.assertIn("ap_load", {c["key"] for c in run["devices"]["wlc5"]["checks"]})   # OUT 대표 WLC
            self.assertEqual(run["devices"]["wlc1"]["status"], "ok")           # 추가 명령 때문에 '확인 불가' 안 됨


class Speed(unittest.TestCase):
    def test_parallel_default_and_migration(self):
        self.assertEqual(validate({"ssh": {"parallel": 6}})["ssh"]["parallel"], 16)   # 예전 기본값 → 16
        v = validate({"ssh": {"parallel": 6}})
        self.assertEqual(validate(json.loads(json.dumps(v)))["ssh"]["parallel"], 16)
        self.assertEqual(validate({"ssh": {"parallel": 4, "parallel_v2": True}})["ssh"]["parallel"], 4)  # 사용자가 정한 값 유지

    def test_all_devices_at_once(self):
        with temporary_demo() as (_, eng, w):
            real = w.open

            def slow_open(dev, cred, ssh):
                time.sleep(1.0)               # 장비 한 대 접속에 1초
                return real(dev, cred, ssh)

            w.open = slow_open
            t0 = time.time()
            eng.run_blocking("manual")
            self.assertLess(time.time() - t0, 2.6)   # 14대를 한 번에(예전 6대씩이면 3초 이상)


if __name__ == "__main__":
    unittest.main()
