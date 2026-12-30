"""VRRP observations across incomplete tables, process restarts and delayed logs."""
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from nc.collector import CmdResult, DeviceCollection
from nc.config import ConfigStore
from nc.credentials import CredentialStore
from nc.engine import Engine
from nc.store import Store


class VrrpPartialHistory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.start = int(time.time()) - 600
        self.config = ConfigStore(self.root / "config.json")
        self.config.save({"devices": [dict(id="bb", name="BB", role="BB", host="192.0.2.2")]})
        self.open_engine()

    def open_engine(self):
        self.db = Store(self.root / "checks.sqlite3")
        self.addCleanup(self.db._db.close)
        self.engine = Engine(self.config, self.db, CredentialStore(persistent=False), object(), demo=True)
        self.engine.demo_quiet = True
        self.addCleanup(self.engine.stop)

    def restart(self):
        self.engine.stop()
        self.db._db.close()
        self.open_engine()

    def observe(self, step, roles, log=""):
        dc = DeviceCollection("bb", connected=roles is not None)
        if roles is not None:
            lines = [f"Vlan{vlan} 1 {role} 120 100 None 192.0.2.{vlan}" for vlan, role in roles.items()]
            dc.results["vrrp"] = CmdResult("vrrp", "VRRP", "display vrrp", "\n".join(lines), True)
        if log:
            dc.results["log"] = CmdResult("log", "Logs", "display logbuffer reverse", log, True)
        with patch("nc.engine.collect_device", return_value=dc):
            rid = self.engine.run_blocking(now=self.start + 60 * step)
        self.assertIsNotNone(rid, self.engine.last_error)
        return self.db.get_run(rid)

    def log(self, offset, vlan=20):
        local = time.localtime(self.start + offset)
        month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[local.tm_mon - 1]
        stamp = month + time.strftime(" %d %H:%M:%S:123 %Y", local)
        return (f"%{stamp} BB VRRP4/6/VRRP_STATUS_CHANGE: The status of IPv4 virtual router 1 "
                f"(configured on Vlan-interface{vlan}) changed from Backup to Master.")

    def test_unreadable_role_is_present_and_does_not_create_recovery(self):
        roles = {10:"Master", 20:"Backup"}
        self.observe(0, roles)
        unreadable = self.observe(1, {10:"Master", 20:"---"})
        self.assertEqual(unreadable["summary"]["overall"], "unknown")
        row = self.workbook_rows(unreadable)[1]
        self.assertEqual(row[1:4], ("Vlan20/1", None, "상태 확인 불가"))
        self.assertIsNone(row[5])
        self.restart()
        self.observe(2, roles)
        self.assertEqual(self.db.list_vrrp(), [])
        self.assertFalse(any("VRRP" in e["text"] for e in self.db.list_events()))

    def test_valid_transitions_across_unreadable_roles_and_restart(self):
        self.observe(0, {10:"Backup", 20:"Backup"})
        self.observe(1, {10:"Master", 20:"---"})
        self.restart()
        self.observe(2, {10:"---", 20:"Master"})
        run = self.observe(3, {10:"Master", 20:"Master"})
        self.assertEqual(self.db.vrrp_unacked(), 2)
        self.assertEqual({r["grp"]:r["prev_check"] for r in self.db.list_vrrp()},
                         {"Vlan10/1": self.start, "Vlan20/1": self.start})
        windows = run["devices"]["bb"]["vrrp_windows"]
        self.assertEqual(windows["Vlan10/1"]["end"], self.start+60)
        self.assertEqual(windows["Vlan20/1"]["missed"], self.start+60)

    def test_unknown_initial_role_never_seeds_baseline(self):
        self.observe(0, {10:"Unknown", 20:"Backup"})
        self.assertEqual(self.db.baselines()["bb"]["vrrp"], {"Vlan20/1":"Backup"})
        self.assertEqual(self.observe(1, {10:"Master", 20:"Backup"})["summary"]["overall"], "ok")
        self.assertEqual(self.db.vrrp_unacked(), 0)
        self.observe(2, {10:"Backup",20:"---"})
        self.assertEqual(self.db.vrrp_unacked(), 1)
        self.assertEqual(self.observe(3, {10:"Inactive",20:"---"})["summary"]["overall"], "crit")
        self.assertEqual(self.observe(4, {10:"---"})["summary"]["overall"], "crit")

    def test_aoss_unknown_to_master_is_first_valid_role(self):
        self.config.save({"devices":[dict(id="aruba", name="BB", role="BB", host="192.0.2.2", platform="aos-s")]})
        fixture = (Path(__file__).parent/"fixtures"/"aoss_vrrp.txt").read_text(encoding="utf-8")
        for i, role in enumerate(("Unknown", "Master", "Master")):
            result = CmdResult("vrrp", "VRRP", "show vrrp", fixture.replace(": Master", ": " + role), True)
            dc = DeviceCollection("aruba", True, results={"vrrp":result})
            with patch("nc.engine.collect_device", return_value=dc):
                rid = self.engine.run_blocking(now=self.start+i*60)
            self.assertEqual(self.db.get_run(rid)["summary"]["overall"], "ok" if i else "unknown")
        self.assertEqual(self.db.vrrp_unacked(), 0)
        self.assertEqual(self.db.baselines()["aruba"]["vrrp"], {"Vlan10/1":"Master"})

    def test_independent_last_observations_survive_partial_table_and_outage(self):
        self.observe(0, {10: "Backup", 20: "Backup"})
        partial = self.observe(1, {10: "Backup"})
        self.assertEqual(partial["devices"]["bb"]["metrics"]["vrrp"], {"Vlan10/1": "Backup"})
        self.observe(2, None)
        self.restart()
        self.observe(3, {10: "Master", 20: "Master"})
        self.observe(4, {10: "Master", 20: "Master"})
        rows = self.db.list_vrrp()
        self.assertEqual(len(rows), 2)
        self.assertEqual({r["grp"]: r["prev_check"] for r in rows},
                         {"Vlan10/1": self.start + 60, "Vlan20/1": self.start})
        for row in rows:
            self.assertEqual((row["old"], row["new"], row["source"]), ("Backup", "Master", "check"))
            self.assertEqual(row["detected"], self.start + 180)
            self.assertIsNone(row["log_ts"])

    def test_same_role_after_partial_table_is_not_a_change(self):
        both = {10: "Master", 20: "Backup"}
        self.observe(0, both)
        self.observe(1, {10: "Master"})
        self.observe(2, {10: "Master"})
        self.observe(3, both)
        self.assertEqual(self.db.list_vrrp(), [])

    def assert_merged(self, before, offset):
        rows = self.db.list_vrrp()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["id"], row["acked"]), (before["id"], before["acked"]))
        self.assertIsNotNone(row["acked"])
        self.assertEqual(self.db.vrrp_unacked(), 0)
        self.assertEqual((row["grp"], row["old"], row["new"]), ("Vlan20/1", "Backup", "Master"))
        self.assertEqual((row["source"], row["log_ts"]), ("check+log", self.start + offset))

    def test_late_log_enriches_acknowledged_check_without_reopening(self):
        self.observe(0, {10: "Master", 20: "Backup"})
        self.observe(1, {10: "Master", 20: "Master"})
        self.db.ack_vrrp("bb")
        before, = self.db.list_vrrp()
        self.assertEqual(before["source"], "check")
        self.restart()
        for step in (2, 3):
            self.observe(step, {10: "Master", 20: "Master"}, self.log(30))
        self.assert_merged(before, 30)

    def test_logged_transition_then_reobserved_group_keeps_ack_without_log_replay(self):
        self.observe(0, {10: "Master", 20: "Backup"})
        self.observe(1, {10: "Master"}, self.log(30))
        self.db.ack_vrrp("bb")
        before, = self.db.list_vrrp()
        self.assertEqual(before["source"], "log")
        self.restart()
        self.observe(2, {10: "Master", 20: "Master"})
        self.observe(3, {10: "Master", 20: "Master"}, self.log(30))
        self.assert_merged(before, 30)

    def test_log_matches_only_original_vlan_and_actual_time_window(self):
        self.observe(0, {10: "Master", 20: "Backup"})
        self.observe(1, {10: "Master"})
        log = "\n".join((self.log(30, 10), self.log(-30), self.log(35)))
        self.observe(2, {10: "Master", 20: "Master"}, log)
        self.observe(3, {10: "Master", 20: "Master"}, log)
        rows = self.db.list_vrrp()
        self.assertEqual(len(rows), 3)
        match, = [r for r in rows if r["source"] == "check+log"]
        self.assertEqual((match["grp"], match["prev_check"], match["log_ts"]),
                         ("Vlan20/1", self.start, self.start + 35))

    def test_role_warning_does_not_inherit_the_disappearance_time(self):
        def check(run):
            return next(c for c in run["devices"]["bb"]["checks"] if c["key"] == "vrrp")

        self.observe(0, {10: "Master", 20: "Backup"})
        self.observe(1, {10: "Master"})
        for step in (2, 3):
            detail = check(self.observe(step, {10: "Master", 20: "Master"}))
            self.assertEqual((detail["last_ok"], detail["since"]), (self.start, self.start + 120))
        row, = self.db.list_vrrp()
        self.assertEqual((detail["last_ok"], detail["since"]), (row["prev_check"], row["detected"]))

    def test_single_change_uses_matching_log_in_detail_and_event(self):
        self.observe(0, {10: "Master", 20: "Backup"})
        self.observe(1, {10: "Master"})
        result = self.observe(2, {10: "Master", 20: "Master"}, self.log(92))
        check = next(c for c in result["devices"]["bb"]["checks"] if c["key"] == "vrrp")
        row, = self.db.list_vrrp()
        self.assertEqual(check["logs"][0]["ts"], row["log_ts"])
        event, = [e for e in self.db.list_events() if e["run_id"] == result["id"] and "VRRP" in e["text"]]
        self.assertEqual(event["occ_ts"], self.start + 92)

    def workbook_rows(self, run):
        from io import BytesIO
        from openpyxl import load_workbook
        from nc.excel import build_workbook
        data = build_workbook(run, "Test", {}, lambda *_: None)
        wb = load_workbook(BytesIO(data))
        self.addCleanup(wb.close)
        return [r for r in wb["백본 VRRP"].iter_rows(min_row=5, values_only=True) if r[0] == "BB"]

    def test_report_attributes_role_diff_and_observation_window_to_one_group(self):
        self.observe(0, {10: "Master", 20: "Backup"})
        missing = self.observe(1, {10: "Master"})
        self.assertEqual(self.workbook_rows(missing)[1][3], "기준 그룹 미수집")
        for i in (2, 3):
            run = self.observe(i, {10: "Master", 20: "Master"})
            same, changed = self.workbook_rows(run)
            self.assertEqual(same[1:4], ("Vlan10/1", "Master", "기준과 동일"))
            self.assertEqual(changed[1:4], ("Vlan20/1", "Master", "역할 변경"))
            self.assertEqual(changed[5], "Backup → Master")
            self.assertIsNone(changed[4])
            self.assertEqual(changed[8], time.strftime("%Y-%m-%d %H:%M", time.localtime(self.start + 60)))
            for offset in (0, 120):
                self.assertIn(time.strftime("%Y-%m-%d %H:%M", time.localtime(self.start + offset)), changed[7])

    def test_report_separates_group_times_and_matches_only_exact_log(self):
        self.observe(0, {10: "Backup", 20: "Backup"})
        self.observe(1, {10: "Backup"})
        run = self.observe(2, {10: "Master", 20: "Master"}, self.log(90))
        first, second = self.workbook_rows(run)
        self.assertIsNone(first[4])
        self.assertIn(time.strftime("%Y-%m-%d %H:%M", time.localtime(self.start + 60)), first[7])
        self.assertIn(time.strftime("%Y-%m-%d %H:%M", time.localtime(self.start)), second[7])
        self.assertTrue(second[4])
        self.assertIn("Vlan-interface20", second[6])
