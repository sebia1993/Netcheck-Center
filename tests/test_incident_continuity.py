"""장비 수집 경계만 대체하고 실제 평가·SQLite 이력으로 복구 시점을 검사합니다."""
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from nc.collector import CmdResult, DeviceCollection
from nc.evaluate import eval_controller_extras, evaluate_run
from tests.test_vrrp_stability import make


class IncidentContinuity(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.restart()
        self.start = int(time.time()) - 3600
        self.round = 0

    def test_excluded_wlog_retains_derived_alarm_history_not_current_status(self):
        from nc.evaluate import check
        alert_keys=("wlog_alert","wlog_crit","wlog_vrrp")
        old={"started":self.start,"devices":{"wlc":{"checks":[
            check(k,k,"crit" if k=="wlog_alert" else "warn","old event") for k in alert_keys]}}}
        def excluded():
            return {"devices":{"wlc":{"name":"WLC","connected":True,"status":"ok","checks":[
                {**check("wlog","wlog","excluded","점검 제외"),"excluded":True,"not_applicable":True}]}},
                "summary":{"counts":{"ok":1,"unknown":0},"overall":"ok","cluster":[]}}
        current=excluded()
        self.assertEqual(self.engine._check_changes(old,current,self.start+60),[])
        row=current["devices"]["wlc"]
        self.assertEqual(row["status"],"ok")
        self.assertFalse(row.get("unobserved_issues"))
        self.assertEqual(set(row["excluded_history"]),set(alert_keys))
        second=excluded()
        self.assertEqual(self.engine._check_changes(current,second,self.start+120),[])
        self.assertEqual(second["devices"]["wlc"]["excluded_history"],row["excluded_history"])
        # Once measurement resumes, only actual observed recovery closes it.
        resumed=excluded(); r=resumed["devices"]["wlc"]
        r["checks"]=[check(k,k,"ok","current success") for k in alert_keys]
        changes=self.engine._check_changes(second,resumed,self.start+180)
        self.assertEqual([c[2] for c in changes],["recovered"]*3)
        self.assertFalse(r.get("excluded_history"))

    def restart(self):
        def single_device(cfg):
            cfg["devices"] = [cfg["devices"][0]]
        self.engine, _ = make(self.path, single_device)
        self.addCleanup(self.engine.store._db.close)

    def inspect(self, cpu=None, connection_error=None, crc=None, ospf=None, version=None):
        dc = DeviceCollection("bb1", connected=connection_error is None, error_kind=connection_error or "")
        if cpu is not None:
            reading = f"{cpu}% in last 1 minute" if isinstance(cpu, int) else cpu
            dc.results["cpu"] = CmdResult("cpu", "CPU", "display cpu-usage", reading, True)
        if crc is not None:
            output = f"Ten-GigabitEthernet1/0/2\n  Input:  0 input errors\n         {crc} CRC, 0 frame"
            dc.results["crc"] = CmdResult("crc", "링크 CRC", "display interface", output, crc != "failed")
        if ospf is not None:
            dc.results["ospf"] = CmdResult("ospf", "OSPF", "display ospf peer", ospf, True)
        if version is not None:
            dc.results["version"] = CmdResult("version", "버전", "display version", version, True)
        self.round += 1
        with patch("nc.engine.collect_device", return_value=dc):
            run_id = self.engine.run_blocking(now=self.start + self.round * 60)
        self.assertIsNotNone(run_id, self.engine.last_error)
        run = self.engine.store.get_run(run_id)
        return {c["key"]: c for c in run["devices"]["bb1"]["checks"]}

    def history(self, label, kind):
        return [(e["run_id"], e["level"]) for e in reversed(self.engine.store.list_events())
                if f" · {label}" in e["text"] and e["kind"] == kind]

    def test_cpu_recovers_once_only_when_measured_after_disconnect_and_restart(self):
        self.inspect(cpu=95)
        self.assertNotIn("cpu", self.inspect(connection_error="timeout"))
        self.inspect(connection_error="timeout")
        self.restart()
        self.inspect(cpu=10)
        self.inspect(cpu=10)
        self.assertEqual(self.history("CPU", "recovered"), [(4, "ok")])
        self.assertEqual(self.history("SSH 접속", "recovered"), [(4, "ok")])

    def test_unknown_and_missing_readings_preserve_incident_start_and_severity_changes(self):
        self.inspect(cpu=10)
        self.inspect(cpu=60)
        self.inspect(cpu="unparseable")
        self.inspect()
        self.restart()
        resumed = self.inspect(cpu=60)["cpu"]
        escalated = self.inspect(cpu=95)["cpu"]
        self.inspect(cpu=10)
        for check in (resumed, escalated):
            self.assertEqual(check["since"], self.start + 120)
            self.assertEqual(check["last_ok"], self.start + 60)
        self.assertEqual(self.history("CPU", "new"), [(2, "warn"), (3, "unknown"), (6, "crit")])
        self.assertEqual(self.history("CPU", "recovered"), [(7, "ok")])

    def test_missing_credentials_do_not_recover_an_ssh_failure(self):
        self.inspect(connection_error="timeout")
        self.inspect(connection_error="credential")
        self.inspect(connection_error="timeout")
        self.inspect(cpu=10)
        self.assertEqual(self.history("SSH 접속", "new"), [(1, "unknown")])
        self.assertEqual(self.history("SSH 접속", "recovered"), [(4, "ok")])

    def test_failed_optional_command_cannot_recover_a_counter_warning(self):
        self.assertEqual(self.inspect(crc=55)["crc"]["level"], "warn")
        self.assertEqual(self.inspect(crc="failed")["crc"]["level"], "info")
        run = self.engine.store.get_run()
        self.assertEqual(run["devices"]["bb1"]["status"], "unknown")
        self.assertEqual(run["devices"]["bb1"]["issues"], 0)
        self.assertEqual(run["overall"], "unknown")
        self.assertEqual(run["summary"]["counts"], {"ok": 0, "unknown": 1, "warn": 0, "crit": 0})
        self.inspect(crc=0)
        self.assertEqual(self.history("링크 CRC", "recovered"), [(3, "ok")])

    def test_explicitly_unconfigured_feature_retires_a_pending_check_without_recovery(self):
        self.assertEqual(self.inspect(ospf="Unsupported format")["ospf"]["level"], "unknown")
        self.assertEqual(self.inspect(ospf="OSPF is not enabled")["ospf"]["level"], "info")
        device = self.engine.store.get_run()["devices"]["bb1"]
        self.assertNotIn("ospf", device.get("unobserved_issues", {}))
        self.assertEqual(self.history("OSPF", "recovered"), [])

    def test_excluding_nonmaster_groups_retires_previous_warning_without_recovery(self):
        def observe(output, master_only):
            result = CmdResult("vrrp", "VRRP", "show vrrp", output, True)
            collection = DeviceCollection("wlc", connected=True, results={"vrrp": result})
            checks = []
            eval_controller_extras(collection, {}, checks, self.start, vrrp_master_only=master_only)
            return {"devices": {"wlc": {"name": "WLC", "connected": True, "checks": checks}}}

        old = observe("Virtual Router 1:\n Admin State UP, VR State INIT", False)
        self.assertEqual(old["devices"]["wlc"]["checks"][0]["level"], "warn")
        unreadable = observe("Virtual Router 1:\n Admin State UP, VR State UNRECOGNIZED", True)
        self.engine._check_changes(old, unreadable, self.start)
        self.assertIn("vrrp", unreadable["devices"]["wlc"].get("unobserved_issues", {}))
        new = observe("Virtual Router 1:\n Admin State UP, VR State BACKUP", True)
        changes = self.engine._check_changes(old, new, self.start)
        self.assertEqual(changes, [])
        self.assertEqual(len(new["devices"]["wlc"]["checks"]), 1)
        self.assertFalse(new["devices"]["wlc"].get("unobserved_issues"))

    def test_version_without_uptime_preserves_metadata_and_does_not_recover_reboot(self):
        version = "HPE Comware Software, Version 7.1.070, Release 2609"
        self.assertEqual(self.inspect(version=version + "\nSwitch uptime is 1 minute")["uptime"]["level"], "warn")
        self.assertEqual(self.inspect(version=version)["uptime"]["level"], "unknown")
        metrics = self.engine.store.get_run()["devices"]["bb1"]["metrics"]
        self.assertEqual(metrics["version"], "7.1.070 R2609")
        self.assertIsNone(metrics["uptime"])
        self.inspect(version=version + "\nSwitch uptime is 2 hours")
        self.assertEqual(self.history("가동시간", "recovered"), [(3, "ok")])

    def test_only_pending_measured_alarms_change_member_and_device_counts(self):
        cfg = self.engine.cfg.get()
        bb = cfg["devices"][0]
        cfg["devices"] = [bb, {**bb, "id": "wlc", "name": "WLC", "host": "192.0.2.30", "role": "WLC", "site": "개발망"}]
        collections = {d["id"]: DeviceCollection(d["id"], connected=True) for d in cfg["devices"]}
        cur, _ = evaluate_run(cfg, collections, {}, {}, {}, now=self.start)
        prev = {"started": self.start - 60, "devices": {
            "bb1": {"checks": [{"key": "cpu", "label": "CPU", "level": "unknown", "summary": "읽기 실패"}]},
            "wlc": {"checks": [{"key": "cpu", "label": "CPU", "level": "crit", "summary": "95%"},
                               {"key": "memory", "label": "메모리", "level": "warn", "summary": "85%"}]},
        }}
        self.engine._check_changes(prev, cur, self.start)
        self.assertEqual(cur["devices"]["bb1"]["status"], "ok")
        self.assertEqual(cur["devices"]["wlc"]["status"], "unknown")
        self.assertEqual(cur["summary"]["cluster"][0]["status"], "unknown")
        self.assertEqual(cur["summary"]["counts"], {"ok": 1, "unknown": 1, "warn": 0, "crit": 0})
