"""Compare observed uptime only between identifiable, precise fleet measurements."""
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


class UptimeInterval(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.config = ConfigStore(root / "config.json")
        self.set_host("192.0.2.1")
        self.db = Store(root / "checks.db")
        self.addCleanup(self.db._db.close)
        self.engine = Engine(self.config, self.db, CredentialStore(persistent=False), object(), demo=True)
        self.engine.demo_quiet = True
        self.addCleanup(self.engine.stop)

    def set_host(self, host):
        self.config.save({"devices": [dict(id="bb", role="BB", name="백본", host=host)]})

    def measure(self, hour, duration, model="5940", log=""):
        text = f"HPE FF {model} Switch uptime is {duration}"
        dc = DeviceCollection("bb", True, results={"version": CmdResult("version", "장비", "display version", text, True)})
        if log:
            dc.results["log"] = CmdResult("log", "로그", "display logbuffer reverse", log, True)
        with patch("nc.engine.collect_device", return_value=dc):
            rid = self.engine.run_blocking(now=1800000000 + hour * 3600)
        result = self.db.get_run(rid)["devices"]["bb"]
        return next(c for c in result["checks"] if c["key"] == "uptime")

    def test_shorter_than_gap_despite_numeric_increase(self):
        self.measure(9, "1 hour, 0 minutes")
        self.assertEqual(self.measure(10, "---")["level"], "unknown")
        c = self.measure(15, "2 hours, 0 minutes")
        self.assertEqual(c["level"], "warn")
        self.assertIn("점검 사이 재시작 추정", c["summary"])
        for phrase in ("6시간", "예상 7시간", "2시간", "로그"):
            self.assertIn(phrase, " ".join(c["evidence"]))
        self.assertEqual(self.measure(16, "3 hours, 0 minutes")["level"], "ok")

    def test_continuous_and_tolerance(self):
        self.measure(9, "1 hour")
        self.assertEqual(self.measure(15, "7 hours")["level"], "ok")
        self.assertEqual(self.measure(24, "8 hours, 50 minutes")["level"], "ok")

    def test_coarse_and_reversed_clock_do_not_trigger(self):
        self.measure(9, "3 days")
        self.assertEqual(self.measure(99, "2 days")["level"], "ok")
        self.assertEqual(self.measure(109, "2 hours")["level"], "ok")
        self.assertEqual(self.measure(108, "1 hour")["level"], "ok")

    def start_restart_warning(self):
        self.measure(9, "1 hour, 0 minutes")
        first = self.measure(15, "2 hours, 0 minutes")
        self.assertEqual(first["level"], "warn")
        self.assertIn("점검 사이 재시작 추정", first["summary"])
        self.assertEqual(first["since"], 1800000000 + 15 * 3600)

    def uptime_events(self, kind):
        return [event for event in reversed(self.db.list_events())
                if event["kind"] == kind and event["device_id"] == "bb" and "가동시간" in event["text"]]

    def check_unconfirmed(self, hour, duration, reason):
        self.start_restart_warning()
        current = self.measure(hour, duration)
        self.assertEqual(self.uptime_events("recovered"), [])
        self.assertIn("복구 미확인", current["summary"])
        self.assertRegex(" ".join([current["summary"], *current["evidence"]]), reason)
        device = self.db.get_run()["devices"]["bb"]
        self.assertNotIn("skip_uptime_baseline", device["metrics"])
        self.assertIsNotNone(device["metrics"]["uptime"])
        self.assertEqual(self.db.previous_metrics()["bb"]["ts"], 1800000000 + 15 * 3600)
        self.assertEqual(device["unobserved_issues"]["uptime"]["level"], "warn")
        self.assertEqual(device["status"], "unknown")
        if hour < 16:
            self.measure(16, "3 hours, 0 minutes")
        self.measure(17, "4 hours, 0 minutes")
        self.assertEqual(len(self.uptime_events("recovered")), 1)
        self.assertNotIn("uptime", self.db.get_run()["devices"]["bb"].get("unobserved_issues", {}))

    def test_reversed_clock_cannot_close_restart_warning(self):
        self.check_unconfirmed(14, "1 hour, 0 minutes", "역행|이전|앞서|빠르|시각|시계")

    def test_day_only_uptime_cannot_close_restart_warning(self):
        self.check_unconfirmed(16, "1 day", "일 단위|정밀|해상도|분 단위|시간 단위")

    def test_replaced_model_does_not_recover_or_inherit_restart(self):
        self.start_restart_warning()
        current = self.measure(16, "3 hours, 0 minutes", model="5945")
        self.assertEqual(self.uptime_events("recovered"), [])
        self.assertEqual(current["level"], "ok")
        self.assertNotIn("uptime", self.db.get_run()["devices"]["bb"].get("unobserved_issues", {}))

    def check_second_restart(self, log, occurrence):
        self.start_restart_warning()
        second = self.measure(16, "15 minutes", log=log)
        self.assertEqual(second["level"], "warn")
        warnings = [e for e in self.uptime_events("new") if e["level"] == "warn"]
        self.assertEqual([e["ts"] for e in warnings], [1800000000 + h * 3600 for h in (15, 16)])
        self.assertEqual(second["since"], warnings[1]["ts"])
        self.assertEqual(second["last_ok"], warnings[0]["ts"])
        self.assertEqual(warnings[1]["last_ok"], warnings[0]["ts"])
        self.assertEqual([e["occ_ts"] for e in warnings], [None, occurrence])
        self.assertEqual(self.uptime_events("recovered"), [])
        self.measure(17, "1 hour, 15 minutes", log=log)
        self.assertEqual(self.uptime_events("new"), warnings)

    def test_second_restart_without_log_has_no_occurrence_time(self):
        self.check_second_restart("", None)

    def test_second_restart_with_log_records_occurrence_once(self):
        self.check_second_restart(self.reboot(15.75), 1800000000 + 15.75 * 3600)

    def test_changed_identity_does_not_trigger(self):
        self.measure(9, "10 hours")
        # A new configuration can reuse an existing history database and ID.
        self.config = ConfigStore(Path(self.enterContext(TemporaryDirectory())) / "new.json")
        self.set_host("192.0.2.2")
        self.engine.cfg = self.config
        self.assertEqual(self.measure(15, "1 hour")["level"], "ok")
        self.assertEqual(self.measure(21, "2 hours", "5945")["level"], "ok")

    @staticmethod
    def reboot(hour):
        local = time.localtime(1800000000 + hour * 3600)
        month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[local.tm_mon - 1]
        stamp = month + time.strftime(" %d %H:%M:%S:123 %Y", local)
        return f"%{stamp} BB DEV/4/REBOOT: User reboot system."

    def test_abbreviated_hours_and_log_window(self):
        self.measure(9, "1 hr, 30 minutes")
        self.assertEqual(self.measure(15, "7 hrs, 30 minutes")["level"], "ok")
        c = self.measure(27, "8 hours", log=self.reboot(4))
        self.assertIn("점검 사이 재시작 추정", c["summary"])
        self.assertFalse(c.get("logs"))
        self.assertIsNone(self.db.list_events()[0]["occ_ts"])
        self.measure(30, "11 hours, 1 minute")
        c = self.measure(43, "12 hours, 0 minutes", log=self.reboot(31) + "\n" + self.reboot(4))
        self.assertEqual([x["ts"] for x in c["logs"]], [1800000000 + 31 * 3600])

    def test_direct_drop_is_still_reported(self):
        self.measure(9, "1 day, 4 hours")
        c = self.measure(10, "15 minutes")
        self.assertEqual(c["level"], "warn")
        self.assertIn("재부팅 감지", c["summary"])
