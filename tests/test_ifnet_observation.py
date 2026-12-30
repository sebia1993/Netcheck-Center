"""IFNET observation quality, durable review state and incident history."""
from copy import deepcopy
from io import BytesIO
from unittest import TestCase

from openpyxl import load_workbook

from nc.collector import CmdResult, DeviceCollection
from nc.config import validate
from nc.engine import Engine
from nc.evaluate import evaluate_run
from nc.ifnet_history import acknowledge, pending
from nc.excel import build_workbook
from nc.report import render
from tests.test_ifnet_history import PORT, event, stream


BAD = "%Oct 22 13:12:45 2026 BB IFNET/3/PHY_UPDOWN: unreadable payload"
DOWN = event(100, "PHY", "DOWN")
LINK = event(109, "LINK", "DOWN")


class IfnetObservation(TestCase):
    def setUp(self):
        self.cfg = validate({"devices": [
            dict(id="bb", name="BB", role="BB", platform="comware", host="192.0.2.1")
        ]})
        self.baselines = {}
        self.previous = None
        self.ts = 1_792_642_500

    def observe(self, text, *, crc=0, interface="UP"):
        self.ts += 3600
        dc = DeviceCollection("bb", True, results={
            "interface": CmdResult("interface", "interface", "synthetic", f"{PORT} {interface}", True),
            "crc": CmdResult("crc", "crc", "synthetic", f"{PORT}\n   {crc} CRC, 0 frame", True),
            "ifnet": CmdResult("ifnet", "ifnet", "synthetic", text, True, optional=True),
        })
        run, updates = evaluate_run(self.cfg, {"bb": dc}, None, self.baselines, {}, now=self.ts)
        self.baselines.update(updates)
        run["started"] = self.ts
        events = Engine._check_changes(self.previous, run, self.ts)
        self.previous = run
        device = run["devices"]["bb"]
        self.assertEqual(run["summary"]["overall"], device["status"])
        self.assertEqual(run["summary"]["counts"][device["status"]], 1)
        check = next(c for c in device["checks"] if c["key"] == "ifnet")
        return device, check, [(e[1], e[2]) for e in events]

    def test_optional_parse_failure_is_not_an_incident_or_a_recovery(self):
        self.observe("")
        success = self.ts
        for text in ("unrecognized output", BAD, BAD.split(": unreadable")[0],
                     stream("Dropped messages: 0", "unrecognized output")):
            device, check, events = self.observe(text)
            self.assertEqual(device["admin_coverage"]["ifnet"], "unparsed")
            self.assertEqual((device["status"], device["issues"], check["level"]), ("ok", 0, "unknown"))
            self.assertNotIn("변동 없음", check["summary"])
            self.assertEqual(device["metrics"]["ifnet"]["last_success"], success)
            self.assertEqual(events, [])
        device, check, events = self.observe("")
        self.assertEqual(check["level"], "ok")
        self.assertIn("변동 없음", check["summary"])
        self.assertEqual(device["metrics"]["ifnet"]["last_success"], self.ts)
        self.assertEqual(events, [])

    def test_unrecognized_line_with_valid_event_is_partial(self):
        self.observe("")
        success = self.ts
        device, check, _ = self.observe(stream(DOWN, "unrecognized output"))
        self.assertEqual(device["metrics"]["ifnet"]["last_success"], success)
        self.assertEqual((check["items"][0]["count"], check["items"][0]["down"]), (1, 0))

    def test_optional_failure_does_not_mask_other_alerts_or_unknowns(self):
        device, _, events = self.observe(BAD, crc=100)
        self.assertEqual((device["status"], device["issues"]), ("warn", 1))
        self.assertEqual(events, [("warn", "new")])
        device, _, _ = self.observe(BAD, interface="???")
        self.assertEqual(device["status"], "unknown")

    def test_missing_output_in_new_and_legacy_reports_never_rewrites_history(self):
        self.observe("")
        _, check, _ = self.observe(BAD)
        run = self.previous
        run.update(id=42, trigger="manual", finished=self.ts + 10)
        for legacy in (False, True):
            if legacy:
                check.pop("unparsed")
                check.pop("unassessed")
                check.update(level="ok", summary="신규 IFNET 변동 없음")
            saved = deepcopy(run)
            html = render(run, "합성 장비")
            book = load_workbook(BytesIO(build_workbook(run, "합성 장비", {}, lambda *_: None)))
            row = next(r for r in book["점검 항목"].values if r[2] == "IFNET 변동")
            self.assertEqual(row[3], "확인 불가")
            self.assertIn("IFNET 확인 불가", row[4])
            self.assertIn(row[4], html)
            self.assertNotIn("신규 IFNET 변동 없음", html)
            if not legacy:
                self.assertIn("마지막 정상 수집", row[4])
            self.assertEqual(run, saved)

    def test_first_incomplete_observations_do_not_make_old_logs_new(self):
        for text in (BAD, stream(DOWN, BAD)):
            device, _, events = self.observe(text)
            self.assertIsNone(device["metrics"]["ifnet"]["last_success"])
            self.assertEqual(events, [])
        device, check, events = self.observe(stream(DOWN, LINK))
        self.assertEqual((check["level"], device["metrics"]["ifnet"]["last_success"]), ("ok", self.ts))
        self.assertEqual(events, [])
        self.assertFalse(pending(self.baselines["bb"]["ifnet"]))

    def test_failed_parse_keeps_success_window_and_existing_alarm(self):
        self.observe("")
        self.observe(stream(DOWN, "Dropped messages: 3"))
        prior = deepcopy(self.baselines["bb"]["ifnet"])
        device, check, events = self.observe(BAD)
        self.assertEqual((device["status"], check["level"]), ("warn", "warn"))
        self.assertEqual(device["admin_coverage"]["ifnet"], "unparsed")
        self.assertEqual(self.baselines["bb"]["ifnet"], prior)
        self.assertEqual((check["items"][0]["count"], check["items"][0]["down"]), (1, 1))
        self.assertEqual(events, [])

    def test_partial_events_are_retained_once_without_advancing_window(self):
        self.observe("Dropped messages: 3")
        prior = deepcopy(self.baselines["bb"]["ifnet"])
        partial = stream(DOWN, BAD, "Dropped messages: 4")
        device, check, events = self.observe(partial)
        self.assertEqual(device["admin_coverage"]["ifnet"], "unparsed")
        self.assertEqual((device["status"], check["level"]), ("warn", "warn"))
        self.assertRegex(check["summary"], "일부|해석|확인 불가|누락")
        self.assertEqual(events, [("warn", "new")])
        row = check["items"][0]
        self.assertEqual((row["count"], row["down"]), (1, 0))
        _, repeated, events = self.observe(partial)
        self.assertEqual(events, [])
        self.assertEqual(repeated["items"][0]["event_ids"], row["event_ids"])
        self.assertNotIn("신규 로그 1건", repeated["summary"])
        state = self.baselines["bb"]["ifnet"]
        for field in ("last_success", "window_start", "last_ids", "counters"):
            self.assertEqual(state[field], prior[field], field)

    def test_review_does_not_mean_physical_recovery_or_reopen_old_events(self):
        self.observe("")
        partial = stream(DOWN, BAD)
        _, check, _ = self.observe(partial)
        row = check["items"][0]
        state = self.baselines["bb"]["ifnet"]
        self.baselines["bb"]["ifnet"] = acknowledge(state, row["target"], row["event_ids"])
        for text in (partial, DOWN, DOWN):
            device, _, events = self.observe(text)
            self.assertEqual(device["metrics"]["ifnet"]["pending_ports"], 0)
            self.assertEqual(events, [])
        _, check, events = self.observe(stream(DOWN, LINK))
        self.assertEqual(events, [("warn", "new")])
        self.assertEqual(check["items"][0]["count"], 1)
