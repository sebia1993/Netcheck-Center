"""MM report availability must remain distinct from WLC health and recovery."""
from unittest import TestCase

from nc.collector import CmdResult, DeviceCollection
from nc.config import validate
from nc.engine import Engine
from nc.evaluate import evaluate_run


def manager(key, report):
    if report == "timeout":
        return DeviceCollection(key, False, error="timeout", error_kind="timeout")
    if report == "excluded":
        return DeviceCollection(key, True, excluded={"switches": "점검 제외"})
    if report == "unparsed":
        output = "unrecognized switch list"
    elif report == "blank":
        from pathlib import Path
        fixture = Path(__file__).parent / "fixtures" / "aos8_show_switches.txt"
        output = "\n".join(line.replace("up      UPDATE", "        UPDATE") if "WLC-01" in line else
                           line.replace("down    UPDATE", "up      UPDATE")
                           for line in fixture.read_text(encoding="utf-8").splitlines())
    else:
        ip, state = ("192.0.2.12", "Up") if report == "other" else ("192.0.2.11", report)
        output = f"Switch IP        Status\n---------        ------\n{ip}       {state}\n"
    result = CmdResult("switches", "관리 컨트롤러", "show switches", output, True)
    return DeviceCollection(key, True, results={"switches": result})


def observe(*reports, standalone=False, connection="CONNECTED", previous=None, device_recheck=False):
    devices = [dict(id="w", role="WLC", name="WLC-A", host="192.0.2.11", cluster="IN",
                    slot="dev-in1" if standalone else "")]
    data = {"w": DeviceCollection("w", True)}
    for i, report in enumerate(reports, 1):
        key = f"mm{i}"
        devices.append(dict(id=key, role="MM", name=key, host=f"192.0.2.{i}", enabled=report != "disabled"))
        if report != "disabled":
            data[key] = manager(key, report)
    members = ("IP Address       Connection-Type  STATUS\n"
               "----------       ---------------  ------\n"
               f"192.0.2.11       Type-A           {connection}\n")
    group = {"membership": CmdResult("membership", "멤버", "show lc-cluster group-membership", members, True),
             "load": CmdResult("load", "분배", "show lc-cluster load distribution", "192.0.2.11     150    120", True)}
    ts = previous["started"] + 3600 if previous else 1792642500
    run, _ = evaluate_run(validate({"devices": devices}), data, {"IN": group}, {}, {}, now=ts,
                          device_recheck=device_recheck)
    run["started"] = ts
    events = Engine._check_changes(previous, run, ts)
    return run, [event for event in events if event[0] == "w" and event[2] == "recovered"]


def report_check(run):
    return next((c for c in run["devices"]["w"]["checks"] if c["key"] == "mm_status"), None)


class MmObservation(TestCase):
    def test_identified_blank_member_counts_without_warning_or_false_recovery(self):
        run, _ = observe("blank")
        metrics = run["devices"]["mm1"]["metrics"]
        self.assertEqual((metrics["managed_up"], metrics["managed_total"]), (2, 3))
        self.assertEqual(run["devices"]["w"]["status"], "ok")
        self.assertEqual(report_check(run)["level"], "unknown")
        self.assertIn("상태", report_check(run)["summary"])
        self.assertEqual(run["summary"]["cluster"][0]["mm_coverage"], "unavailable")
        prev, _ = observe("Down")
        run, recovered = observe("blank", previous=prev)
        self.assertIn("복구 미확인", report_check(run)["summary"])
        self.assertFalse(recovered)
        run, _ = observe("blank", "Down")
        self.assertEqual(report_check(run)["level"], "crit")

    def test_single_device_recheck_has_no_manager_inventory(self):
        run, _ = observe(device_recheck=True)
        self.assertEqual(run["summary"]["cluster"][0]["mm_coverage"], "not_checked")

    def test_placeholder_status_is_neither_down_nor_missing(self):
        for reports in [("-",), ("UNKNOWN", "other"), ("N/A", "Down"), ("-", "Up")]:
            run, _ = observe(*reports)
            expected = {"Down": "crit", "Up": "ok"}.get(reports[-1], "unknown")
            self.assertEqual(report_check(run)["level"], expected)
            if expected == "unknown":
                self.assertEqual(run["summary"]["cluster"][0]["mm_coverage"], "unavailable")

    def test_unavailable_reports_affect_the_managers_only(self):
        run, _ = observe("unparsed", "unparsed")
        self.assertEqual(run["summary"]["counts"], {"ok": 1, "unknown": 2, "warn": 0, "crit": 0})
        self.assertEqual(run["devices"]["w"]["status"], "ok")
        self.assertIsNotNone(report_check(run))
        self.assertEqual(report_check(run)["level"], "unknown")
        self.assertEqual(run["summary"]["cluster"][0].get("mm_coverage"), "unavailable")
        self.assertEqual(run["summary"]["clusters"][0]["mm_up"], 0)
        _, recovered = observe("Up", "Up", previous=run)
        self.assertFalse(recovered)

    def test_unavailable_reports_cannot_mask_a_cluster_alarm(self):
        run, _ = observe("unparsed", "excluded", connection="DISCONNECTED")
        self.assertEqual(run["devices"]["w"]["status"], "crit")
        self.assertEqual(run["summary"]["cluster"][0].get("mm_coverage"), "unavailable")

    def test_unregistered_or_excluded_managers_are_not_collection_failures(self):
        for reports, coverage in [((), "unregistered"), (("disabled",), "excluded"), (("excluded",), "excluded")]:
            with self.subTest(reports=reports):
                run, _ = observe(*reports)
                self.assertEqual(run["devices"]["w"]["status"], "ok")
                self.assertEqual(run["summary"]["cluster"][0].get("mm_coverage"), coverage)
                self.assertIsNone(report_check(run))

    def test_standalone_controller_does_not_require_mm_reporting(self):
        run, _ = observe("unparsed", standalone=True)
        self.assertTrue(run["summary"]["clusters"][0]["standalone"])
        self.assertEqual(run["devices"]["w"]["status"], "ok")
        self.assertIsNone(report_check(run))
        self.assertNotIn("mm_coverage", run["summary"]["cluster"][0])

    def test_one_usable_manager_distinguishes_up_down_and_absent_controller(self):
        for report, status in [("Up", "ok"), ("Down", "crit"), ("other", "warn")]:
            with self.subTest(report=report):
                run, _ = observe("unparsed", report)
                member = run["summary"]["cluster"][0]
                self.assertEqual(run["devices"]["w"]["status"], status)
                self.assertEqual(report_check(run)["level"], status)
                self.assertEqual(report_check(run)["source"], "mm2")
                if report == "other":
                    self.assertEqual(member.get("mm_coverage"), "missing")
                else:
                    self.assertNotIn("mm_coverage", member)
                    self.assertEqual(member["mm_status"], report)

    def test_down_overrides_up_until_a_later_report_confirms_recovery(self):
        run = None
        for reports, status, count in [
            (("Up", "Down"), "crit", 0),
            (("timeout", "unparsed"), "unknown", 0),
            (("unparsed", "timeout"), "unknown", 0),
            (("Up", "timeout"), "ok", 1),
            (("Up", "Up"), "ok", 0),
        ]:
            with self.subTest(reports=reports):
                run, recovered = observe(*reports, previous=run)
                self.assertEqual(run["devices"]["w"]["status"], status)
                self.assertEqual(run["summary"]["cluster"][0]["status"], status)
                self.assertEqual(len(recovered), count)
