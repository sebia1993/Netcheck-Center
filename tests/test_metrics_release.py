"""Offline coverage for incomplete measurements and conflicting controller reports."""

import unittest
from unittest.mock import patch

from nc import aoss, parsers
from nc.collector import CmdResult, DeviceCollection
from nc.config import DEFAULTS, validate
from nc.evaluate import eval_backbone, eval_common, eval_radius, evaluate_run


def result(key, text):
    return CmdResult(key, key, key, text, True)


def collection(name, **outputs):
    return DeviceCollection(name, True, results={key: result(key, text) for key, text in outputs.items()})


class DeviceMetrics(unittest.TestCase):
    def test_unusable_totals_and_ratios_do_not_abort_a_run(self):
        prefix = "Slot Total Used Free FreeRatio\n1 "
        for row in ("0 0 0 --", "100 0 101 101%", "100 110 0 0%", "100 30 70 120%"):
            with self.subTest(row=row):
                self.assertIsNone(parsers.parse_mem_comware(prefix + row))
        self.assertIsNone(aoss.parse_mem("Memory - Total : 512\n - Free : 1"))
        self.assertIsNone(aoss.parse_mem("Memory - Total : 2,048\n - Free : 3,072"))
        self.assertIsNone(parsers.parse_mem_aruba("total: 100, used: 120, free: 5"))
        self.assertEqual(parsers.parse_mem_comware(prefix + "100 30 70 --")["used_pct"], 30)

        cfg = validate({"devices": [{"role": "BB", "id": f"b{i}", "host": f"192.0.2.{i}"} for i in (1, 2)]})
        data = {"b1": collection("b1", memory=prefix + "0 0 0 --"),
                "b2": collection("b2", memory=prefix + "100 90 10 10%")}
        run, _ = evaluate_run(cfg, data, {}, {}, {})
        self.assertEqual(run["devices"]["b1"]["status"], "unknown")
        self.assertEqual(run["devices"]["b2"]["status"], "crit")

    def test_partial_comware_cpu_has_no_one_minute_measurement(self):
        for interval in ("5 seconds", "5 minutes"):
            with self.subTest(interval=interval):
                checks, metrics = [], {}
                dc = collection("bb", cpu=f"Slot 1 CPU 0 CPU usage:\n92% in last {interval}")
                eval_common(dc, "BB", DEFAULTS["thresholds"], None, metrics, checks, 100, "comware")
                self.assertEqual(checks[0]["level"], "unknown")
                self.assertIsNone(metrics.get("cpu"))
                self.assertIn("92%", checks[0]["evidence"][0])

    def test_aoss_admin_shutdown_keeps_baseline_for_later_failure(self):
        previous = {"intf_up": ["5"]}
        for enabled, expected in (("No", "ok"), ("Yes", "crit")):
            checks = []
            dc = collection("bb", interface=f"5    SFP+SR   | No  {enabled}  Down  10GigFD   off   0")
            previous = eval_backbone(dc, previous, checks, {}, "aos-s")
            self.assertEqual(previous["intf_up"], ["5"])
            self.assertEqual(checks[0]["level"], expected)

    def test_confirmation_and_denial_are_never_success(self):
        for message in ("% Permission denied", "Error: You are not authorized to execute this command.",
                        "Command authorization failed.", "Continue? [Y/N]:", "(yes/no)", "[confirm]"):
            with self.subTest(message=message):
                self.assertTrue(parsers.looks_like_error(message))
        self.assertFalse(parsers.looks_like_error("Oct 22 11:00:00 switch AUTH/3/LOGIN: Access denied."))
        self.assertFalse(parsers.looks_like_error("Counters cleared."))


class ControllerMetrics(unittest.TestCase):
    WLC = {"role": "WLC", "id": "w", "name": "w", "host": "192.0.2.11", "cluster": "IN"}

    def test_dual_mm_preserves_down_regardless_of_order_and_records_both(self):
        header = "Switch IP        Name              Status\n---------        ----              ------\n"
        data = {"w": collection("w")}
        for name, state in (("mm1", "Up"), ("mm2", "Down")):
            data[name] = collection(name, switches=header + "192.0.2.11       WLC-01            " + state)
        for order in ((1, 2), (2, 1)):
            managers = [{"role": "MM", "id": f"mm{i}", "name": f"mm{i}", "host": f"192.0.2.{i}"} for i in order]
            run, _ = evaluate_run(validate({"devices": managers + [self.WLC]}), data, {}, {}, {})
            check = next(c for c in run["devices"]["w"]["checks"] if c["key"] == "mm_status")
            self.assertEqual((check["level"], check["source"]), ("crit", "mm2"))
            self.assertEqual(len(check["evidence"]), 2)
            self.assertEqual(run["summary"]["cluster"][0]["mm_status"], "Down")

    def test_cluster_and_load_retain_their_own_sources(self):
        members = "IP Address       Connection-Type\n----------       ---------------\n192.0.2.11       Type-A"
        group = {"membership": result("membership", members), "membership_source": "WLC-A",
                 "load": result("load", "192.0.2.11     150    120"), "load_source": "WLC-B"}
        cfg = validate({"devices": [self.WLC]})
        run, _ = evaluate_run(cfg, {"w": collection("w")}, {"IN": group}, {}, {})
        sources = {c["key"]: c["source"] for c in run["devices"]["w"]["checks"]}
        self.assertEqual(sources, {"cluster": "WLC-A", "clients": "WLC-B"})

    def test_log_comparison_starts_at_previous_log_read_instead_of_uptime(self):
        cfg = validate({"devices": [self.WLC], "schedule": {"interval_minutes": 60}})
        data = {"w": collection("w", wlog="Oct 22 11:00:00 x[1]: <123> <ALRT> event")}
        for timestamp, expected in ((1200, 1200), (None, 6400)):
            with self.subTest(timestamp=timestamp), patch.object(
                parsers, "parse_aruba_log_groups", wraps=parsers.parse_aruba_log_groups
            ) as parse:
                evaluate_run(cfg, data, {}, {}, {"w": {"ts": 9500, "wlog_ts": timestamp}}, now=10000)
                self.assertEqual(parse.call_args.args[1], expected)

    def test_radius_without_separator_preserves_accepts(self):
        text = "Server      Acc  Rej  Tmout\ncppm        725  0    91"
        check = eval_radius(result("radius", text), {}, {}, {}, {})
        self.assertEqual(check["level"], "ok")
        self.assertEqual(check["table"]["rows"][0][1:5], ["725", "0", "725", "91"])

    def test_radius_distinguishes_unknown_from_zero_and_preserves_other_alarms(self):
        text = ("Server      Acc  Rej  Tmout\n------      ---  ---  -----\n"
                "alpha       0    0    0\nbeta        0    0    --\ngamma       --   0    3\n"
                "delta       0    0    4")
        check = eval_radius(result("radius", text), {}, {}, {}, {})
        self.assertEqual(check["level"], "warn")
        self.assertEqual(check["table"]["levels"], ["ok", "unknown", "unknown", "warn"])
        self.assertEqual(check["table"]["rows"][1][4], "-")
        self.assertEqual([item["target"] for item in check["items"]], ["delta"])

    def test_radius_separates_absolute_counters_from_decision_values(self):
        text = "Server      Acc  Rej  Tmout\ncppm        725  1    91"
        base = {"radius_ack": {"cppm": {"accepts": 724, "rejects": 1, "timeouts": 89}}}
        metrics = {}
        check = eval_radius(result("radius", text), {}, base, {}, metrics)
        self.assertEqual(check["level"], "warn")
        server = metrics["radius"]["cppm"]
        self.assertEqual((server["answers"], server["timeouts"]), (726, 91))
        self.assertTrue(server["after_ack"])
        self.assertEqual((server["judged"]["answers"], server["judged"]["timeouts"]), (1, 2))

    def test_radius_truncated_and_vertical_rows_preserve_neighboring_warnings(self):
        for text in ("Server      Acc  Rej  Tmout\n------      ---  ---  -----\n"
                     "alpha       0    0    0\nbeta        0    0\ngamma       0    0    5",
                     "                         alpha  beta  gamma\n"
                     "Acc-Accepts              0      --    0\n"
                     "Acc-Rejects              0      0     0\n"
                     "Timeouts                 0      2     5"):
            with self.subTest(text=text):
                check = eval_radius(result("radius", text), {}, {}, {}, {})
                self.assertEqual(check["table"]["levels"], ["ok", "unknown", "warn"])
                self.assertEqual([item["target"] for item in check["items"]], ["gamma"])


if __name__ == "__main__":
    unittest.main()
