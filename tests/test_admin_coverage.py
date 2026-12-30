"""The port/RADIUS overview must distinguish absent measurements from zero."""
from unittest import TestCase

from nc.collector import CmdResult, DeviceCollection
from nc.config import DEFAULTS
from nc.evaluate import evaluate_run

# Keep the WLC lookback after the Unix epoch on Windows and align with the IFNET sample.
RUN_TIME = 1_792_642_500  # 2026-10-22 13:15 KST


def result(key, text, *, ok=True):
    return CmdResult(key, key, "synthetic", text, ok, optional=True)


def evaluate(role, *, platform="", skip=(), collection=None, baseline=None):
    device = dict(id="fixture", name="fixture", host="192.0.2.1", enabled=True,
                  role=role, platform=platform, skip=skip)
    cfg = {**DEFAULTS, "devices": [device]}
    run, saved = evaluate_run(cfg, {"fixture": collection}, None, {"fixture": baseline or {}}, {}, now=RUN_TIME)
    return run["devices"]["fixture"], saved.get("fixture", {})


class AdminCoverage(TestCase):
    def test_supported_items_and_missing_connection_are_recorded_per_device(self):
        offline = DeviceCollection("fixture", False, error="private error", error_kind="auth")
        for role, platform, keys in (("BB", "comware", ("crc", "ifnet")),
                                    ("BB", "aos-s", ("crc",)), ("WLC", "", ("port", "radius"))):
            with self.subTest(role=role, platform=platform):
                row, _ = evaluate(role, platform=platform, collection=offline)
                self.assertEqual(row["admin_coverage"], dict.fromkeys(keys, "unreachable"))
                row, _ = evaluate(role, platform=platform)
                self.assertEqual(row["admin_coverage"], dict.fromkeys(keys, "unknown"))
        mm, _ = evaluate("MM", collection=offline)
        self.assertNotIn("admin_coverage", mm)

    def test_skips_and_execution_modes_do_not_become_unknowns(self):
        dc = DeviceCollection("fixture", True, excluded={"port": "이번 점검 미선택", "cpu": "미사용"})
        row, _ = evaluate("WLC", collection=dc, skip=["radius"])
        self.assertEqual(row["admin_coverage"], {"port": "excluded", "radius": "excluded"})
        offline = DeviceCollection("fixture", False, error_kind="timeout")
        row, _ = evaluate("BB", collection=offline, platform="comware", skip=["ifnet"])
        self.assertEqual(row["admin_coverage"], {"crc": "unreachable", "ifnet": "excluded"})

    def test_comware_zero_crc_and_empty_filtered_log_are_observed(self):
        dc = DeviceCollection("fixture", True, results={
            "crc": result("crc", "Ten-GigabitEthernet1/0/5\n   0 CRC, 0 frame"),
            "ifnet": result("ifnet", ""),
        })
        row, saved = evaluate("BB", platform="comware", collection=dc)
        self.assertEqual(row["admin_coverage"], {"crc": "ok", "ifnet": "ok"})
        self.assertEqual(saved["ifnet"]["last_success"], RUN_TIME)

    def test_parse_failure_and_optional_command_failure_are_distinct(self):
        dc = DeviceCollection("fixture", True, results={
            "crc": result("crc", "unrecognized output"),
            "ifnet": result("ifnet", "", ok=False),
        })
        row, _ = evaluate("BB", platform="comware", collection=dc)
        self.assertEqual(row["admin_coverage"], {"crc": "unparsed", "ifnet": "command_failed"})
        self.assertNotIn("crc", row["metrics"])
        self.assertEqual(next(c["level"] for c in row["checks"] if c["key"] == "ifnet"), "info")
        dc.results = {"port": result("port", "no readable counters"), "radius": result("radius", "", ok=False)}
        row, _ = evaluate("WLC", collection=dc)
        self.assertEqual(row["admin_coverage"], {"port": "unparsed", "radius": "command_failed"})

    def test_unreadable_ifnet_evidence_and_missing_crc_are_not_clear(self):
        for text in ("unrecognized output", "%IFNET/3/PHY_UPDOWN: unrecognized body"):
            with self.subTest(text=text):
                dc = DeviceCollection("fixture", True, results={"ifnet": result("ifnet", text)})
                row, _ = evaluate("BB", platform="comware", collection=dc)
                self.assertEqual(row["admin_coverage"], {"crc": "unknown", "ifnet": "unparsed"})

    def test_unrelated_ifnet_log_is_valid_and_pending_alert_survives_failed_check(self):
        dc = DeviceCollection("fixture", True)
        dc.results["ifnet"] = result("ifnet", "%Oct 22 13:12:44 2026 BB IFNET/3/OTHER: Up")
        row, base = evaluate("BB", platform="comware", collection=dc)
        self.assertEqual(row["admin_coverage"]["ifnet"], "ok")
        dc.results["ifnet"] = result("ifnet", "%Oct 22 13:12:45 2026 BB IFNET/3/PHY_UPDOWN: "
                                       "Physical state on the interface GE1/0/2 changed to down.")
        row, base = evaluate("BB", platform="comware", collection=dc, baseline=base)
        self.assertEqual(row["admin_coverage"]["ifnet"], "ok")
        self.assertEqual(row["metrics"]["ifnet"]["pending_ports"], 1)
        dc.results["ifnet"] = result("ifnet", "", ok=False)
        row, _ = evaluate("BB", platform="comware", collection=dc, baseline=base)
        self.assertEqual(row["admin_coverage"]["ifnet"], "command_failed")
        self.assertEqual(row["metrics"]["ifnet"]["pending_ports"], 1)
        self.assertEqual(next(c["level"] for c in row["checks"] if c["key"] == "ifnet"), "warn")

    def test_radius_warning_does_not_hide_missing_server_statistics(self):
        header = "Server      Acc  Rej  Tmout\n------      ---  ---  -----\n"
        dc = DeviceCollection("fixture", True, results={
            "port": result("port", "GE0/0/0  0  0"),
            "radius": result("radius", header + "one         0    0    20\ntwo         0    0    --"),
        })
        row, _ = evaluate("WLC", collection=dc)
        self.assertEqual(row["admin_coverage"], {"port": "ok", "radius": "unparsed"})
        check = next(c for c in row["checks"] if c["key"] == "radius")
        self.assertEqual(check["level"], "warn")
        self.assertEqual([i["target"] for i in check["items"]], ["one"])
        dc.results["radius"] = result("radius", header + "one         0    0    20\ntwo         0    0    0")
        row, _ = evaluate("WLC", collection=dc)
        self.assertEqual(row["admin_coverage"], {"port": "ok", "radius": "ok"})
