"""Regressions for partial backbone CPU readings and interface observations."""

import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path

from openpyxl import load_workbook

from nc.collector import CmdResult, DeviceCollection
from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore
from nc.demo import DemoWorld
from nc.engine import Engine
from nc.evaluate import eval_backbone, eval_common
from nc.store import Store


PARTIAL_AOSS_CPU = "4 percent busy, from 300 sec ago"


class PartialCpuDemo(DemoWorld):
    def output(self, device, command):
        if device["platform"] == "aos-s" and command == "show cpu":
            return PARTIAL_AOSS_CPU
        return super().output(device, command)


class PartialBackboneCpu(unittest.TestCase):
    def test_partial_cpu_keeps_both_devices_and_exports_excel(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as resources:
            path = Path(tmp)
            config_path = path / "config.json"
            config_path.write_text(json.dumps({
                "devices": [
                    {"id": "aoss", "name": "Aruba 3810M", "role": "BB", "host": "192.0.2.1", "site": "서울"},
                    {"id": "comware", "name": "Comware", "role": "BB", "host": "192.0.2.2"},
                ],
                "report": {"folder": str(path / "reports"), "excel_auto": True, "notify": False, "open_after": False},
            }), encoding="utf-8")
            cfg = ConfigStore(config_path)
            creds = CredentialStore(persistent=False)
            creds.set("shared", Credential("test-user", "test-password"), remember=False)
            demo = PartialCpuDemo(speed=0)
            demo.devices_provider = lambda: cfg.get()["devices"]
            store = Store(path / "results.sqlite")
            resources.callback(store._db.close)
            engine = Engine(cfg, store, creds, demo, demo=True)

            run_id = engine.run_blocking("manual")

            self.assertIsNotNone(run_id, engine.last_error)
            devices = store.get_run(run_id)["devices"]
            self.assertEqual(set(devices), {"aoss", "comware"})
            aoss = devices["aoss"]
            checks = {check["key"]: check for check in aoss["checks"]}
            self.assertEqual(checks["cpu"]["level"], "unknown")
            self.assertIn("4%", " ".join(checks["cpu"]["evidence"]))
            self.assertEqual(checks["memory"]["level"], "ok")
            self.assertEqual(checks["uptime"]["level"], "ok")
            self.assertIsNone(aoss["metrics"].get("cpu"))
            self.assertEqual(aoss["metrics"]["cpu_detail"]["slots"][0]["5m"], 4.0)
            self.assertEqual(store.get_raw(run_id, "aoss", "cpu")["output"], PARTIAL_AOSS_CPU)
            self.assertIsInstance(devices["comware"]["metrics"]["cpu"], float)

            self.assertTrue(engine.last_report, engine.last_error)
            workbook = load_workbook(engine.last_report)
            resources.callback(workbook.close)
            summary = next(row for row in workbook["요약"].values if row[1] == "Aruba 3810M")
            self.assertEqual(summary[3:5], ("확인 불가", None))
            detail = next(row for row in workbook["백본 CPU·메모리"].values if row[0] == "Aruba 3810M")
            self.assertEqual(detail[3:6], (None, None, "4%"))
            self.assertEqual(detail[10], "확인 불가")

    def evaluate_cpu(self, text):
        command = CmdResult("cpu", "CPU", "show cpu", text, True)
        collection = DeviceCollection("aoss", True, results={"cpu": command})
        checks, metrics = [], {}
        eval_common(collection, "BB", {"cpu_warn": 55, "cpu_crit": 75}, None, metrics, checks, 1, "aos-s")
        return checks[0], metrics

    def test_aoss_short_readings_do_not_replace_missing_one_minute_average(self):
        for interval, value in (("1 sec", 9), ("5 sec", 80)):
            with self.subTest(interval=interval):
                check, metrics = self.evaluate_cpu(f"{interval} ave: {value} percent busy")
                self.assertEqual(check["level"], "unknown")
                self.assertIn(f"{value}%", " ".join(check["evidence"]))
                self.assertIsNone(metrics.get("cpu"))
                self.assertIsNone(metrics["cpu_detail"]["slots"][0]["1m"])

    def test_aoss_one_minute_average_uses_thresholds_with_other_averages_missing(self):
        for value, level in ((0, "ok"), (55, "warn"), (75, "crit")):
            with self.subTest(value=value):
                check, metrics = self.evaluate_cpu(f"1 min ave: {value} percent busy")
                self.assertEqual(check["level"], level)
                self.assertEqual(metrics["cpu"], value)
                self.assertIn(f"{value}%", " ".join(check["evidence"]))
                self.assertIsNone(metrics["cpu_detail"]["slots"][0]["5s"])
                self.assertIsNone(metrics["cpu_detail"]["slots"][0]["5m"])


class ComwareInterfaceStates(unittest.TestCase):
    def evaluate_interfaces(self, text, baseline):
        command = CmdResult("interface", "인터페이스", "display interface brief", text, True)
        collection = DeviceCollection("comware", True, results={"interface": command})
        checks = []
        updated = eval_backbone(collection, baseline, checks, {}, "comware")
        return checks[0], updated

    def test_administrative_shutdown_is_healthy_and_retains_baseline(self):
        port = "XGE1/0/1"
        _, baseline = self.evaluate_interfaces(f"{port} UP 10G(a)", {})

        check, updated = self.evaluate_interfaces(f"{port} ADM auto", baseline)

        self.assertEqual(check["level"], "ok")
        self.assertEqual(updated["intf_up"], [port])
        check, _ = self.evaluate_interfaces(f"{port} DOWN auto", updated)
        self.assertEqual(check["level"], "crit")

    def test_down_and_missing_ports_raise_alarm_beside_administrative_shutdown(self):
        baseline = {"intf_up": ["XGE1/0/1", "XGE1/0/2", "XGE1/0/3"]}
        check, updated = self.evaluate_interfaces("XGE1/0/1 ADM auto\nXGE1/0/2 DOWN auto", baseline)
        self.assertEqual(check["level"], "crit")
        self.assertEqual(check["evidence"], ["XGE1/0/2: DOWN", "XGE1/0/3: 목록에 없음"])
        self.assertEqual(updated, baseline)
