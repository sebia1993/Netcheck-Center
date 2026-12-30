"""Offline behavior checks for Netcheck Center. Run from a source checkout."""

import inspect
import json
from pathlib import Path
import sys
import time
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import app
from nc import credentials
from nc.collector import CmdResult, DeviceCollection
from nc.config import validate, ConfigError
from nc.evaluate import eval_common, eval_radius, evaluate_run
from nc.notify import completion_message
from nc.server import App
from tests.test_vrrp_stability import make


def result(key, output):
    return CmdResult(key, key, "demo", output, True)


def minimal(cfg):
    cfg.update(
        devices=cfg["devices"][:1], report={"notify": False, "excel_auto": False, "open_after": False}
    )


class Regression(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.vault = Mock()
        self.enterContext(patch.object(credentials, "_keyring", return_value=self.vault))
        self.addCleanup(credentials.redact.set_account, None, None)

    def engine(self):
        eng, _ = make(self.temp, minimal)
        self.addCleanup(eng.store._db.close)
        return eng

    def test_bundled_fixture_does_not_touch_saved_accounts(self):
        self.engine()
        self.vault.delete_password.assert_not_called()

    def test_demo_does_not_delete_shared_profile(self):
        # Stop the demo immediately after demo account initialization.
        class Ready(Exception):
            pass

        with (
            patch.object(app, "base_dirs", return_value=(self.temp, self.temp)),
            patch.object(sys, "argv", ["app.py", "--demo", "--check-once"]),
            patch.object(app, "open_store", side_effect=Ready),
            patch.object(app, "RotatingFileHandler", return_value=app.logging.NullHandler()),
            patch.object(app.logging, "basicConfig"),
        ):
            with self.assertRaises(Ready):
                app.main()
        self.vault.delete_password.assert_not_called()

    def test_address_edit_must_invalidate_previous_clear(self):
        eng = self.engine()
        api = App(eng, self.temp)
        target = "Ten-GigabitEthernet1/0/2"
        dc = DeviceCollection("bb1", True, results={"crc": result("crc", target + "\n  50 CRC, 0 frame")})
        with patch("nc.engine.collect_device", return_value=dc):
            rid = eng.run_blocking()
        old = eng.store.get_run(rid)["devices"]["bb1"]
        self.assertTrue(any(c.get("items") for c in old["checks"]))
        cfg = eng.cfg.get()
        cfg["devices"][0]["host"] = "192.0.2.99"
        self.assertNotEqual(old["host"], cfg["devices"][0]["host"])
        self.assertEqual(api.handle_post("/api/config", cfg)[0], 200)
        # This double records attempted opens. It has no transport or network connection.
        session = Mock()
        session.run.return_value = ""
        eng.driver = Mock()
        eng.driver.open.return_value = session
        body = dict(device="bb1", key="crc", target=target, recheck=False)
        if "preview" in inspect.signature(eng.admin_clear).parameters:
            body.update(run_id=rid, preview=True)
        code, _ = api.handle_post("/api/admin/clear", body)
        self.assertFalse(
            eng.driver.open.called,
            f"old={old['host']}, contacted virtual host {eng.driver.open.call_args.args[0]['host']}"
            if eng.driver.open.called
            else "",
        )
        self.assertEqual(code, 409)

    def test_recovery_needs_a_measurement(self):
        eng = self.engine()
        start = time.time() - 300
        devices = [
            DeviceCollection("bb1", True, results={"cpu": result("cpu", "95% in last 1 minute")}),
            DeviceCollection("bb1", False, error_kind="timeout"),
            DeviceCollection("bb1", True, results={"cpu": result("cpu", "8% in last 1 minute")}),
        ]
        ids = []
        for i, dc in enumerate(devices):
            with patch("nc.engine.collect_device", return_value=dc):
                ids.append(eng.run_blocking(now=start + i * 60))
        self.assertNotIn(None, ids)
        recovered = [
            e["run_id"]
            for e in eng.store.list_events()
            if e["kind"] == "recovered" and "CPU" in e["text"]
        ]
        self.assertEqual(recovered, [ids[-1]])

    def test_partial_3810m_cpu_preserves_both_devices(self):
        eng = self.engine()
        cfg = eng.cfg.get()
        cfg["devices"].append(dict(id="bb2", name="example", role="BB", host="192.0.2.20", site="서울"))
        eng.cfg.save(cfg)

        def collect(driver, d, *a, **kw):
            out = "4 percent busy, from 300 sec ago" if d["id"] == "bb2" else "6% in last 1 minute"
            return DeviceCollection(d["id"], True, results={"cpu": result("cpu", out)})

        with patch("nc.engine.collect_device", side_effect=collect):
            rid = eng.run_blocking()
        self.assertIsNotNone(rid, eng.last_error)
        devs = eng.store.get_run(rid)["devices"]
        self.assertEqual(len(devs), 2)
        self.assertEqual(devs["bb2"]["status"], "unknown")

    def test_cpu_needs_one_minute_comware(self):
        dc = DeviceCollection(
            "bb1", True, results={"cpu": result("cpu", "Slot 1 CPU 0 CPU usage:\n90% in last 5 seconds")}
        )
        checks = []
        eval_common(dc, "BB", validate({})["thresholds"], None, {}, checks, time.time(), "comware")
        self.assertEqual(checks[0]["level"], "unknown", checks[0]["summary"])

    def test_radius_missing_timeout_is_not_normal(self):
        cmd = result(
            "radius", "Server      Acc  Rej  Tmout\n------      ---  ---  -----\ncppm        0    0    --"
        )
        check = eval_radius(cmd, {}, {}, {}, {})
        self.assertNotEqual(check["level"], "ok", check["summary"])

    def test_radius_spacing_preserves_accepts(self):
        cmd = result("radius", "Server      Acc  Rej  Tmout\ncppm        725  0    91")
        check = eval_radius(cmd, {}, {}, {}, {})
        self.assertNotEqual(check["level"], "warn", check["summary"])

    def test_unknown_is_not_all_normal(self):
        cfg = validate({"devices": [dict(id="bb1", role="BB", host="192.0.2.2")]})
        run, _ = evaluate_run(
            cfg, {"bb1": DeviceCollection("bb1", False, error_kind="timeout")}, {}, {}, {}
        )
        title, lines = completion_message(run)
        self.assertNotIn("모든 장비가 기준 안에 있습니다.", lines, (title, lines))

    def test_invalid_percentage_cannot_hide_alarm(self):
        try:
            cfg = validate({"thresholds": {"cpu_warn": 101, "cpu_crit": 110}})
        except ConfigError:
            return
        dc = DeviceCollection("bb1", True, results={"cpu": result("cpu", "99% in last 1 minute")})
        checks = []
        eval_common(dc, "BB", cfg["thresholds"], None, {}, checks, time.time(), "comware")
        self.assertNotEqual(checks[0]["level"], "ok", checks[0]["summary"])

    def test_nonfinite_threshold_does_not_break_json(self):
        try:
            cfg = validate({"thresholds": {"cpu_warn": "NaN"}})
        except ConfigError:
            return
        try:
            json.dumps(cfg, allow_nan=False)
        except ValueError:
            self.fail("Non-finite threshold accepted, state cannot be serialized to strict JSON")


if __name__ == "__main__":
    unittest.main(verbosity=2)
