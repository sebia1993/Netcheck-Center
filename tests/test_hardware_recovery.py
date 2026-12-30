"""Only a normal observation of the same hardware unit confirms recovery."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nc.collector import DeviceCollection
from nc.config import ConfigStore
from nc.credentials import CredentialStore
from nc.engine import Engine
from nc.store import Store
from tests.test_evaluation_stability import backbone, result


class HardwareRecovery(unittest.TestCase):
    def test_aoss_abnormal_fan_cannot_confirm_recovery(self):
        base = {}
        for state, expected in (("Fault", "crit"), ("Abnormal", "crit"), ("OK", "ok")):
            checks, base, _ = backbone("fan", f"Sys-1 | Fan {state} | 0", base, "aos-s")
            self.assertEqual(checks["fan"]["level"], expected)

    def test_missing_faulted_units_survive_restart_until_the_same_slot_is_healthy(self):
        with TemporaryDirectory() as tmp:
            cfg = ConfigStore(Path(tmp) / "config.json")
            cfg.save({"devices": [dict(id="bb", name="BB", role="BB", host="192.0.2.2")]})
            for turn, current in enumerate(("Fault", "", "Absent", "Normal", "Normal")):
                # Reopen the real database between observations. The second
                # chassis has a healthy unit with the same number throughout.
                store = Store(Path(tmp) / "history.sqlite3")
                engine = Engine(cfg, store, CredentialStore(persistent=False), object(), demo=True)
                engine.demo_quiet = True
                try:
                    dc = DeviceCollection("bb", connected=True)
                    for key, prefix in (("power", "2 "), ("fan", "Fan 2 State: ")):
                        row = prefix + current if current else ""
                        output = f"Slot 1:\n{row}\nSlot 2:\n{prefix}Normal"
                        dc.results[key] = result(key, output)
                    with patch("nc.engine.collect_device", return_value=dc):
                        rid = engine.run_blocking()
                    self.assertTrue(rid, engine.last_error)
                    dev = store.get_run(rid)["devices"]["bb"]
                    self.assertEqual(dev["status"], ("crit", "unknown", "unknown", "ok", "ok")[turn])
                    if turn in (1, 2):
                        for item in dev["checks"]:
                            if item["key"] in ("power", "fan"):
                                self.assertIn("복구 미확인", item["summary"])
                                self.assertEqual(item["recovery_pending"], ["1/2"])
                                self.assertEqual(dev["unobserved_issues"][item["key"]]["level"], "crit")
                    events = [e["text"] for e in store.list_events() if e["kind"] == "recovered"]
                    self.assertCountEqual(events, [] if turn < 3 else
                                          ["BB · 전원 정상 복귀", "BB · 팬 정상 복귀"])
                finally:
                    engine.stop()
                    store.close()

    def test_unused_bay_becomes_monitored_after_installation(self):
        for platform, line in (("", "2 {} AC"), ("aos-s", "2 JL085A CN1 {} AC")):
            with self.subTest(platform=platform):
                base = {}
                healthy = "Powered" if platform else "Normal"
                for state, expected in (("Off", "ok"), ("Fault", "crit"), ("Off", "unknown"),
                                        (healthy, "ok"), ("Off", "crit")):
                    checks, base, _ = backbone("power", line.format(state), base, platform)
                    self.assertEqual(checks["power"]["level"], expected)

    def test_pending_fault_does_not_mask_new_fault_or_clear_on_failed_read(self):
        _, base, _ = backbone("power", "Slot 1:\n1 Normal AC")
        _, base, _ = backbone("power", "Slot 1:\n1 Normal AC\n2 Fault AC", base)
        failed, saved, _ = backbone("power", "", base, ok=False)
        self.assertEqual(saved, base)
        self.assertEqual(failed["power"]["level"], "unknown")
        checks, _, _ = backbone("power", "Slot 1:\n1 Fault AC", saved)
        self.assertEqual(checks["power"]["level"], "crit")
        self.assertIn("복구 미확인", checks["power"]["summary"])
        self.assertEqual(checks["power"]["recovery_pending"], ["1/2"])
