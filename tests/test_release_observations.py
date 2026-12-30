"""Offline Netcheck Center regression checks.

Each test asserts the desired behavior. A failure points to a regression case.
Only temporary files, mock credentials and the built-in demo driver are used.
"""

import inspect
import json
import tempfile
import time
import unittest
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from nc.config import ConfigStore
from nc.credentials import Credential
from nc.demo import DemoWorld
from nc.engine import Engine
from nc.secure import redact
from nc.store import Store


def device(name, number, role="WLC"):
    return {"id": name, "name": name, "host": f"192.0.2.{number}", "role": role, "cluster": "IN"}


class MemoryCredentials:
    def __init__(self, name):
        self.fake = Credential(name, "offline-sample-only")

    def get(self, _profile):
        return self.fake


@contextmanager
def simulation(devices, world_type=DemoWorld, name="operator"):
    with tempfile.TemporaryDirectory() as folder, patch("nc.credentials._keyring", return_value=None):
        path = Path(folder)
        config = path / "config.json"
        config.write_text(
            json.dumps(
                {
                    "devices": devices,
                    "report": {"notify": False, "open_after": False, "excel_auto": False},
                }
            ),
            encoding="utf-8",
        )
        cfg = ConfigStore(config)
        world = world_type(speed=0)
        world.devices_provider = lambda: cfg.get()["devices"]
        store = Store(path / "scratch.sqlite")
        credentials = MemoryCredentials(name)
        redact.set_account(name, credentials.fake.password)
        try:
            engine = Engine(cfg, store, credentials, world, demo=True)
            engine.demo_quiet = True
            yield engine
        finally:
            redact.set_account(None, None)
            store._db.close()


def clear_demo_row(engine, run, device_id, kind, target):
    if not isinstance(engine.driver, DemoWorld):
        raise AssertionError("Demo driver required")
    args = (device_id, kind, target)
    if "preview" not in inspect.signature(engine.admin_clear).parameters:
        return engine.admin_clear(*args)
    plan = engine.admin_clear(*args, run_id=run["id"], preview=True)
    if not plan.get("ok"):
        return plan
    return engine.admin_clear(*args, run_id=run["id"], review=plan["review"])


def check(run, device_id, key):
    return next((c for c in run["devices"][device_id]["checks"] if c["key"] == key), {})


class ConflictingMMs(DemoWorld):
    def output(self, dev, command):
        if command == "show switches":
            state = "Up" if dev["id"] == "mm1" else "Down"
            return (
                "Switch IP        Name              Status\n"
                "---------        ----              ------\n"
                f"192.0.2.11       wlc1              {state}"
            )
        return super().output(dev, command)


class PartialMemory(DemoWorld):
    def output(self, dev, command):
        if dev["id"] == "bb1" and "memory" in command:
            return "Slot Total Used Free FreeRatio\n1    0     0    0    --"
        return super().output(dev, command)


class PartialCluster(DemoWorld):
    def output(self, dev, command):
        if command == "show lc-cluster group-membership":
            if dev["id"] == "wlc2":
                raise TimeoutError("simulated membership timeout")
            return (
                "Type IPv4 Address    Priority Connection-Type STATUS\n"
                "---- --------------- -------- --------------- ------\n"
                "self 192.0.2.11           128             N/A CONNECTED (Leader)\n"
                "peer 192.0.2.12           128    L2-Connected DISCONNECTED"
            )
        if command == "show lc-cluster load distribution client" and dev["id"] == "wlc1":
            raise TimeoutError("simulated load timeout")
        return super().output(dev, command)


class LogGap(DemoWorld):
    def output(self, dev, command):
        if command == "show log all":
            if self.i == 1:
                raise TimeoutError("simulated log read timeout")
            if self.i == 2:
                stamp = datetime.fromtimestamp(self.ts - 5400)
                month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[stamp.month - 1]
                return f"{month} {stamp:%d %H:%M:%S} x[1]: <300000> <ALRT> |x| test event"
        return super().output(dev, command)


class DeniedReset(DemoWorld):
    def output(self, dev, command):
        if command == "display interface":
            return "Ten-GigabitEthernet1/0/1\n         42 CRC, 0 frame"
        if command.startswith("reset counters interface"):
            return "% Permission denied"
        return super().output(dev, command)


class TwoPorts(DemoWorld):
    def output(self, dev, command):
        if command == "show port link-event":
            if self.i == 0:
                return "GE0/0/0  1  0\nGE0/0/1  1  0"
            if self.i == 1:
                return "GE0/0/0  3  2\nGE0/0/1  3  2"
            # One new event on the second port following a device-wide reset.
            if self.port_reset.get(dev["id"]) == 1:
                return "GE0/0/0  0  0\nGE0/0/1  1  0"
            return "GE0/0/0  3  2\nGE0/0/1  4  2"
        return super().output(dev, command)


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.backbones = [device("bb1", 1, "BB"), device("bb2", 2, "BB")]
        self.wlc = device("wlc1", 11)

    def observe(self, engine, minutes_ago=0):
        run_id = engine.run_blocking("manual", now=self.now - 60 * minutes_ago)
        self.assertIsNotNone(run_id, engine.last_error)
        return engine.store.get_run(run_id)

    def test_control_normal_two_backbone_run_is_saved(self):
        with simulation(self.backbones) as engine:
            run = self.observe(engine)
            self.assertEqual(set(run["devices"]), {"bb1", "bb2"})
            self.assertEqual(check(run, "bb1", "memory").get("level"), "ok")
            self.assertEqual(check(run, "bb2", "memory").get("level"), "ok")

    def test_invalid_memory_preserves_other_device_results(self):
        with simulation(self.backbones, PartialMemory) as engine:
            run = self.observe(engine)
            self.assertEqual(check(run, "bb1", "memory").get("level"), "unknown")
            self.assertEqual(check(run, "bb2", "memory").get("level"), "ok")

    def test_registered_wlc_down_is_not_hidden_by_mm_order(self):
        states = []
        for order in [(1, 2), (2, 1)]:
            mms = [device(f"mm{i}", i, "MM") for i in order]
            with simulation(mms + [self.wlc], ConflictingMMs) as engine:
                run = self.observe(engine)
                states.append(check(run, "wlc1", "mm_status").get("level"))
        self.assertEqual(states, ["crit", "crit"])

    def test_fallback_preserves_primary_disconnected_observation(self):
        with simulation([self.wlc, device("wlc2", 12)], PartialCluster) as engine:
            run = self.observe(engine)
            raw = engine.store.get_raw(run["id"], "wlc1", "membership")
            self.assertIn("DISCONNECTED", raw["output"])
            self.assertEqual(check(run, "wlc2", "cluster").get("level"), "crit")

    def test_alert_before_log_timeout_is_reported_on_next_read(self):
        with simulation([self.wlc], LogGap) as engine:
            self.observe(engine, 120)
            middle = self.observe(engine, 60)
            self.assertFalse(engine.store.get_raw(middle["id"], "wlc1", "wlog")["ok"])
            run = self.observe(engine)
            self.assertEqual(check(run, "wlc1", "wlog_alert").get("level"), "crit")

    def test_admin_login_does_not_change_vrrp_result(self):
        states = []
        for name in ("operator", "admin"):
            with simulation([self.wlc], name=name) as engine:
                run = self.observe(engine)
                states.append(check(run, "wlc1", "vrrp").get("level"))
        self.assertEqual(states, ["ok", "ok"])

    def test_refusal_must_not_acknowledge_counter_reset(self):
        with simulation([self.backbones[0]], DeniedReset) as engine:
            run = self.observe(engine)
            before = engine.store.baselines()["bb1"].get("crc_ack")
            response = clear_demo_row(engine, run, "bb1", "crc", "Ten-GigabitEthernet1/0/1")
            after = engine.store.baselines()["bb1"].get("crc_ack")
            self.assertEqual((response.get("ok"), after), (False, before))

    def test_global_reset_keeps_next_event_on_unselected_port_visible(self):
        with simulation([self.wlc], TwoPorts) as engine:
            self.observe(engine, 120)
            run = self.observe(engine, 60)
            self.assertEqual(len(check(run, "wlc1", "port")["items"]), 2)
            clear_demo_row(engine, run, "wlc1", "port", "GE0/0/0")
            latest = self.observe(engine)
            events = {i["target"]: i["delta"] for i in check(latest, "wlc1", "port")["items"]}
            self.assertGreater(events.get("GE0/0/1", 0), 0, events)


if __name__ == "__main__":
    unittest.main(verbosity=2)
