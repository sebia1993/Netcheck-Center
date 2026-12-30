"""Regression tests for per-command administrator counter reset acknowledgements.

All tests use fake sessions; no network device is contacted.
"""
from __future__ import annotations

import copy
import hashlib
import threading
import unittest

from nc.credentials import Credential
from nc.engine import Engine


FIRST = "GigabitEthernet1/0/1"
SECOND = "GigabitEthernet1/0/2"


class Config:
    def __init__(self, template="reset counters interface {target}"):
        self._lock = threading.RLock()
        self.data = {
            "devices": [{"id": "bb", "name": "Backbone", "role": "BB",
                         "platform": "", "credential": "shared", "enabled": True,
                         "host": "192.0.2.1", "port": 22, "protocol": "ssh", "device_type": ""}],
            "ssh": {},
            "admin_clear": {"crc_comware": template},
        }

    def get(self):
        return copy.deepcopy(self.data)

    def account_target_revision(self, device, *, require_enabled=False):
        # Synthetic admin fixture has no persisted registration changes.
        current = next((d for d in self.data["devices"] if d["id"] == device["id"]), None)
        if current != device or (require_enabled and not current.get("enabled", True)):
            return None
        return hashlib.sha256(device["id"].encode()).hexdigest()[:32]


class Store:
    def __init__(self):
        self.baseline = {"bb": {"crc_ack": {FIRST: 10, SECOND: 20}}}
        self.events = []
        self.run = {
            "id": 7,
            "devices": {
                "bb": {
                    "name": "Backbone",
                    "checks": [{
                        "key": "crc",
                        "items": [{"target": FIRST}, {"target": SECOND}],
                    }],
                    "metrics": {"crc": {FIRST: 110, SECOND: 220}},
                },
            },
        }

    def get_run(self):
        return copy.deepcopy(self.run)

    def baselines(self):
        return copy.deepcopy(self.baseline)

    def save_baselines(self, changes):
        self.baseline.update(copy.deepcopy(changes))

    def add_events(self, events):
        self.events.extend(events)


class Session:
    def __init__(self, responses):
        self.responses = responses
        self.commands = []
        self.closed = False

    def run(self, command, timeout):
        self.commands.append(command)
        response = self.responses[command]
        if isinstance(response, Exception):
            raise response
        return response

    def close(self):
        self.closed = True


class Driver:
    def __init__(self, session):
        self.session = session

    def open(self, device, cred, ssh):
        return self.session


class Credentials:
    def get(self, profile):
        return Credential("test-user", "test-password")


def setup(responses, template="reset counters interface {target}"):
    store = Store()
    session = Session(responses)
    engine = Engine(Config(template), store, Credentials(), Driver(session))
    return engine, store, session


class AdminCounterAcknowledgements(unittest.TestCase):
    def test_partial_failure_only_acknowledges_successful_interface(self):
        first_cmd = f"reset counters interface {FIRST}"
        second_cmd = f"reset counters interface {SECOND}"
        engine, store, session = setup({
            first_cmd: "",
            second_cmd: TimeoutError("device timed out"),
        })
        result = engine.admin_clear("bb", "crc")
        self.assertFalse(result["ok"])
        self.assertEqual(session.commands, [first_cmd, second_cmd])
        self.assertEqual(store.baseline["bb"]["crc_ack"][FIRST], 0)
        self.assertEqual(store.baseline["bb"]["crc_ack"][SECOND], 20)
        self.assertTrue(session.closed)

    def test_all_failed_commands_leave_earlier_acknowledgements_untouched(self):
        engine, store, _ = setup({
            f"reset counters interface {FIRST}": TimeoutError("timeout"),
            f"reset counters interface {SECOND}": TimeoutError("timeout"),
        })
        result = engine.admin_clear("bb", "crc")
        self.assertFalse(result["ok"])
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 10, SECOND: 20})

    def test_single_global_command_acknowledges_all_targets(self):
        engine, store, session = setup({"reset counters interface": ""},
                                      template="reset counters interface")
        result = engine.admin_clear("bb", "crc")
        self.assertTrue(result["ok"])
        self.assertEqual(session.commands, ["reset counters interface"])
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 0, SECOND: 0})

    def test_explicit_baseline_only_confirmation_retains_existing_behavior(self):
        engine, store, session = setup({}, template="")
        result = engine.admin_clear("bb", "crc")
        self.assertTrue(result["ok"])
        self.assertEqual(session.commands, [])
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 110, SECOND: 220})



class BulkAdminClearResponses(unittest.TestCase):
    def test_bulk_clear_reports_only_successful_device_categories(self):
        cfg = Config()
        cfg.data["devices"].append({
            "id": "wlc", "name": "Controller", "role": "WLC",
            "platform": "", "credential": "shared",
        })
        cfg.data["admin_clear"].update({
            "radius": "clear aaa authentication-server radius statistics",
            "port": "clear port link-event",
        })
        store = Store()
        store.run["devices"]["bb"]["connected"] = True
        store.run["devices"]["wlc"] = {
            "name": "Controller", "connected": True,
            "metrics": {"radius": {}, "port_events": {"port1": [3, 4]}},
        }
        session = Session({
            "reset counters interface": "",
            "clear aaa authentication-server radius statistics": "",
            "clear port link-event": TimeoutError("port statistics timed out"),
        })
        engine = Engine(cfg, store, Credentials(), Driver(session))
        result = engine.admin_clear_all()
        self.assertFalse(result["ok"])
        self.assertEqual(result["commands"], 2)
        self.assertEqual(
            {(item["device"], tuple(item["keys"])) for item in result["cleared"]},
            {("bb", ("crc",)), ("wlc", ("radius",))},
        )
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 0, SECOND: 0})

    def test_bulk_clear_with_every_command_failed_has_no_cleared_categories(self):
        cfg = Config("reset counters interface")
        store = Store()
        store.run["devices"]["bb"]["connected"] = True
        session = Session({"reset counters interface": TimeoutError("offline")})
        engine = Engine(cfg, store, Credentials(), Driver(session))
        result = engine.admin_clear_all()
        self.assertFalse(result["ok"])
        self.assertEqual(result["commands"], 0)
        self.assertEqual(result["cleared"], [])
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 10, SECOND: 20})


class SessionCleanupFailure(unittest.TestCase):
    def test_single_clear_preserves_device_success_when_session_close_fails(self):
        engine, store, session = setup({"reset counters interface": ""},
                                       template="reset counters interface")

        def close_failure():
            session.closed = True
            raise OSError("synthetic session close failure")

        session.close = close_failure
        result = engine.admin_clear("bb", "crc")
        self.assertTrue(session.closed)
        self.assertFalse(result["ok"])
        self.assertIn("세션 종료", result["error"])
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 0, SECOND: 0})
        self.assertEqual(len(store.events), 1)

    def test_bulk_clear_preserves_success_and_records_close_failure(self):
        cfg = Config(template="reset counters interface")
        store = Store()
        store.run["devices"]["bb"]["connected"] = True
        session = Session({"reset counters interface": ""})

        def close_failure():
            session.closed = True
            raise OSError("synthetic session close failure")

        session.close = close_failure
        engine = Engine(cfg, store, Credentials(), Driver(session))
        result = engine.admin_clear_all()
        self.assertTrue(session.closed)
        self.assertFalse(result["ok"])
        self.assertEqual(result["commands"], 1)
        self.assertEqual(result["cleared"], [{"device": "bb", "keys": ["crc"]}])
        self.assertIn("세션 종료", " ".join(result["errors"]))
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 0, SECOND: 0})
        self.assertEqual(len(store.events), 1)


if __name__ == "__main__":
    unittest.main()
