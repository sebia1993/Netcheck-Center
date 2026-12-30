"""Counter resets use the actual command scope and commit acknowledgement with history."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nc.config import ConfigError, ConfigStore, DEFAULTS, validate
from nc.store import Store
from tests.test_stability_followup_admin import FIRST, SECOND, setup


class ClearReleaseTests(unittest.TestCase):
    def test_legacy_fixed_command_disabled_on_load_and_rejected_on_save(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            legacy = {"site_name": "Test", "admin_clear": {"crc_comware": f"reset counters interface {FIRST}"}}
            path.write_text(json.dumps(legacy), encoding="utf-8")
            with self.assertLogs("netcheck", level="WARNING"):
                cfg = ConfigStore(path)
            self.assertEqual(cfg.get()["site_name"], "Test")
            self.assertEqual(cfg.get()["admin_clear"]["crc_comware"], "")
            with self.assertRaises(ConfigError):
                cfg.save(legacy)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), legacy)

    def test_fixed_targets_rejected_before_save_and_execution(self):
        for key, invalid in (
            ("crc_comware", f"reset counters interface {FIRST}"),
            ("crc_comware", "reset counters interface {TARGET}"),
            ("crc_aoss", "clear statistics 1"),
            ("radius", "clear aaa authentication-server radius statistics ISE-1"),
            ("port", "clear port link-event GE0/0/1"),
        ):
            with self.subTest(key=key), self.assertRaises(ConfigError):
                validate({"admin_clear": {key: invalid}})
        engine, store, session = setup({}, f"reset counters interface {FIRST}")
        store.run["devices"]["bb"]["connected"] = True
        self.assertFalse(engine.admin_clear("bb", "crc", SECOND)["ok"])
        self.assertFalse(engine.admin_clear_all()["ok"])
        self.assertEqual(session.commands, [])
        self.assertEqual(store.events, [])

    def test_scope_of_global_command_includes_healthy_and_temporarily_absent_ports(self):
        cmd = DEFAULTS["admin_clear"]["port"]
        engine, store, session = setup({cmd: ""})
        engine.cfg.data["admin_clear"]["port"] = cmd
        engine.cfg.data["devices"][0]["role"] = "WLC"
        store.run["devices"]["bb"].update(
            checks=[{"key": "port", "items": [{"target": "GE0"}]}],
            metrics={"port_events": {"GE0": [4, 0], "GE1": [1, 0]}},
        )
        store.baseline["bb"]["port_ack"] = {"GE0": [3, 0], "GE1": [1, 0], "GE2": [2, 0]}
        args = ("bb", "port", "GE0")
        review = engine.admin_clear(*args, run_id=7, preview=True)["review"]
        self.assertTrue(review["devices"][0]["global_scope"])
        self.assertEqual(set(review["devices"][0]["targets"]), {"GE0", "GE1"})
        self.assertEqual(session.commands, [])
        reply = engine.admin_clear(*args, run_id=7, review=review)
        self.assertTrue(reply["ok"] and reply["global_scope"])
        self.assertEqual(session.commands, [cmd])
        self.assertEqual(store.baseline["bb"]["port_ack"], {"GE0": [0, 0], "GE1": [0, 0], "GE2": [0, 0]})
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 10, SECOND: 20})

    def test_denial_pending_confirmation_and_unknown_result_never_advance_baseline(self):
        cmd = "reset counters interface"
        for response in ("% Permission denied", "Continue? [Y/N]:", "[confirm]", "Press any key to continue",
                         None, "Action aborted"):
            for bulk in (False, True):
                with self.subTest(bulk=bulk, response=response):
                    engine, store, session = setup({cmd: response}, cmd)
                    store.run["devices"]["bb"]["connected"] = True
                    result = engine.admin_clear_all() if bulk else engine.admin_clear("bb", "crc", FIRST)
                    self.assertFalse(result["ok"])
                    self.assertFalse(result["cleared" if bulk else "ran"])
                    self.assertEqual(session.commands, [cmd])
                    self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 10, SECOND: 20})

    def test_controller_acknowledges_only_successfully_cleared_categories(self):
        radius, port = (DEFAULTS["admin_clear"][key] for key in ("radius", "port"))
        engine, store, session = setup({radius: "Permission denied", port: "Counters cleared successfully."})
        engine.cfg.data["admin_clear"].update(radius=radius, port=port)
        engine.cfg.data["devices"][0]["role"] = "WLC"
        store.run["devices"]["bb"].update(
            connected=True, metrics={"port_events": {"GE0": [4, 2]}, "radius": {"ISE": {"timeouts": 10}}},
            checks=[{"key": "radius", "items": [{"target": "ISE"}]}],
        )
        store.baseline["bb"].update(radius_ack={"ISE": {"timeouts": 6}}, radius_last={"ISE": {"timeouts": 10}})
        result = engine.admin_clear_all()
        self.assertFalse(result["ok"])
        self.assertEqual(result["cleared"], [{"device": "bb", "keys": ["port"]}])
        self.assertEqual(store.baseline["bb"]["port_ack"], {"GE0": [0, 0]})
        self.assertEqual(store.baseline["bb"]["radius_ack"]["ISE"]["timeouts"], 6)
        session.responses[radius] = ""
        self.assertTrue(engine.admin_clear("bb", "radius", "ISE")["ok"])
        self.assertNotIn("radius_ack", store.baseline["bb"])
        self.assertNotIn("radius_last", store.baseline["bb"])

    def test_confirmation_prompt_stops_next_command(self):
        cmd = f"reset counters interface {FIRST}"
        engine, store, session = setup({cmd: "[confirm]"})
        self.assertFalse(engine.admin_clear("bb", "crc")["ok"])
        self.assertEqual(session.commands, [cmd])
        self.assertEqual(store.baseline["bb"]["crc_ack"], {FIRST: 10, SECOND: 20})

    def test_event_write_failure_rolls_back_baselines(self):
        cmd = "reset counters interface"
        for bulk in (False, True):
            with self.subTest(bulk=bulk), tempfile.TemporaryDirectory() as folder:
                engine, fake, _ = setup({cmd: ""}, cmd)
                fake.run["devices"]["bb"]["connected"] = True
                store = engine.store = Store(Path(folder) / "checks.sqlite")
                try:
                    store.save_baselines(fake.baseline)
                    with patch.object(store, "get_run", fake.get_run), \
                         patch.object(store, "add_events", side_effect=OSError("disk full")), \
                         self.assertRaises(OSError):
                        if bulk:
                            engine.admin_clear_all()
                        else:
                            engine.admin_clear("bb", "crc", FIRST)
                    self.assertEqual(store.baselines(), fake.baseline)
                    self.assertEqual(store.list_events(), [])
                finally:
                    store._db.close()
