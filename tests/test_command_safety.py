"""Regression coverage for configuration and outbound command safety."""
import unittest

from nc.collector import collect_device, run_spec
from nc.commands import CommandSpec, commands_for
from nc.config import ConfigError, DEFAULTS, check_clear_command, validate
from nc.credentials import Credential


class RecordingSession:
    def __init__(self):
        self.sent = []

    def run(self, command, timeout):
        self.sent.append(command)
        return "result"

    def run_batch(self, commands, timeout):
        self.sent.extend(commands)
        return dict.fromkeys(commands, "result")

    def close(self):
        pass


class CommandSafety(unittest.TestCase):
    def test_extra_config_and_factory_reject_terminal_controls(self):
        for control in ("\x7f", "\x85", "\x9b", "\t", "\u202e", "\u200b"):
            command = "show version" + control
            with self.subTest(control=repr(control)):
                with self.assertRaises(ConfigError):
                    validate({"extra_commands": {"BB": [command]}})
                with self.assertRaises(ValueError):
                    commands_for("BB", [command])

    def test_send_boundary_rejects_terminal_erase_control(self):
        session = RecordingSession()
        command = "show " + "\x7f" * 5 + "reboot"
        result = run_spec(session, CommandSpec("extra1", "unsafe", (command,)), {})
        self.assertFalse(result.ok)
        self.assertEqual(session.sent, [])

    def test_extra_config_rejects_mutating_or_multiline_commands(self):
        for command in ("reload", "clear arp", "show version\nreboot", "show version\r", "show version\x00"):
            with self.subTest(command=command), self.assertRaises(ConfigError):
                validate({"extra_commands": {"BB": [command]}})

    def test_spec_factory_rejects_unsafe_extra(self):
        with self.assertRaises(ValueError):
            commands_for("BB", ["reset counters interface"])

    def test_direct_send_rejects_unsafe_spec(self):
        session = RecordingSession()
        result = run_spec(session, CommandSpec("extra1", "unsafe", ("reload",)), {})
        self.assertFalse(result.ok)
        self.assertEqual(session.sent, [])

    def test_batch_send_rejects_unsafe_spec(self):
        session = RecordingSession()
        class Driver:
            def open(self, *_):
                return session
        result = collect_device(Driver(), {"id": "safety", "name": "safety", "role": "BB", "host": "test"},
                                [CommandSpec("extra1", "unsafe", ("reload",)),
                                 CommandSpec("version", "version", ("display version",))],
                                Credential("operator", "private"), {"retries": 0})
        self.assertFalse(result.results["extra1"].ok)
        self.assertNotIn("reload", session.sent)

    def test_valid_filtered_extras_are_preserved(self):
        command = "display current-configuration | include vlan"
        cfg = validate({"extra_commands": {"BB": [command]}})
        self.assertEqual(commands_for("BB", cfg["extra_commands"]["BB"])[-1].commands, (command,))

    def test_clear_rejects_other_operations_and_category_mismatch(self):
        for command, category in (("clear arp", ""), ("clear ip route *", ""),
                                  ("reset counters interface\nreboot", "crc_comware"),
                                  ("clear port link-event\r", "port"),
                                  ("clear aaa authentication-server radius statistics", "port"),
                                  ("reset counters interface all reboot", "crc_comware"),
                                  ("clear statistics global extra", "crc_aoss")):
            with self.subTest(command=command), self.assertRaises(ConfigError):
                check_clear_command(command, category)

    def test_valid_counter_defaults_targets_and_empty_are_preserved(self):
        for category, command in DEFAULTS["admin_clear"].items():
            self.assertEqual(check_clear_command(command, category), command)
            self.assertEqual(check_clear_command("", category), "")
        for command, category in (("reset counters interface", "crc"),
                                  ("reset counters interface Ten-GigabitEthernet1/0/5", "crc_comware"),
                                  ("clear statistics {target}", "crc_aoss"),
                                  ("clear port link-event {target}", "port"),
                                  ("clear aaa authentication-server radius statistics ISE-02", "radius")):
            self.assertEqual(check_clear_command(command, category), command)
