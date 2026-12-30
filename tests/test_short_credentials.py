"""Short credential contexts must be masked without changing network observations."""
import ast
import io
import json
import logging
import tempfile
import unittest
from pathlib import Path

from nc import parsers as P
from nc.collector import ConnectFailure, collect_device
from nc.commands import CommandSpec
from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.secure import MASK, RedactLogFilter, Redactor, load_or_create_key, redact
from nc.store import Store
from tests.test_e2e_ssh import comware


FX = Path(__file__).parent / "fixtures"


class ShortCredentialContexts(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_short_only_accounts_are_active_and_clearable(self):
        for user, password in (("u", None), (None, "1"), (None, "12")):
            with self.subTest(user=user, password=password):
                mask = Redactor()
                mask.set_account(user, password)
                self.assertTrue(mask.active)
                mask.set_account(None, None)
                self.assertFalse(mask.active)
                self.assertEqual(mask("username=u password=12"), "username=u password=12")

    def test_prompt_echoes_and_authentication_messages(self):
        mask = Redactor()
        mask.set_account("7", "1")
        cases = {
            "Username: 7\r\nPassword: 1\r\n": "Username: ****\r\nPassword: ****\r\n",
            "login:\n7\npassword:\n1\n": "login:\n****\npassword:\n****\n",
            "SSH user 7 (IP: 192.0.2.1) connected.": "SSH user **** (IP: 192.0.2.1) connected.",
            "SHELL_LOGIN: 7 logged in from 10.1.1.50.": "SHELL_LOGIN: **** logged in from 10.1.1.50.",
            "Authentication failed for user 7; password=1": "Authentication failed for user ****; password=****",
            "Authentication failed for '7'": "Authentication failed for '****'",
            "Failed password for invalid user 7 from 192.0.2.1 port 22 ssh2":
                "Failed password for invalid user **** from 192.0.2.1 port 22 ssh2",
            "Accepted publickey for 7 from 192.0.2.1": "Accepted publickey for **** from 192.0.2.1",
            "login as: 7": "login as: ****",
            "계정 (7) / 비밀번호: 1": "계정 (****) / 비밀번호: ****",
            "username='7', passwd='1', enable secret=1": "username='****', passwd='****', enable secret=****",
        }
        for original, expected in cases.items():
            with self.subTest(original=original):
                self.assertEqual(mask(original), expected)

    def test_invalid_user_and_authentication_failure_suffix_are_explicit_contexts(self):
        mask = Redactor()
        mask.set_account("u", "p")
        cases = {
            "User u failed to authenticate": "User **** failed to authenticate",
            "Invalid user u from 192.0.2.1 port 22": "Invalid user **** from 192.0.2.1 port 22",
            "User u authentication failed": "User **** authentication failed",
            "User u login failed": "User **** login failed",
        }
        for original, expected in cases.items():
            with self.subTest(original=original):
                self.assertEqual(mask(original), expected)
        mask.set_account("7", "1")
        for original in ("user 7", "user 7.2%, system 1%, idle 91.8%", "User 7 failed to parse",
                         "Invalid input: user 7", "user 7\nfailed to authenticate"):
            with self.subTest(original=original):
                self.assertEqual(mask(original), original)

    def test_complete_values_and_credential_label_boundaries(self):
        mask = Redactor()
        mask.set_account("u", "12")
        original = ("user=unknown username=user password=123 password=12ab secret=12.5 "
                    "device_id=u host=192.0.2.12 cpu=12.0 uptime=12 "
                    "last_password=1234")
        self.assertEqual(mask(original), original)
        self.assertEqual(mask("user=u pwd=12; pw: 12"), "user=**** pwd=****; pw: ****")
        mask.set_account("u", "a")
        self.assertEqual(mask("password=a! secret=a? username=u+suffix"),
                         "password=a! secret=a? username=u+suffix")
        self.assertEqual(mask('password="a". Password: a.'), 'password="****". Password: ****.')

    def test_quoted_repr_values_include_escaped_and_unicode_short_values(self):
        for value in ('"', "'", "\\", "\n", "\t", " ", "é", "한", "?!", "a!", "\\\""):
            with self.subTest(value=repr(value)):
                mask = Redactor()
                mask.set_account(None, value)
                masked = mask(f"password={value!r}")
                self.assertEqual(ast.literal_eval(masked.split("=", 1)[1]), MASK)

    def test_serialized_json_and_nested_output_preserve_keys_numbers_and_escapes(self):
        for value in ('"', "'", "\\", "\n", "\t", " ", "é", "한", "😀", "😀🙂", "?!", "1", "12"):
            for ensure_ascii in (False, True):
                with self.subTest(value=repr(value), ensure_ascii=ensure_ascii):
                    mask = Redactor()
                    mask.set_account("7", value)
                    payload = {
                        "username": "7", "password": value, "device_id": "7",
                        "metrics": {"cpu": 1.0, "mem": 12.0, "user": 7.2, "slot": "1", "ip": "192.0.2.1"},
                        "output": "Password: " + json.dumps(value, ensure_ascii=ensure_ascii),
                        "nested": json.dumps({"secret": value, "id": "1"}, ensure_ascii=ensure_ascii),
                    }
                    rendered = json.dumps(payload, ensure_ascii=ensure_ascii)
                    result = json.loads(mask(rendered))
                    self.assertEqual(result["username"], MASK)
                    self.assertEqual(result["password"], MASK)
                    self.assertEqual(result["device_id"], "7")
                    self.assertEqual(result["metrics"], payload["metrics"])
                    self.assertEqual(result["output"], 'Password: "****"')
                    self.assertEqual(json.loads(result["nested"]), {"secret": MASK, "id": "1"})
                    self.assertEqual(mask(mask(rendered)), mask(rendered))

    def test_short_punctuation_is_not_a_json_delimiter_or_substring(self):
        for value in ('"', "'", "\\", ":", ".", "%"):
            with self.subTest(value=value):
                mask = Redactor()
                mask.set_account(None, value)
                text = 'password=";"; password="longer"; ip=192.0.2.1; user 7.2%'
                self.assertEqual(mask(text), text)

    def test_existing_long_credential_behavior_remains_compatible(self):
        mask = Redactor()
        mask.set_account("operator", "S3cret!")
        self.assertEqual(mask("OPERATOR s3cret! preS3cret!post operator2"),
                         "**** **** pre****post operator2")

    def test_json_preserves_structure_and_unchanged_format_for_all_account_lengths(self):
        mask = Redactor()
        mask.set_account("7", "1")
        original = ' \n{ "device_id": "7", "metrics": { "user": 7.2, "cpu": 1 }, "note": "idle" }\n'
        self.assertEqual(mask(original), original)
        mask.set_account("username", 'Long"Password')
        payload = {"username": "username", "password": 'Long"Password', "cpu": 1}
        self.assertEqual(json.loads(mask(json.dumps(payload))),
                         {"username": MASK, "password": MASK, "cpu": 1})

    def test_malformed_and_deep_json_do_not_break_context_masking_or_logging(self):
        mask = Redactor()
        mask.set_account("7", "1")
        for text in ('{"username":"7", "password":"1", broken',
                     "[" * 1500 + '{"password":"1"}' + "]" * 1500):
            with self.subTest(size=len(text)):
                self.assertNotIn('"password":"1"', mask(text))
                self.assertIn('"password":"****"', mask(text))
        redact.set_account("7", "1")
        record = logging.LogRecord("deep", logging.ERROR, __file__, 1, text, (), None)
        self.assertTrue(RedactLogFilter().filter(record))
        self.assertIn('"password":"****"', record.getMessage())

    def test_log_filter_masks_short_contexts_in_message_exception_and_stack(self):
        redact.set_account("7", "1")
        output = io.StringIO()
        handler = logging.StreamHandler(output)
        handler.addFilter(RedactLogFilter())
        logger = logging.Logger("short-credential-test")
        logger.addHandler(handler)
        try:
            raise ValueError("authentication failed username=7 password=1; host=192.0.2.1")
        except ValueError:
            logger.exception("SSH user %s password=%s", "7", "1")
        rendered = output.getvalue()
        self.assertIn("SSH user **** password=****", rendered)
        self.assertIn("username=**** password=****; host=192.0.2.1", rendered)
        self.assertIn("ValueError", rendered)
        record = logging.LogRecord("cached", logging.ERROR, __file__, 1, "error", (), None)
        record.exc_text = "ValueError: password=1"
        record.stack_info = "SSH user 7 (IP: 192.0.2.1)"
        RedactLogFilter().filter(record)
        self.assertEqual(record.exc_text, "ValueError: password=****")
        self.assertEqual(record.stack_info, "SSH user **** (IP: 192.0.2.1)")

    def test_all_network_fixtures_survive_ambiguous_short_credentials(self):
        for user, password in (("7", "1"), ("1", "0"), ("u", "p"), ("0", "11"),
                               ("s", "up"), (".", "%"), ('"', "\\")):
            mask = Redactor()
            mask.set_account(user, password)
            for path in sorted(FX.glob("*.txt")):
                with self.subTest(user=user, password=password, fixture=path.name):
                    original = path.read_text(encoding="utf-8")
                    self.assertEqual(mask(original), original)
        mask.set_account("7", "1")
        cpu = "user 7.2%, system 9.1%, idle 83.7%\nuser: 7%, system: 1%, idle: 92%"
        self.assertEqual(mask(cpu), cpu)
        self.assertEqual(P.parse_cpu_aruba(mask(cpu)), P.parse_cpu_aruba(cpu))


class ShortCredentialPipeline(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_collect_connection_error_uses_captured_short_credentials(self):
        class Driver:
            def open(self, *_):
                redact.set_account(None, None)
                raise ConnectFailure("auth", "username=7 password=1 host=192.0.2.1")
        result = collect_device(Driver(), {"id": "7", "name": "BB-7", "role": "BB"},
                                [CommandSpec("version", "Version", ("display version",))],
                                Credential("7", "1"), {"retries": 0})
        self.assertEqual(result.error, "username=**** password=**** host=192.0.2.1")
        self.assertEqual(result.device_id, "7")

    def test_engine_store_round_trip_keeps_metrics_and_masks_auth_echoes(self):
        base_response = comware({})
        auth_line = ("%Oct 22 13:40:01:123 2026 BB-7 SHELL/5/SHELL_LOGIN: "
                     "7 logged in from 192.0.2.1. username=7 password=1")

        class Session:
            def run(self, command, _timeout):
                if command == "show logbuffer reverse":
                    return base_response(command) + "\n" + auth_line
                return base_response(command)
            def close(self):
                pass

        class Driver:
            def open(self, *_):
                return Session()

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
            path = Path(directory)
            cfg = {"devices": [{"id": "7", "name": "BB-7", "role": "BB", "host": "192.0.2.1"}],
                   "ssh": {"retries": 0, "batch": False}}
            (path / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
            credentials = CredentialStore(persistent=False)
            credentials.set("shared", Credential("7", "1"), remember=False)
            store = Store(path / "db.sqlite3", load_or_create_key(path / "db.key"))
            self.addCleanup(store._db.close)
            engine = Engine(ConfigStore(path / "config.json"), store, credentials, Driver())
            run_id = engine.run_blocking("manual")
            self.assertIsNotNone(run_id, engine.last_error)
            run = store.get_run(run_id)
            result = run["devices"]["7"]
            self.assertEqual(result["metrics"]["cpu"], 11.0)
            self.assertEqual(result["metrics"]["mem"], 68.6)
            self.assertEqual(result["metrics"]["cpu_detail"]["slots"][0]["slot"], "1/0")
            self.assertIn("Vlan10/10", result["metrics"]["vrrp"])
            checks = {check["key"]: check for check in result["checks"]}
            self.assertEqual(checks["ospf"]["level"], "ok")
            self.assertEqual(checks["vrrp"]["level"], "ok")
            for key, command in (("cpu", "show cpu summary"), ("memory", "show memory summary"),
                                 ("ospf", "display ospf peer"), ("vrrp", "show vrrp")):
                self.assertEqual(store.get_raw(run_id, "7", key)["output"], base_response(command))
            log = store.get_raw(run_id, "7", "log")["output"]
            self.assertIn("**** logged in from 192.0.2.1. username=**** password=****", log)
            # Every persisted structured result must still be valid JSON and keep the device key.
            self.assertIn("7", json.loads(json.dumps(run))["devices"])
            self.assertIn("7", store.baselines())

    def test_plain_db_migration_masks_escaped_contexts_without_corrupting_json(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
            path = Path(directory)
            old = Store(path / "db.sqlite3")
            evaluation = {"summary": {"overall": "ok"}, "devices": {"7": {
                "status": "ok", "metrics": {"uptime": 101, "cpu": 1.0, "mem": 12.0},
                "debug": {"username": "7", "password": "\\"},
                "message": 'username=7 password="\\\\" host=192.0.2.1',
            }}}
            run_id = old.save_run(1, 2, "manual", evaluation, {}, None)
            old.save_baselines({"7": {"slots": ["1"], "vrrp": {"Vlan10/1": "Master"}}})
            old._db.close()
            redact.set_account("7", "\\")
            migrated = Store(path / "db.sqlite3", load_or_create_key(path / "db.key"))
            self.addCleanup(migrated._db.close)
            result = migrated.get_run(run_id)["devices"]["7"]
            self.assertEqual(result["debug"], {"username": MASK, "password": MASK})
            self.assertEqual(result["metrics"], evaluation["devices"]["7"]["metrics"])
            self.assertEqual(result["message"], 'username=**** password="****" host=192.0.2.1')
            self.assertEqual(migrated.baselines(), {"7": {"slots": ["1"], "vrrp": {"Vlan10/1": "Master"}}})


if __name__ == "__main__":
    unittest.main()
