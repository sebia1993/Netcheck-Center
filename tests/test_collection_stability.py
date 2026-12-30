"""Incomplete output, EOF, cleanup and per-operation credential regressions."""
import io
import unittest
from unittest.mock import patch

from netmiko.exceptions import ReadTimeout

from nc.collector import (ConnectFailure, NetmikoSession, collect_device, probe_connection, run_spec)
from nc.commands import CommandSpec
from nc.credentials import Credential
from nc.diagnose import diagnose, read_server_kexinit
from nc.secure import redact


class Clock:
    def __init__(self):
        self.now = 0
    def time(self):
        return self.now
    def sleep(self, duration):
        self.now += duration


class Channel:
    base_prompt = "BB"
    def __init__(self, initial="", chunks=()):
        self.initial = initial
        self.chunks = iter(chunks)
        self.reads = 0
        self.sent = []
        self.commands = []
    def read_channel(self):
        self.reads += 1
        return "" if self.reads == 1 else next(self.chunks, "")
    def send_command_timing(self, **kwargs):
        self.commands.append(kwargs["command_string"])
        return self.initial
    def write_channel(self, command):
        self.sent.append(command)


class FakeSocket:
    def __init__(self, chunks=()):
        self.chunks = iter(chunks)
        self.closed = False
        self.reads = 0
    def settimeout(self, _):
        pass
    def sendall(self, _):
        pass
    def recv(self, _):
        self.reads += 1
        # Bound the old EOF loop so a regression cannot hang the suite.
        if self.reads > 4:
            raise RuntimeError("repeated reads after EOF")
        return next(self.chunks, b"")
    def close(self):
        self.closed = True


DEVICE = {"id": "stability", "name": "BB", "role": "BB", "host": "fake", "port": 22}
SPEC = CommandSpec("version", "version", ("display version",))


class OutputCompletion(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.timer = patch("nc.collector.time.time", self.clock.time)
        self.sleeper = patch("nc.collector.time.sleep", self.clock.sleep)
        self.timer.start(); self.sleeper.start()
    def tearDown(self):
        self.timer.stop(); self.sleeper.stop()

    def test_timing_deadline_fails_and_retains_partial_evidence(self):
        session = NetmikoSession(Channel("display version\nComware partial"), timing=True)
        result = run_spec(session, SPEC, {"command_timeout": 1})
        self.assertFalse(result.ok)
        self.assertIn("Comware partial", result.output)
        self.assertIn("시간", result.error)

    def test_batch_deadline_fails_last_command_and_retains_partial(self):
        channel = Channel(chunks=["display version\nComware 7\n<BB>display fan\nFan 1: partial"])
        session = NetmikoSession(channel)
        class Driver:
            def open(self, *_):
                return session
        session.close = lambda: None
        result = collect_device(Driver(), DEVICE, [SPEC, CommandSpec("fan", "fan", ("display fan",))],
                                Credential("operator", "private"), {"bb_command_timeout": 1, "retries": 0})
        self.assertFalse(result.results["fan"].ok)
        self.assertIn("Fan 1: partial", result.results["fan"].output)
        self.assertEqual(channel.sent, ["display version\ndisplay fan\n"])

    def test_prompt_and_quiet_completion_remain_valid(self):
        for initial, timeout in (("display version\nComware 7\n<BB>", 1),
                                 ("display version\nComware 7", 10)):
            with self.subTest(initial=initial):
                result = run_spec(NetmikoSession(Channel(initial), timing=True), SPEC, {"command_timeout": timeout})
                self.assertTrue(result.ok, result.error)

    def test_pagination_without_final_output_is_incomplete(self):
        channel = Channel("display version\nComware partial\n---- More ----")
        result = run_spec(NetmikoSession(channel, timing=True), SPEC, {"command_timeout": 1})
        self.assertFalse(result.ok)
        self.assertIn(" ", channel.sent)

    def test_pagination_quiet_does_not_claim_completion(self):
        channel = Channel("display version\nComware partial\n---- More ----")
        result = run_spec(NetmikoSession(channel, timing=True), SPEC, {"command_timeout": 10})
        self.assertFalse(result.ok)
        self.assertIn("Comware partial", result.output)

    def test_batch_pagination_quiet_is_not_complete(self):
        channel = Channel(chunks=["display version\nComware partial\n<BB>display fan\n---- More ----"])
        session = NetmikoSession(channel)
        with self.assertRaises(TimeoutError):
            session.run_batch(["display version", "display fan"], 20)

    def test_timeout_does_not_send_another_command_into_partial_response(self):
        channel = Channel("display version\nComware partial")
        session = NetmikoSession(channel, timing=True)
        class Driver:
            def open(self, *_):
                return session
        result = collect_device(Driver(), DEVICE, [SPEC, CommandSpec("fan", "fan", ("display fan",))],
                                Credential("operator", "private"),
                                {"bb_command_timeout": 1, "retries": 0, "batch": False})
        self.assertFalse(result.results["version"].ok)
        self.assertFalse(result.results["fan"].ok)
        self.assertEqual(channel.commands, ["display version"])

    def test_native_timing_timeout_keeps_evidence_and_blocks_next_spec(self):
        class NativeTimeoutChannel(Channel):
            def send_command_timing(self, **kwargs):
                command = kwargs["command_string"]
                self.commands.append(command)
                if command == "display version":
                    self.read_channel()
                    raise ReadTimeout("absolute timer expired")
                return "display fan\nFan normal\n<BB>"
        channel = NativeTimeoutChannel(chunks=["display version\nComware partial"])
        session = NetmikoSession(channel, timing=True)
        class Driver:
            def open(self, *_):
                return session
        result = collect_device(Driver(), DEVICE, [SPEC, CommandSpec("fan", "fan", ("display fan",))],
                                Credential("operator", "private"), {"retries": 0, "batch": False})
        self.assertFalse(result.results["fan"].ok)
        self.assertTrue(session._incomplete)
        self.assertEqual(channel.commands, ["display version"])
        self.assertIn("Comware partial", result.results["version"].output)

    def test_native_prompt_timeout_never_resends_unresolved_command(self):
        class NativeTimeoutChannel(Channel):
            def send_command(self, command, **_):
                self.commands.append(command)
                self.read_channel()
                raise ReadTimeout("pattern not detected")
            def send_command_timing(self, **kwargs):
                self.commands.append(kwargs["command_string"])
                return "display version\nComware partial\n-- More --"
        channel = NativeTimeoutChannel(chunks=["display version\nComware partial"])
        # Unlike the timing path, send_command has no initial drain read.
        channel.reads = 1
        session = NetmikoSession(channel)
        result = run_spec(session, SPEC, {"command_timeout": 1})
        self.assertFalse(result.ok)
        self.assertTrue(session._incomplete)
        self.assertEqual(channel.commands, ["display version"])
        self.assertIn("Comware partial", result.output)

    def test_timing_read_eof_keeps_already_returned_partial_output(self):
        class EOFChannel(Channel):
            def read_channel(self):
                self.reads += 1
                if self.reads > 1:
                    raise EOFError("channel closed")
                return ""
        session = NetmikoSession(EOFChannel("display version\nComware partial"), timing=True)
        result = run_spec(session, SPEC, {"command_timeout": 10})
        self.assertFalse(result.ok)
        self.assertTrue(session._incomplete)
        self.assertIn("Comware partial", result.output)

    def test_native_batch_read_timeout_keeps_split_partial_evidence(self):
        class ReadTimeoutChannel(Channel):
            def read_channel(self):
                if self.reads >= 2:
                    raise ReadTimeout("read expired")
                return super().read_channel()
        channel = ReadTimeoutChannel(chunks=["display version\nComware 7\n<BB>display fan\nFan partial"])
        session = NetmikoSession(channel)
        with self.assertRaises(Exception) as caught:
            session.run_batch(["display version", "display fan"], 10)
        self.assertIsInstance(caught.exception, TimeoutError)
        self.assertTrue(session._incomplete)
        self.assertIn("Fan partial", caught.exception.output)
        self.assertIn("Fan partial", caught.exception.outputs["display fan"])

    def test_failed_batch_dispatch_never_retries_unknown_send_completion(self):
        class WriteTimeoutChannel(Channel):
            def write_channel(self, command):
                self.sent.append(command)
                raise TimeoutError("partially sent")
            def send_command(self, command, **_):
                self.commands.append(command)
                return "late output"
        channel = WriteTimeoutChannel()
        session = NetmikoSession(channel)
        class Driver:
            def open(self, *_):
                return session
        result = collect_device(Driver(), DEVICE, [SPEC, CommandSpec("fan", "fan", ("display fan",))],
                                Credential("operator", "private"), {"retries": 0})
        self.assertFalse(result.results["version"].ok)
        self.assertFalse(result.results["fan"].ok)
        self.assertTrue(session._incomplete)
        self.assertEqual(channel.commands, [])
        self.assertEqual(channel.sent, ["display version\ndisplay fan\n"])

    def test_failed_batch_pager_write_retains_partial_and_invalidates(self):
        class PagerTimeoutChannel(Channel):
            def write_channel(self, command):
                self.sent.append(command)
                if command == " ":
                    raise OSError("pager socket closed")
        channel = PagerTimeoutChannel(chunks=["display version\nComware 7\n<BB>display fan\nFan partial\n-- More --"])
        session = NetmikoSession(channel)
        with self.assertRaises(Exception) as caught:
            session.run_batch(["display version", "display fan"], 10)
        self.assertIsInstance(caught.exception, TimeoutError)
        self.assertTrue(session._incomplete)
        self.assertIn("Fan partial", caught.exception.output)

    def test_failed_timing_pager_write_retains_partial_and_invalidates(self):
        class PagerEOFChannel(Channel):
            def write_channel(self, command):
                self.sent.append(command)
                raise EOFError("pager channel closed")
        session = NetmikoSession(PagerEOFChannel("display version\nComware partial\n-- More --"), timing=True)
        result = run_spec(session, SPEC, {"command_timeout": 10})
        self.assertFalse(result.ok)
        self.assertTrue(session._incomplete)
        self.assertIn("Comware partial", result.output)

    def test_native_send_write_failure_is_incomplete_even_without_read_exception_type(self):
        class NativeWriteChannel(Channel):
            def send_command(self, command, **_):
                self.write_channel(command + "\n")
            def write_channel(self, command):
                self.sent.append(command)
                raise RuntimeError("unknown partial send")
        channel = NativeWriteChannel()
        session = NetmikoSession(channel)
        result = run_spec(session, SPEC, {})
        self.assertFalse(result.ok)
        self.assertTrue(session._incomplete)
        self.assertEqual(channel.sent, ["display version\n"])


class ResourceCleanup(unittest.TestCase):
    def _diagnose_cleanup(self, failing_close="", close_error=EOFError, operation_error=""):
        resources = []

        class Resource:
            def __init__(self, name):
                self.name, self.closed = name, False
                resources.append(self)
            def close(self):
                self.closed = True
                if self.name == failing_close:
                    raise close_error("already closed")

        class Channel(Resource):
            def get_pty(self, **_):
                pass
            def invoke_shell(self):
                pass

        class Transport(Resource):
            def __init__(self, _):
                super().__init__("transport")
            def start_client(self, **_):
                if operation_error == "negotiation":
                    raise EOFError("negotiation EOF")
            def auth_none(self, _):
                pass
            def auth_password(self, *_, **__):
                if operation_error == "authentication":
                    raise EOFError("authentication EOF")
            def is_authenticated(self):
                return True
            def open_session(self, **_):
                return Channel("channel")

        class Session(Resource):
            def run(self, *_):
                if operation_error == "command":
                    raise EOFError("command EOF")
                return "Comware version 7"

        algorithms = {key: ["test"] for key in ("kex", "hostkey", "enc_c2s", "mac_c2s")}
        with patch("nc.diagnose.socket.create_connection", side_effect=lambda *_a, **_k: Resource("socket")), \
             patch("nc.diagnose.read_server_kexinit", return_value=("SSH-2.0-test", [], algorithms)), \
             patch("nc.diagnose.client_algorithms", return_value=algorithms), \
             patch("paramiko.Transport", Transport), \
             patch("nc.diagnose._read", return_value="Welcome\n<BB>"), \
             patch("nc.diagnose.NetmikoDriver.open", side_effect=lambda *_: Session("session")):
            result = diagnose(DEVICE, Credential("operator", "private"), {})
        return result, resources

    def test_cleanup_eof_or_socket_error_cannot_undo_successful_diagnostic_observations(self):
        for name in ("channel", "transport", "socket", "session"):
            for error in (EOFError, OSError):
                with self.subTest(resource=name, error=error.__name__):
                    result, resources = self._diagnose_cleanup(name, error)
                    self.assertTrue(result["ok"], result)
                    steps = {step["name"]: step for step in result["steps"]}
                    self.assertTrue(steps["로그인 직후 화면"]["ok"])
                    self.assertTrue(steps["프로그램 접속·명령"]["ok"])
                    self.assertTrue(all(resource.closed for resource in resources))

    def test_cleanup_does_not_hide_negotiation_authentication_or_command_eof(self):
        for operation in ("negotiation", "authentication", "command"):
            with self.subTest(operation=operation):
                result, resources = self._diagnose_cleanup("transport", EOFError, operation)
                self.assertFalse(result["ok"], result)
                failure = next(step for step in result["steps"] if step["ok"] is False)
                self.assertIn(operation + " EOF", failure["detail"])
                self.assertTrue(all(resource.closed for resource in resources))

    def test_cleanup_unexpected_programming_error_remains_visible(self):
        result, resources = self._diagnose_cleanup("transport", RuntimeError)
        self.assertFalse(result["ok"], result)
        failure = next(step for step in result["steps"] if step["ok"] is False)
        self.assertIn("RuntimeError", failure["detail"])
        self.assertTrue(all(resource.closed for resource in resources))

    def test_kex_cleanup_eof_preserves_received_algorithms(self):
        class ClosingSocket(FakeSocket):
            def close(self):
                super().close()
                raise EOFError("already closed")
        payload = b"\x14" + b"\x00" * 16 + (4).to_bytes(4, "big") + b"test"
        payload += (0).to_bytes(4, "big") * 5
        packet = (len(payload) + 5).to_bytes(4, "big") + b"\x04" + payload + b"\x00" * 4
        sock = ClosingSocket([b"SSH-2.0-test\r\n" + packet])
        with patch("nc.diagnose.socket.create_connection", return_value=sock):
            try:
                result = read_server_kexinit("fake", 22, 1)
            except EOFError as exc:
                self.fail(f"cleanup replaced successful KEX observations: {exc}")
        self.assertEqual(result[2]["kex"], ["test"])
        self.assertTrue(sock.closed)

    def test_kex_cleanup_error_preserves_real_header_eof(self):
        class ClosingSocket(FakeSocket):
            def close(self):
                super().close()
                raise OSError("cleanup socket failure")
        sock = ClosingSocket([b"SSH-2.0-test\r\n", b""])
        with patch("nc.diagnose.socket.create_connection", return_value=sock):
            with self.assertRaises(Exception) as caught:
                read_server_kexinit("fake", 22, 1)
        self.assertIsInstance(caught.exception, ConnectionError)
        self.assertIn("KEXINIT", str(caught.exception))
        self.assertTrue(sock.closed)

    def test_kex_header_eof_is_reported_without_repeated_reads(self):
        sock = FakeSocket([b"SSH-2.0-test\r\n", b""])
        with patch("nc.diagnose.socket.create_connection", return_value=sock):
            with self.assertRaises(Exception) as caught:
                read_server_kexinit("fake", 22, 1)
            self.assertIsInstance(caught.exception, ConnectionError)
        self.assertTrue(sock.closed)
        self.assertEqual(sock.reads, 2)

    def test_probe_closes_socket_if_transport_constructor_fails(self):
        sock = FakeSocket()
        with patch("nc.collector.socket.create_connection", return_value=sock), \
             patch("paramiko.Transport", side_effect=ValueError("invalid transport")):
            probe_connection("fake", 22, "ssh", 1)
        self.assertTrue(sock.closed)

    def test_diagnose_closes_transport_on_negotiation_failure(self):
        sock = FakeSocket()
        transports = []
        class Transport:
            def __init__(self, _):
                self.closed = False
                transports.append(self)
            def start_client(self, **_):
                raise ValueError("negotiation failure")
            def close(self):
                self.closed = True
        with patch("nc.diagnose.socket.create_connection", return_value=sock), \
             patch("nc.diagnose.read_server_kexinit", side_effect=ValueError("probe failed")), \
             patch("paramiko.Transport", Transport), \
             patch("nc.diagnose.NetmikoDriver.open", side_effect=ConnectFailure("connection", "failed")):
            result = diagnose(DEVICE, Credential("operator", "private"), {})
        self.assertFalse(result["ok"])
        self.assertTrue(transports[0].closed)
        self.assertTrue(sock.closed)


class CapturedCredential(unittest.TestCase):
    def tearDown(self):
        redact.set_account(None, None)

    def test_collection_masks_captured_account_after_global_replacement(self):
        cred = Credential("original-operator", "original-password", "original-enable")
        class Session:
            def run(self, *_):
                redact.set_account("replacement-operator", "replacement-password")
                return f"{cred.username} {cred.password} {cred.secret}"
            def close(self):
                pass
        class Driver:
            def open(self, *_):
                return Session()
        result = collect_device(Driver(), DEVICE, [SPEC], cred, {"retries": 0})
        self.assertTrue(result.results["version"].ok)
        for value in (cred.username, cred.password, cred.secret):
            self.assertNotIn(value, str(result.to_dict()))

    def test_connection_error_masks_captured_account_after_global_clear(self):
        cred = Credential("original-operator", "original-password")
        class Driver:
            def open(self, *_):
                redact.set_account(None, None)
                raise ConnectFailure("auth", f"rejected {cred.username} {cred.password}")
        result = collect_device(Driver(), DEVICE, [SPEC], cred, {"retries": 0})
        self.assertFalse(result.connected)
        self.assertNotIn(cred.username, result.error)
        self.assertNotIn(cred.password, result.error)

    def test_skipped_command_masks_captured_credential(self):
        cred = Credential("original-operator", "original-password")
        class Session:
            def close(self):
                pass
        class Driver:
            def open(self, *_):
                redact.set_account(None, None)
                return Session()
        spec = CommandSpec("extra1", cred.password, (f"show user {cred.username}",))
        result = collect_device(Driver(), DEVICE, [spec], cred, {"retries": 0}, deadline=1)
        self.assertNotIn(cred.username, str(result.to_dict()))
        self.assertNotIn(cred.password, str(result.to_dict()))
