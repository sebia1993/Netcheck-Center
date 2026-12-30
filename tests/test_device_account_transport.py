"""No real account or network is used for the auth-only transport contract."""
from types import SimpleNamespace
from unittest.mock import Mock
import unittest

from nc.credentials import Credential
from nc.device_account_transport import verify_ssh_account


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.key = object()
        self.target = {"host": "192.0.2.12", "port": 2200, "protocol": "ssh"}
        self.account = Credential("fixture", "synthetic-only")
        self.wire = Mock()
        self.transport = Mock()
        self.transport.get_remote_server_key.return_value = self.key
        self.transport.is_authenticated.return_value = True
        self.transport.is_active.return_value = False
        self.connect = Mock(return_value=self.wire)
        self.build = Mock(return_value=self.transport)
        self.check = Mock(return_value=True)

    def verify(self):
        return verify_ssh_account(self.target, self.account, {"connect_timeout": 9},
                                  connect=self.connect, transport_factory=self.build,
                                  check_host_key=self.check)

    def test_one_password_attempt_without_shell_or_fallback_and_confirmed_close(self):
        self.assertEqual(self.verify(), "success")
        self.connect.assert_called_once()
        self.check.assert_called_once_with("[192.0.2.12]:2200", self.key)
        self.transport.auth_password.assert_called_once_with("fixture", "synthetic-only", fallback=False)
        self.transport.open_session.assert_not_called()
        self.transport.close.assert_called_once()
        self.wire.close.assert_called_once()

    def test_key_unavailable_or_wrong_blocks_before_password(self):
        self.check.return_value = False
        self.assertEqual(self.verify(), "trust_required")
        self.transport.auth_password.assert_not_called()
        self.wire.close.assert_called_once()

    def test_auth_refusal_timeout_and_unconfirmed_close_are_distinct(self):
        from paramiko import AuthenticationException
        self.transport.auth_password.side_effect = AuthenticationException("refused")
        self.assertEqual(self.verify(), "rejected")
        self.transport.auth_password.side_effect = TimeoutError()
        self.assertEqual(self.verify(), "timeout")
        self.transport.auth_password.side_effect = None
        self.transport.close.side_effect = OSError("unconfirmed")
        self.assertEqual(self.verify(), "unverified")
        self.assertEqual(self.wire.close.call_count, 3)

    def test_non_ssh_or_unapproved_address_does_not_open_transport(self):
        self.target["protocol"] = "telnet"
        self.assertEqual(self.verify(), "unverified")
        self.target = {"host":"not-a-validated-ip", "port":22, "protocol":"ssh"}
        self.assertEqual(self.verify(), "unverified")
        self.connect.assert_not_called()


class LoopbackTransportTest(unittest.TestCase):
    def test_real_paramiko_one_login_and_close_without_any_channel(self):
        import socket
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from threading import Thread
        from unittest.mock import patch
        import paramiko

        requests = []
        class Server(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                requests.append(("password", username, password == "synthetic-only"))
                return paramiko.AUTH_SUCCESSFUL
            def check_channel_request(self, kind, chanid):
                requests.append(("channel", kind))
                return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        key = paramiko.RSAKey.generate(2048)
        errors = []
        with TemporaryDirectory() as tmp, socket.socket(socket.AF_INET) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            port = listener.getsockname()[1]
            ssh = Path(tmp) / ".ssh"
            ssh.mkdir()
            (ssh / "known_hosts").write_text(
                f"[127.0.0.1]:{port} {key.get_name()} {key.get_base64()}\n", encoding="ascii")

            def serve():
                try:
                    with listener.accept()[0] as sock, paramiko.Transport(sock) as channel:
                        channel.add_server_key(key)
                        channel.start_server(server=Server())
                        channel.accept(timeout=3)
                except (OSError, paramiko.SSHException) as exc:
                    errors.append(type(exc).__name__)

            worker = Thread(target=serve, daemon=True)
            worker.start()
            with patch("nc.device_account_transport.Path.home", return_value=Path(tmp)):
                outcome = verify_ssh_account(
                    {"host":"127.0.0.1", "port":port, "protocol":"ssh"},
                    Credential("fixture", "synthetic-only"), {"connect_timeout":4})
            worker.join(6)
            self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(outcome, "success")
        self.assertEqual(requests, [("password", "fixture", True)])
