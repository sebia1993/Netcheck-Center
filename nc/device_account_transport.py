"""Single password verification for an already scoped Netcheck SSH device."""
from ipaddress import ip_address
from pathlib import Path
import socket
from time import monotonic


def _known_key(name, key):
    from paramiko import HostKeys
    from paramiko.hostkeys import InvalidHostKey

    try:
        return HostKeys(str(Path.home() / ".ssh" / "known_hosts")).check(name, key)
    except (OSError, UnicodeError, InvalidHostKey):
        return False


def verify_ssh_account(device, account, ssh, *,
                       connect=socket.create_connection, transport_factory=None,
                       check_host_key=_known_key, clock=monotonic):
    """No shell, retries, alternate methods, trust-on-first-use, or extra probes.

    The caller enforces the operator and current registered endpoint. This
    adapter only supports existing trusted SSH host keys. It cannot authorize
    a connection or approve a replacement host key by itself.
    """
    from paramiko import AuthenticationException, BadAuthenticationType, SSHException, Transport

    try:
        host, port = device["host"], device["port"]
        address = ip_address(host)
        timeout = ssh["connect_timeout"]
        if (device.get("protocol") != "ssh" or not isinstance(host, str) or "%" in host
                or str(address) != host or address.is_unspecified or address.is_multicast
                or type(port) is not int or not 1 <= port <= 65535
                or type(timeout) not in (int, float) or not 0 < timeout <= 15):
            return "unverified"
    except (KeyError, TypeError, ValueError):
        return "unverified"
    deadline = clock() + timeout

    def remaining():
        value = deadline - clock()
        if not value > 0:
            raise TimeoutError()
        return value

    wire = transport = None
    outcome = "unverified"
    try:
        wire = connect((host, port), timeout=remaining())
        transport = (transport_factory or Transport)(wire)
        transport.start_client(timeout=remaining())
        key = transport.get_remote_server_key()
        name = host if port == 22 else f"[{host}]:{port}"
        if check_host_key(name, key) is not True:
            outcome = "trust_required"
        else:
            transport.auth_timeout = remaining()
            transport.auth_password(account.username, account.password, fallback=False)
            if transport.is_authenticated():
                remaining()
                outcome = "success"
    except TimeoutError:
        outcome = "timeout"
    except BadAuthenticationType:
        outcome = "unverified"
    except AuthenticationException as exc:
        # Paramiko also reports an incomplete exchange as an auth exception.
        if str(exc) == "Authentication timeout.":
            outcome = "timeout"
        elif str(exc) == "Authentication failed: transport shut down or saw EOF":
            outcome = "unverified"
        else:
            outcome = "rejected"
    except (OSError, SSHException, EOFError, ValueError):
        outcome = "unverified"
    finally:
        if transport is not None:
            try:
                transport.close()
                if transport.is_active():
                    outcome = "unverified"
            except (OSError, SSHException, RuntimeError):
                outcome = "unverified"
        if wire is not None:
            try:
                wire.close()
            except (OSError, RuntimeError):
                outcome = "unverified"
    return outcome
