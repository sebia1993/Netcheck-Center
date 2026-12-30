"""Identity-only reads inside an existing authorized, trusted SSH session.

This adapter does not establish trust or access, connect, authenticate on its
own, discover hosts or execute operator-configured commands. The session's
read method must enforce the byte ceiling before returning decoded text.
"""
import re

from .switch_identity import _DENIED, _PARTIAL, parse_switch_identity
from .switch_registration_review import SwitchEndpoint


_MAX_BYTES = 65536
_PERMISSION = re.compile(r"^[ \t]*%?[ \t]*(?:access denied|permission denied|authorization failed)\b", re.I | re.M)
_COMMANDS = {
    "aos-s": (("aos_memory", "show system memory"), ("aos_system", "show system information")),
    "comware": (("comware_version", "display version"),
                ("comware_name", "display current-configuration | include sysname")),
}


def read_switch_identity(session, endpoint, *, authorized):
    if (type(endpoint) is not SwitchEndpoint or getattr(session, "endpoint", None) != endpoint
            or not callable(authorized) or authorized() is not True):
        return "unverified"
    if getattr(session, "trusted", None) is not True:
        return "trust_required"
    platform = getattr(session, "platform", None)
    if (getattr(session, "authenticated", None) is not True or type(platform) is not str
            or platform not in _COMMANDS):
        return "unverified"
    payloads = {}
    for label, command in _COMMANDS[platform]:
        if (authorized() is not True or session.endpoint != endpoint
                or session.trusted is not True or session.authenticated is not True
                or session.platform != platform):
            return "unverified"
        try:
            output = session.read(command, max_bytes=_MAX_BYTES)
        except PermissionError:
            return "permission_denied"
        except TimeoutError:
            return "timeout"
        except (OSError, EOFError, ValueError):
            return "unverified"
        if type(output) is not str or len(output) > _MAX_BYTES:
            return "unverified"
        try:
            if len(output.encode("utf-8")) > _MAX_BYTES:
                return "unverified"
        except UnicodeEncodeError:
            return "unverified"
        if _DENIED.search(output):
            return "permission_denied" if _PERMISSION.search(output) else "unverified"
        if _PARTIAL.search(output):
            return "unverified"
        payloads[label] = output
    if (authorized() is not True or session.endpoint != endpoint
            or session.trusted is not True or session.authenticated is not True
            or session.platform != platform):
        return "unverified"
    identity = parse_switch_identity(**payloads)
    return identity if identity.platform == platform else "unverified"
