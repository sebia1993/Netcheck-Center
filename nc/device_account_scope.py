"""Bind account repair review to a trusted local current-run result.

This module neither logs in nor authorizes an API call. Its caller must enforce
the local owner and exclusive operation, and supply the actual account
provenance from collection (never a request parameter or rendered row alone).
"""
from dataclasses import dataclass, field
from ipaddress import ip_address


_RESULT_TARGET_FIELDS = ("id", "host", "port", "protocol", "role", "platform")


def _target(device):
    if (not isinstance(device, dict) or device.get("enabled") is not True
            or device.get("credential") != "shared"):
        return None
    identifier, host, port, protocol, role, platform, driver = (
        device.get(k) for k in (*_RESULT_TARGET_FIELDS, "device_type"))
    if (not isinstance(identifier, str) or not identifier or len(identifier)>40
            or not isinstance(host, str) or len(host)>45 or "%" in host
            or type(port) is not int or not 1<=port<=65535
            or protocol not in ("ssh", "telnet") or role not in ("BB","MM","WLC")
            or (protocol=="telnet" and role!="BB")
            or not isinstance(platform,str) or not isinstance(driver,str)):
        return None
    try:
        ip_address(host)
    except ValueError:
        return None
    return identifier,host,port,protocol,role,platform,driver


def _versions(run_id, config_revision, account_revision):
    values = (run_id, config_revision, account_revision)
    if any(type(v) is not int or v < 0 for v in values) or run_id == 0:
        return None
    return values


@dataclass(frozen=True, slots=True)
class CommonRefusalReview:
    target: tuple = field(repr=False)
    versions: tuple = field(repr=False)

    def matches(self, device, *, run_id, config_revision, account_revision):
        """Reject stale, replaced or different targets before a new operation."""
        return (self.target == _target(device)
                and self.versions == _versions(run_id, config_revision, account_revision))


@dataclass(frozen=True, slots=True)
class SessionReentryReview:
    """Explicit existing attachment replacement, bound to its exact generation."""
    target: tuple = field(repr=False)
    versions: tuple = field(repr=False)
    attachment: object = field(default=None,repr=False)
    generation: str | None = field(default=None,repr=False)

    def matches(self, device, *, run_id, config_revision, account_revision):
        return (run_id is None and self.target == _target(device)
                and self.versions == (config_revision, account_revision))


def review_common_refusal(device, result, *, run_id, config_revision, account_revision, used_shared):
    """Do not offer exception repair for timeout, no account or a denied command."""
    target = _target(device)
    versions = _versions(run_id, config_revision, account_revision)
    if (used_shared is not True or target is None or versions is None
            or not isinstance(result,dict) or result.get("connected") is not False
            or tuple(result.get(k) for k in _RESULT_TARGET_FIELDS) != target[:len(_RESULT_TARGET_FIELDS)]):
        return None
    checks = result.get("checks")
    if not isinstance(checks,list) or any(not isinstance(c,dict) for c in checks):
        return None
    login = [c for c in checks if c.get("key") == "ssh"]
    if len(login) != 1 or login[0].get("source") != "auth" or login[0].get("level") != "unknown":
        return None
    return CommonRefusalReview(target, versions)
