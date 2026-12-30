"""Process-local exception credentials for an approved Netcheck device.

The caller owns the local session/operation lease, checks current configuration
and observations under its normal locking, and supplies a bounded verification
function that attempts the selected login once and closes its transport.
This module does not connect, persist credentials, or authorize an HTTP action.
"""
from dataclasses import dataclass, field
from threading import RLock
from secrets import token_hex

from .credentials import Credential
from .device_account_scope import CommonRefusalReview, SessionReentryReview, _target


@dataclass(frozen=True, slots=True, repr=False)
class _Entry:
    target: tuple = field(repr=False)
    account: Credential = field(repr=False)
    registration: str | None = field(repr=False)
    generation: str = field(default_factory=lambda:token_hex(16),repr=False)


def _checked_credential(candidate):
    if not isinstance(candidate, Credential):
        return None
    username, password = candidate.username, candidate.password
    if (not isinstance(username,str) or not username.strip() or len(username)>256
            or not isinstance(password,str) or not password or len(password)>4096
            or any(ord(c) < 32 or ord(c) == 127 for c in username+password)):
        return None
    return Credential(username,password,"")


class SessionExceptions:
    def __init__(self):
        self._lock = RLock()
        self._active = False
        self._entries = {}

    def resolve(self, device, registration=None):
        """Return a defensive copy when bound; no fallback on mismatch."""
        mode, account, _ = self.bound_snapshot(device, registration)
        return mode, account

    def bound_snapshot(self, device, registration=None):
        """Exact account and non-secret generation from the same locked entry."""
        if not isinstance(device,dict) or not isinstance(device.get("id"),str):
            return "blocked",None,None
        with self._lock:
            entry = self._entries.get(device["id"])
            if entry is None:
                return "shared",None,None
            if entry.target != _target(device) or entry.registration != registration:
                return "blocked",None,None
            account = entry.account
            return "exception",Credential(account.username,account.password,""),entry.generation

    def forget_returned(self, device, registration):
        """Drop only the same previously attached process-local account."""
        target = _target(device)
        if target is None:
            return
        with self._lock:
            entry = self._entries.get(target[0])
            if entry is not None and entry.target == target and entry.registration == registration:
                self._entries.pop(target[0],None)

    def verify_and_apply(self, review, device, candidate, *, verify, authorized, current, persist=None, registration=None, keep_session=True):
        account = _checked_credential(candidate)
        if account is None:
            return "invalid"
        if not isinstance(review,(CommonRefusalReview, SessionReentryReview)) or review.target != _target(device):
            return "stale"

        def guard():
            if authorized() is not True:
                return False
            registered, versions = current()
            return review.matches(registered,**versions)

        with self._lock:
            if self._active:
                return "busy"
            self._active = True
        try:
            if not guard():
                return "stale"
            reply = verify(dict(device),Credential(account.username,account.password,""))
            if reply != "success":
                return reply if reply in ("rejected","timeout","trust_required","unverified","cancelled") else "unverified"
            if not guard():
                return "stale"
            # The engine may hold config and storage locks while resolving.
            # Never call persistence while holding the local session lock.
            # _active already excludes any other pending apply operation.
            if persist is not None:
                write = persist()
                if write != "saved":
                    return write if write in ("stale", "storage_unavailable", "cleanup_failed") else "storage_failed"
            elif not keep_session:
                return "storage_failed"
            with self._lock:
                if keep_session:
                    self._entries[review.target[0]] = _Entry(review.target, account, registration)
                else:
                    self._entries.pop(review.target[0], None)
            return "applied"
        finally:
            with self._lock:
                self._active = False
