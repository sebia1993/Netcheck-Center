"""Ephemeral review for one model command, with no transport or persistence."""
from dataclasses import dataclass, replace
from hmac import compare_digest
import re
from secrets import token_hex
from threading import Lock
from time import monotonic

from .model_command_policy import ModelKey, VerifiedModel, checked_model_command


def _scope(tested, peers, item, command, config_revision, account_revision):
    if (type(tested) is not VerifiedModel or type(peers) not in (tuple,list)
            or not 1 <= len(peers) <= 2048
            or any(type(v) is not int or v < 0 for v in (config_revision,account_revision))):
        raise ValueError("장비와 계정을 다시 확인하세요.")
    normalized = checked_model_command(tested.key,item,command)
    rows = {}
    for peer in peers:
        if (type(peer) is not VerifiedModel or type(peer.key) is not ModelKey or peer.key != tested.key
                or type(peer.device_id) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",peer.device_id)
                or type(peer.registration) is not str or not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{64}",peer.registration)
                or type(peer.firmware) is not str
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+() _-]{0,79}",peer.firmware)
                or peer.device_id in rows):
            raise ValueError("같은 모델의 확인된 장비만 적용할 수 있습니다.")
        rows[peer.device_id] = peer
    if rows.get(tested.device_id) != tested:
        raise ValueError("선택한 시험 장비를 다시 확인하세요.")
    return tested,tuple(rows[k] for k in sorted(rows)),item,normalized,config_revision,account_revision


@dataclass(frozen=True, slots=True, repr=False)
class _Pending:
    owner: str
    token: str
    binding: tuple
    expires: float
    passed: bool = False
    started: bool = False


class ModelCommandReview:
    """Single concurrent preview. Callers still authenticate and lock saves.

    Only a successful execution *and* complete shared-parser result can pass
    parsed=True, based on independent caller validation rather than UI input.
    """
    def __init__(self, *, clock=monotonic, ttl=120):
        if type(ttl) is not int or not 1 <= ttl <= 300:
            raise ValueError("invalid model command review lifespan")
        self._clock,self._ttl = clock,ttl
        self._lock,self._pending = Lock(),None

    def _active(self):
        if self._pending and self._clock() >= self._pending.expires:
            self._pending = None
        return self._pending

    def _match(self, token, owner):
        pending = self._active()
        if (pending and type(owner) is str and pending.owner == owner
                and type(token) is str and re.fullmatch(r"[a-f0-9]{48}",token)
                and compare_digest(pending.token,token)):
            return pending
        return None

    def begin(self, tested, peers, item, command, *, owner, config_revision, account_revision):
        if type(owner) is not str or not 1 <= len(owner) <= 256:
            raise ValueError("로컬 설정 화면에서 다시 시작하세요.")
        binding = _scope(tested,peers,item,command,config_revision,account_revision)
        with self._lock:
            if self._active() is not None:
                raise ValueError("기존 명령 시험을 마친 뒤 다시 시도하세요.")
            token = token_hex(24)
            self._pending = _Pending(owner,token,binding,self._clock()+self._ttl)
            return token

    def start_trial(self, token, tested, peers, item, command, *, owner,
                    config_revision, account_revision):
        """Reserve at most one exact, previously presented adapter invocation."""
        with self._lock:
            pending = self._match(token,owner)
            if not pending or pending.started or pending.passed:
                return None
            try:
                current = _scope(tested,peers,item,command,config_revision,account_revision)
            except ValueError:
                return None
            if current != pending.binding:
                return None
            self._pending = replace(pending,started=True)
            return current[3]

    def complete(self, token, tested, peers, item, command, *, parsed, owner,
                 config_revision, account_revision):
        with self._lock:
            pending = self._match(token,owner)
            if not pending or pending.passed:
                return False
            self._pending = None
            if parsed is not True:
                return False
            try:
                current = _scope(tested,peers,item,command,config_revision,account_revision)
            except ValueError:
                return False
            if current != pending.binding:
                return False
            self._pending = replace(pending,passed=True)
            return True

    def claim(self, token, tested, peers, item, command, *, owner, config_revision, account_revision):
        with self._lock:
            pending = self._match(token,owner)
            if not pending:
                return None
            self._pending = None
            if not pending.passed:
                return None
            try:
                current = _scope(tested,peers,item,command,config_revision,account_revision)
            except ValueError:
                return None
            return current[3] if current == pending.binding else None

    def cancel(self, token, *, owner):
        with self._lock:
            if not self._match(token,owner):
                return False
            self._pending = None
            return True


class ModelRestoreReview(ModelCommandReview):
    """Separate single-use receipt for reverting an existing approved override.

    No command or trial is performed; the binding is minted by the trusted
    engine from the existing override, exact selector and config/account
    revisions. This receipt can never authorize a command trial/application.
    """
    def begin_restore(self, binding, *, owner):
        if type(owner) is not str or not 1<=len(owner)<=256:
            return None
        with self._lock:
            if self._active() is not None:
                return None
            token=token_hex(24)
            self._pending=_Pending(owner,token,binding,self._clock()+self._ttl)
            return token

    def claim_restore(self, token,binding,*,owner):
        with self._lock:
            pending=self._match(token,owner)
            if not pending or pending.binding!=binding:
                return False
            self._pending=None
            return True
