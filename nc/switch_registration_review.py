"""Single-target, non-persisting B registration review. No device or file I/O."""

from dataclasses import dataclass, field, replace
from ipaddress import ip_address
import re
from secrets import compare_digest, token_hex
from threading import Lock
from time import monotonic

from .switch_identity import SwitchIdentity


@dataclass(frozen=True, slots=True, repr=False)
class SwitchEndpoint:
    host: str
    port: int


def _literal(value):
    if type(value) is not str or len(value)>64 or "%" in value:
        raise ValueError("관리 IP 한 개를 입력하세요.")
    address = ip_address(value.strip())
    return getattr(address,"ipv4_mapped",None) or address


def checked_switch_endpoint(host, port, devices):
    """Reject URL/hostnames, duplicate IPs and ambiguous input before a lookup.

    A user-picked explicit port or default 22 is the only result; no I/O,
    alternate addresses, discovery, or protocol selection is provided here.
    """
    try:
        address = _literal(host)
    except ValueError:
        raise ValueError("관리 IP 한 개를 입력하세요.") from None
    if (address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local
            or str(address)=="255.255.255.255"):
        raise ValueError("스위치 관리 IP를 다시 확인하세요.")
    if port is None or port=="":
        port = 22
    elif type(port) is str and re.fullmatch(r"[0-9]{1,5}",port,re.ASCII):
        port = int(port)
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError("SSH 포트(1~65535)를 확인하세요.")
    if not isinstance(devices,(tuple,list)) or any(not isinstance(row,dict) for row in devices):
        raise ValueError("장비 목록을 다시 확인하세요.")
    for row in devices:
        try:
            known = _literal(row.get("host"))
        except ValueError:
            # Existing manually configured hostnames remain supported.
            continue
        if known == address:
            raise ValueError("이미 등록된 관리 IP입니다. 기존 장비에서 정보를 수정하세요.")
    return SwitchEndpoint(str(address),port)


@dataclass(frozen=True, slots=True, repr=False)
class _PendingSwitch:
    owner: str
    endpoint: SwitchEndpoint
    config_revision: int
    account_revision: int
    token: str = field(repr=False)
    expires: float
    observed: SwitchIdentity | None = None
    retry_offered: bool = False
    alternate: bool = False

    def matches(self, endpoint, config_revision, account_revision):
        return (self.endpoint == endpoint and type(config_revision) is int and type(account_revision) is int
                and config_revision == self.config_revision and account_revision == self.account_revision)


class SwitchRegistrationReview:
    """One expiring receipt, invalidation and completion serialized in one lock.

    The server must still authorize the local owner, authenticate the one target,
    and commit against current revisions immediately before a persistent write.
    """
    def __init__(self, *, clock=monotonic, ttl=120):
        if type(ttl) is not int or not 1<=ttl<=300:
            raise ValueError("invalid switch review lifetime")
        self._ttl = ttl
        self._clock = clock
        self._lock = Lock()
        self._active = None

    def _current(self):
        if self._active is not None and self._clock() >= self._active.expires:
            self._active = None
        return self._active

    def begin(self, endpoint, *, owner, config_revision, account_revision):
        if (type(owner) is not str or not 1<=len(owner)<=256
                or type(endpoint) is not SwitchEndpoint
                or checked_switch_endpoint(endpoint.host,endpoint.port,[]) != endpoint
                or any(type(v) is not int or v<0 for v in (config_revision,account_revision))):
            raise ValueError("invalid switch preview target")
        with self._lock:
            current = self._current()
            if current and current.owner != owner:
                raise ValueError("다른 설정 창에서 연결 확인을 진행 중입니다.")
            token = token_hex(24)
            self._active = _PendingSwitch(owner,endpoint,config_revision,account_revision,token,self._clock()+self._ttl)
        return token

    def _matching(self, token, owner):
        current = self._current()
        if (current and current.owner == owner and type(token) is str
                and re.fullmatch(r"[a-f0-9]{48}",token) and compare_digest(current.token,token)):
            return current
        return None

    def complete(self, token, endpoint, observation, *, owner, config_revision, account_revision):
        with self._lock:
            current = self._matching(token,owner)
            if not current or current.observed is not None:
                return False
            if (not current.matches(endpoint,config_revision,account_revision)
                    or type(observation) is not SwitchIdentity
                    or (observation.role,observation.platform) not in (("BB","comware"),("BB","aos-s"),("WLC","aos8"),("MM","aos8"))
                    or observation.status not in ("verified","partial")
                    or not (observation.hostname or observation.model_name)):
                self._active = None
                return False
            self._active = replace(current,observed=observation)
            return True

    def offer_retry(self, token, endpoint, *, owner, config_revision, account_revision):
        with self._lock:
            current=self._matching(token,owner)
            if (not current or current.alternate or current.observed is not None
                    or not current.matches(endpoint,config_revision,account_revision)):
                return False
            self._active=replace(current,retry_offered=True)
            return True

    def retry(self, token, endpoint, *, owner, config_revision, account_revision):
        with self._lock:
            current=self._matching(token,owner)
            if (not current or not current.retry_offered or current.alternate
                    or not current.matches(endpoint,config_revision,account_revision)):
                return None
            new=token_hex(24)
            self._active=replace(current,token=new,retry_offered=False,alternate=True)
            return new

    def claim(self, token, endpoint, *, owner, config_revision, account_revision, with_source=False):
        with self._lock:
            current = self._matching(token,owner)
            if not current:
                return None
            self._active = None
            if not current.matches(endpoint,config_revision,account_revision) or current.observed is None:
                return None
            return (current.observed,current.alternate) if with_source else current.observed

    def cancel(self, owner, *, token=None):
        with self._lock:
            current = self._current() if token is None else self._matching(token,owner)
            if not current or current.owner != owner:
                return False
            self._active = None
            return True
