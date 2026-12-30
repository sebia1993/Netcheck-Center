"""Exact driver/OS compatibility and single-use, non-persistent per-device review.

Callers own local authorization, current account epochs, exclusive operation and
atomic config write. Neither a display label nor imported data grants authority.
"""
from dataclasses import dataclass, field, replace
from threading import Lock
from secrets import token_hex, compare_digest
from time import monotonic
import re
from .switch_identity import SwitchIdentity

@dataclass(frozen=True)
class DriverChoice:
    platform: str
    device_type: str
    protocol: str

_ALIASES = {"comware": ("hp_comware",), "aos-s": ("aruba_procurve","hp_procurve","aruba_osswitch"),
            "aos8": ("aruba_os",)}

def resolve_driver(device):
    role, protocol = device.get("role"),device.get("protocol","ssh")
    if role in ("MM","WLC") and device.get("platform","") not in ("","aos8"):
        raise ValueError("컨트롤러 OS 설정을 확인하세요.")
    platform = (device.get("platform","comware") if role=="BB" else "aos8")
    if role not in ("BB","MM","WLC") or platform not in (_ALIASES if role=="BB" else ("aos8",)):
        raise ValueError("OS 또는 장비 역할을 확인하세요.")
    if role=="BB" and platform=="aos8" or protocol not in ("ssh","telnet") or protocol=="telnet" and role!="BB":
        raise ValueError("지원하는 접속 방식과 OS 조합을 확인하세요.")
    allowed=_ALIASES[platform]
    selected=device.get("device_type") or allowed[0]
    if type(selected) is not str:
        raise ValueError("드라이버를 확인하세요.")
    if protocol=="telnet":
        selected=selected if selected.endswith("_telnet") else selected+"_telnet"
        # aruba_osswitch is the SSH alias; the historical ProCurve aliases
        # have the corresponding Telnet implementations.
        valid=tuple(v+"_telnet" for v in allowed if v!="aruba_osswitch")
    else:valid=allowed
    if selected not in valid:
        raise ValueError("저장된 OS와 드라이버가 일치하지 않습니다. 이 장비의 접속 설정을 확인하세요.")
    return DriverChoice(platform,selected,protocol)

_CW_MODELS={"HPE FF 5940","HPE FF 5940-32QSFP+","HPE FF 5940-48SFP+",
            "HPE FF 5945 4-SLOT","HPE FF 5945 48SFP28 8QSFP28"}
def recommended_driver(identity):
    if (type(identity) is not SwitchIdentity or identity.status!="verified"
            or not identity.hostname or not identity.model_name or not identity.version):
        return None
    model=" ".join(identity.model_name.upper().split())
    if identity.role=="BB" and identity.platform=="comware" and model in _CW_MODELS and re.fullmatch(r"7(?:\.\d+)+(?: R[A-Z0-9]+)?",identity.version):
        return "hp_comware"
    if (identity.role=="BB" and identity.platform=="aos-s" and identity.product_code in {"JL074A","JL075A"}
            and model=="ARUBA 3810M "+identity.product_code and re.fullmatch(r"KB\.\d+(?:\.\d+)+",identity.version)):
        return "aruba_procurve"
    if identity.platform=="aos8" and identity.role in ("MM","WLC"):
        from .model_command_policy import bind_verified_model
        proof=bind_verified_model("review","a"*32,role=identity.role,platform="aos8",
                observed_model=identity.model_name,firmware=identity.version,evidence_complete=True)
        if (proof is not None and proof.key.model==identity.product_code
                and re.fullmatch(r"8\.\d+\.\d+\.\d+(?:[-.][A-Za-z0-9]+)?",identity.version)):
            return "aruba_os"
    return None

@dataclass(frozen=True)
class DriverTestResult:
    status: str
    identity: SwitchIdentity | None = None
    steps: tuple = ()
    choice: DriverChoice | None = None
    target: tuple | None = field(default=None, repr=False)

_FIELDS=("id","host","port","protocol","role","slot","enabled","credential")
def review_target(device):
    return tuple(device.get(k) for k in _FIELDS)

def _scope(current,candidate,owner,config_revision,registration,account_epoch):
    if (type(current) is not dict or type(candidate) is not dict
        or type(owner) is not str or not owner or type(config_revision) is not int or config_revision<0
        or type(registration) is not str or not registration
        or type(account_epoch) is not str or not account_epoch
        or current.get("role") not in ("BB","MM","WLC") or current.get("enabled") is not True
        or not current.get("id") or not current.get("host") or current.get("protocol")!="ssh"
        or type(current.get("port")) is not int or not 1<=current["port"]<=65535
        or any(current.get(k)!=candidate.get(k) for k in _FIELDS)):
        return None
    try:choice=resolve_driver(candidate)
    except ValueError:return None
    return (owner,config_revision,registration,account_epoch,tuple(current.get(k) for k in _FIELDS),
            current.get("platform"),current.get("device_type"),choice)

@dataclass(frozen=True,repr=False)
class _Pending:
    token: str = field(repr=False)
    scope: tuple = field(repr=False)
    deadline: float
    expected: SwitchIdentity | None = None
    result: DriverTestResult | None = None

class DriverReview:
    def __init__(self,*,clock=monotonic,ttl=120):
        if type(ttl) is not int or not 1<=ttl<=300:raise ValueError("invalid review lifetime")
        self._lock=Lock();self._clock=clock;self._ttl=ttl;self._pending=None

    def begin(self,current,candidate,*,owner,config_revision,registration,account_epoch,expected=None):
        scope=_scope(current,candidate,owner,config_revision,registration,account_epoch)
        if scope is None or expected is not None and recommended_driver(expected) is None:
            raise ValueError("검증할 장비와 현재 계정 범위를 확인하세요.")
        with self._lock:
            if self._pending and self._pending.deadline>self._clock() and self._pending.scope[0]!=owner:
                raise ValueError("다른 설정 창에서 검증 중입니다.")
            token=token_hex(24)
            self._pending=_Pending(token,scope,self._clock()+self._ttl,expected)
            return token

    def _match(self,token,scope):
        p=self._pending
        return p if (p and p.deadline>self._clock() and scope is not None and p.scope==scope
                     and type(token) is str and compare_digest(p.token,token)) else None

    def complete(self,token,result,current,candidate,*,owner,config_revision,registration,account_epoch):
        scope=_scope(current,candidate,owner,config_revision,registration,account_epoch)
        with self._lock:
            p=self._match(token,scope)
            if p is None or p.result is not None:return False
            choice=scope[-1]
            if (type(result) is not DriverTestResult or result.status!="success"
                or recommended_driver(result.identity)!=_ALIASES[choice.platform][0]
                or result.identity.platform!=choice.platform or result.identity.role!=current["role"]
                or result.choice!=choice or result.target!=scope[-4]
                or dict(result.steps)!={k:"success" for k in ("tcp","ssh","login","initialization","identity")}
                or p.expected is not None and (p.expected.role,p.expected.platform,p.expected.model_name,p.expected.version)!=(result.identity.role,result.identity.platform,result.identity.model_name,result.identity.version)):
                self._pending=None;return False
            self._pending=replace(p,result=result);return True

    def consume(self,token,current,candidate,*,owner,config_revision,registration,account_epoch,with_result=False):
        scope=_scope(current,candidate,owner,config_revision,registration,account_epoch)
        with self._lock:
            p=self._match(token,scope)
            if p is None or p.result is None:
                # A changed scope invalidates the same owner/token, not a foreign owner's review.
                if self._pending and self._pending.scope[0]==owner and self._pending.token==token:self._pending=None
                return None
            self._pending=None
            choice=scope[-1]
            value={"platform":"" if choice.platform=="aos8" else choice.platform,"device_type":choice.device_type}
            return (value,p.result.identity) if with_result is True else value

    def cancel(self,owner):
        with self._lock:
            if self._pending and self._pending.scope[0]==owner:self._pending=None
