"""Closed, exact read-only model command policy; there is no transport here.

Callers must pass an independently verified physical model key, not a
display label or model inferred from address, role or OS alone.
"""
from dataclasses import dataclass, replace
import re

def model_identity_platform(device):
    """Select the identity parser, never a model or evidence of trust."""
    role, platform = device.get("role"), device.get("platform")
    if role in ("WLC", "MM") and platform in ("", "aos8"):
        return "aos8"
    if role == "BB" and platform in ("comware", "aos-s"):
        return platform
    return None


from .commands import CommandSpec, check_console_command


@dataclass(frozen=True)
class ModelKey:
    role: str
    platform: str
    model: str


_CTRL_READS = {"cpu": ("show cpu","show cpuload"), "memory": ("show memory",)}
_READS = {
    **{ModelKey("WLC","aos8",id_): _CTRL_READS for id_ in ("7240XM","7210","7220")},
    ModelKey("MM","aos8","MM-VA"): _CTRL_READS,
    **{ModelKey("BB","comware",id_): {
        "cpu": ("show cpu summary","display cpu-usage summary","display cpu-usage"),
        "memory": ("show memory summary","display memory summary","display memory"),
    } for id_ in ("5940","5940-32QSFP+","5940-48SFP+","5945-4SLOT","5945-48SFP28-8QSFP28")},
    **{ModelKey("BB","aos-s",id_): {"cpu": ("show cpu",)} for id_ in ("JL074A","JL075A")},
}


# The program's existing per-platform commands and parsers are the source of
# truth. Internal discovery, cluster coordinator, and the exact IFNET filter
# are not customizable by free-form model edits.
def _ordinary_reads(key):
    if type(key) is not ModelKey or key not in _READS:return {}
    from .commands import commands_for
    allowed={"device","power","fan","interface","lagg","ospf","vrrp","log","crc","clock","wlog","port","acl","radius","ap"}
    return {spec.id:spec.commands for spec in commands_for(key.role,platform=key.platform)
            if not spec.cluster and spec.id in allowed}


def editable_model_items(key):
    """Read-only UI choices for independently established physical model keys."""
    from .commands import commands_for
    if type(key) is not ModelKey or key not in _READS:
        return ()
    choices={**_ordinary_reads(key),**_READS[key]}
    return tuple({"item":spec.id,"label":spec.label,"default":spec.commands[0],"examples":list(choices[spec.id])}
                 for spec in commands_for(key.role,platform=key.platform)
                 if not spec.cluster and spec.id in choices)


# Explicit output-only read commands, distinct from built-in metrics.
_EXTRA_READS = {
    ("BB","comware"):("display clock","display lldp neighbor-information","display transceiver interface"),
    ("BB","aos-s"):("show clock","show system information","show lldp info remote-device"),
    ("WLC","aos8"):("show ap database","show ap active","show interface brief"),
    ("MM","aos8"):("show ap database","show interface brief"),
}

def extra_command_item(draft_id,revision,mode):
    if (type(draft_id) is not str or not re.fullmatch(r"[a-f0-9]{32}",draft_id)
            or type(revision) is not int or not 1<=revision<2**31
            or mode not in ("required","once","unused")):
        raise ValueError("invalid extra draft identity")
    return f"extra_{draft_id}_{revision}_{mode}"

def extra_item_parts(item):
    match=re.fullmatch(r"extra_([a-f0-9]{32})_([1-9][0-9]{0,9})_(required|once|unused)",item) if type(item) is str else None
    if not match or int(match[2])>=2**31:return None
    return match[1],int(match[2]),match[3]

def _extra_command(key,item,command):
    if extra_item_parts(item) is None or key not in _READS:
        raise ValueError("지원하지 않는 추가 조회 명령입니다.")
    if command not in _EXTRA_READS.get((key.role,key.platform),()):
        raise ValueError("지원하지 않는 추가 조회 명령입니다.")
    return command


def checked_model_command(key, item, command):
    """Return only a compiled-in audited command for this exact combination."""
    if (type(key) is not ModelKey
            or any(type(v) is not str for v in (key.role,key.platform,key.model))
            or type(item) is not str or type(command) is not str
            or not 1 <= len(command) <= 200 or not command.isascii()
            or check_console_command(command) is not None):
        raise ValueError("지원하지 않는 모델별 조회 명령입니다.")
    normalized = " ".join(command.lower().split())
    if extra_item_parts(item):
        return _extra_command(key,item,normalized)
    choices=(*_READS.get(key,{}).get(item,()),*_ordinary_reads(key).get(item,()))
    # Preserve canonical compiled case for exact built-in filtering text.
    for allowed in choices:
        if normalized==allowed.lower():return allowed
    raise ValueError("지원하지 않는 모델별 조회 명령입니다.")


@dataclass(frozen=True)
class CollectionOverride(CommandSpec):
    # Private runtime-only evidence, never loaded from user configuration.
    model_key: ModelKey | None = None
    authorized: object = None
    thresholds: object = None
    criteria: object = None


def with_model_override(specs, observed_key, approved_key, item, command, *, authorized=None, thresholds=None):
    """Make a one-line replacement without touching default or excluded specs."""
    if ((item is None and command is None) or type(observed_key) is not ModelKey
            or type(approved_key) is not ModelKey or observed_key != approved_key):
        return specs
    command = checked_model_command(approved_key,item,command)
    matches = [s for s in specs if s.id==item]
    if len(matches)!=1 or matches[0].cluster or item in ("version","switches","ifnet"):
        raise ValueError("이 점검 항목은 따로 바꿀 수 없습니다.")
    if authorized is None:
        return tuple(replace(s,commands=(command,)) if s is matches[0] else s for s in specs)
    original=matches[0]
    if not callable(authorized) or type(thresholds) is not dict:
        raise ValueError("unverified collection override")
    selected=CollectionOverride(id=original.id,label=original.label,commands=(command,),
        optional=original.optional,cluster=original.cluster,timeout=original.timeout,expect=original.expect,
        model_key=approved_key,authorized=authorized,thresholds=dict(thresholds))
    return tuple(selected if s is original else s for s in specs)


@dataclass(frozen=True)
class VerifiedModel:
    """Model evidence for an exact current registration; no connectivity implied."""
    device_id: str
    registration: str
    key: ModelKey
    firmware: str


_DEVICE_MODEL_LABELS = {
    **{("WLC","aos8",label): model for model in ("7240XM","7210","7220")
       for label in (model,f"ARUBA{model}",f"ARUBA {model}")},
    ("MM","aos8","MM-VA"): "MM-VA",
    ("MM","aos8","ARUBA MM-VA"): "MM-VA",
    ("BB","comware","HPE FF 5945 4-SLOT"): "5945-4SLOT",
    ("BB","comware","HPE FF 5945 48SFP28 8QSFP28"): "5945-48SFP28-8QSFP28",
    ("BB","comware","HPE FF 5940"): "5940",
    ("BB","comware","HPE FF 5940-32QSFP+"): "5940-32QSFP+",
    ("BB","comware","HPE FF 5940-48SFP+"): "5940-48SFP+",
    **{("BB","aos-s",f"ARUBA 3810M {code}"):code for code in ("JL074A","JL075A")},
}


def bind_verified_model(device_id, registration, *, role, platform,
                        observed_model, firmware, evidence_complete):
    """Bind a verified upstream observation; never derive authority from a display name.

    Caller must obtain the observation and registration from trusted live
    version evidence for this device, not a form or editable display fields.
    """
    import re

    if (evidence_complete is not True or type(device_id) is not str
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",device_id)
            or type(registration) is not str
            or not re.fullmatch(r"[a-f0-9]{64}|[a-f0-9]{32}",registration)
            or any(type(v) is not str for v in (role,platform,observed_model,firmware))
            or not 1 <= len(observed_model) <= 80 or not observed_model.isascii()
            or not observed_model.isprintable()
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+() _-]{0,79}",firmware)):
        return None
    model = _DEVICE_MODEL_LABELS.get((role,platform," ".join(observed_model.upper().split())))
    if model is None:
        return None
    key = ModelKey(role,platform,model)
    return VerifiedModel(device_id,registration,key,firmware)


def exact_model_group(observations, *, tested, current_registrations):
    """List only peers independently verified against their current registrations.

    A different firmware stays visible to the caller for explicit review.
    Conflicting observations for any one device are excluded, not resolved by
    order. The exact tested registration must also be present.
    """
    if type(tested) is not VerifiedModel or type(current_registrations) is not dict:
        return ()
    found, conflicts = {}, set()
    for row in observations:
        if type(row) is not VerifiedModel or current_registrations.get(row.device_id)!=row.registration:
            continue
        if row.device_id in found and found[row.device_id]!=row:
            conflicts.add(row.device_id)
        else:
            found[row.device_id] = row
    if tested.device_id in conflicts or found.get(tested.device_id)!=tested:
        return ()
    return tuple(row for id_,row in sorted(found.items())
                 if id_ not in conflicts and row.key==tested.key)


def bind_controller_version(device_id, registration, *, role, output):
    """Bind the single exact ArubaOS 8 model/version line from a trusted reply.

    The caller has to prove the authenticated endpoint and complete command
    framing; this parser never grants transport authority by itself.
    """
    import re
    from .switch_identity import _body, _PARTIAL
    body=_body(output)
    if (role not in ("WLC","MM") or not body or _PARTIAL.search(body)
            or len(body.encode("utf-8"))>65536):
        return None
    if not re.search(r"^Aruba Operating System Software\.[ \t]*$",body,re.M):
        return None
    lines=re.findall(r"^[ \t]*ArubaOS[ \t]*\(MODEL:[^\n]+$",body,re.I|re.M)
    if len(lines)!=1:
        return None
    match=re.fullmatch(r"[ \t]*ArubaOS[ \t]+\(MODEL:[ \t]*([A-Za-z0-9 -]{1,30})\),[ \t]+Version[ \t]+(8\.\d+\.\d+\.\d+(?:[-.][A-Za-z0-9]+)?)[ \t]*",lines[0],re.I)
    if not match:
        return None
    return bind_verified_model(device_id,registration,role=role,platform="aos8",
            observed_model=match[1],firmware=match[2],evidence_complete=True)
