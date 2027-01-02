"""설정 파일(config/config.json) 읽기·검증·저장. 비밀번호는 여기에 저장하지 않습니다."""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import os
import uuid
import re
import threading
from pathlib import Path
from typing import Any

ROLES = ("BB", "MM", "WLC")
# 백본·MM·WLC 모두 같은 계정 하나로 접속합니다.
CREDENTIAL_PROFILES = {"shared": "접속 계정 (백본·MM·WLC 공통)"}

DEFAULTS: dict[str, Any] = {
    "site_name": "무선망 통합 점검",
    "devices": [],
    "schedule": {"enabled": True, "interval_minutes": 60, "align_to_clock": True, "background": True},
    "thresholds": {
        "cpu_warn": 50, "cpu_crit": 70,
        "mem_warn": 60, "mem_crit": 70,
        "client_ratio_pct": 25, "client_min_total": 50,
        # 관리자 확인: 백본 링크 CRC(확인 이후 이만큼 늘면). RADIUS는 Tmout > Acc+Rej 이면 주의(설정값 없음)
        "crc_min": 30,
    },
    # 관리자 확인 목록에서 '지우기'를 누를 때 장비에 보낼 명령({target} = 인터페이스·서버·포트).
    # 비우면 프로그램 기준만 다시 잡음. 각 항목에서 지원하는 카운터 지우기 문법만 허용.
    "admin_clear": {
        "crc_comware": "reset counters interface {target}",
        # ArubaOS-Switch(3810M): 포트만 지우는 'clear statistics <포트>'는 그 접속 화면에서만 0으로 보여 주고
        # 장비 카운터는 그대로라(장비에서 확인) global로 지움
        "crc_aoss": "clear statistics global",
        "radius": "clear aaa authentication-server radius statistics",
        "port": "clear port link-event",
    },
    # 백본(BB)과 컨트롤러(MM·WLC)는 대기 시간을 따로 씁니다.
    "ssh": {"bb_connect_timeout": 120, "bb_command_timeout": 120,
            "ctrl_connect_timeout": 60, "ctrl_command_timeout": 60, "parallel": 16, "retries": 1},
    "extra_commands": {"BB": [], "MM": [], "WLC": []},
    # 모바일·다른 PC에서 보기(사내망). 비밀번호는 data\remote_auth.json 에 해시로만 저장
    "remote": {"enabled": False, "port": 8780},
    "retention_days": 30,
    # 점검이 끝날 때마다: 엑셀 보고서 자동 저장, Windows 알림(화면 오른쪽 아래)
    "report": {"excel_auto": True, "folder": "", "notify": True, "open_after": True},
    "server": {"host": "127.0.0.1", "port": 8765},
}


class ConfigError(ValueError):
    pass


class BackupReadError(ConfigError):
    """An existing profile backup could not be restored."""


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def ssh_for(device: dict[str, Any], ssh: dict[str, Any]) -> dict[str, Any]:
    """장비 종류에 맞는 대기 시간(백본 / 컨트롤러)을 connect_timeout·command_timeout으로 돌려줍니다."""
    pre = "bb" if device.get("role") == "BB" else "ctrl"
    out = dict(ssh)
    out["connect_timeout"] = int(ssh.get(f"{pre}_connect_timeout", ssh.get("connect_timeout", 60)))
    out["command_timeout"] = int(ssh.get(f"{pre}_command_timeout", ssh.get("command_timeout", 60)))
    return out


CLEAR_TARGET = r"(?:\{target\}|[A-Za-z0-9][A-Za-z0-9_./:\-]{0,79})"
CLEAR_GRAMMARS = {
    "crc_comware": rf"reset counters interface(?: {CLEAR_TARGET})?",
    "crc_aoss": rf"clear statistics {CLEAR_TARGET}",
    "radius": rf"clear aaa authentication-server radius statistics(?: {CLEAR_TARGET})?",
    "port": rf"clear port link-event(?: {CLEAR_TARGET})?",
}


def check_clear_command(cmd: str, name: str = "") -> str:
    """관리자 '지우기' 명령 검사: 카운터를 지우는 명령만(설정 변경·재부팅 등은 거부)."""
    # Check the original input before whitespace normalization can hide line breaks.
    if any(ord(ch) < 32 and ch != "\t" for ch in cmd) or any(ch in cmd for ch in ";|`$&<>"):
        raise ConfigError(f"지우기 명령({name})은 지원하는 카운터 지우기 한 줄 명령만 쓸 수 있습니다.")
    cmd = " ".join(cmd.strip().split())
    if not cmd:
        return ""
    category = "crc_comware" if name == "crc" else name
    grammars = [CLEAR_GRAMMARS[category]] if category in CLEAR_GRAMMARS else (
        list(CLEAR_GRAMMARS.values()) if not category else [])
    if len(cmd) > 120 or not any(re.fullmatch(pattern, cmd, re.I) for pattern in grammars):
        raise ConfigError(f"지우기 명령({name})은 해당 항목에서 지원하는 카운터 지우기 문법만 쓸 수 있습니다: {cmd}")
    return cmd


def check_clear_template(cmd: str, name: str) -> str:
    """설정에는 항목 전체 명령 또는 선택한 대상을 대입하는 템플릿만 허용합니다."""
    cmd = check_clear_command(cmd, name)
    if not cmd:
        return ""
    # 3810M의 포트별 명령은 해당 세션의 표시만 바꾸므로 전체 초기화만 지원합니다.
    global_cmd = DEFAULTS["admin_clear"][name].removesuffix(" {target}")
    if cmd.lower() == global_cmd or (name != "crc_aoss" and cmd.endswith(" {target}")):
        return cmd
    allowed = global_cmd if name == "crc_aoss" else f"{global_cmd} 또는 {global_cmd} {{target}}"
    raise ConfigError(f"지우기 명령({name})에 고정 대상을 지정할 수 없습니다. {allowed} 명령만 지원합니다.")


# 사업장: MM·WLC·백본 4대가 있는 기본 사업장 + 백본만 있는 다른 사업장(고정).
# 사업장·OS는 사용자가 고르지 않고 여기 정한 대로 씁니다(설정 화면에서는 IP만 입력).
MAIN_SITE = "서초"
DEV_SITE = "개발망"     # 서초와 같이 운영하는 개발망(백본 2대 + IN·OUT 컨트롤러 2대씩)
# 개발망 컨트롤러는 MM 관리 밖(단독 운영): MM 보고 상태·클러스터(show lc-cluster) 점검을 하지 않음
# 고정 장비(설정 화면에 처음부터 줄이 있고 IP만 입력). slot = 줄 고유 이름
FIXED_DEVICES = [
    {"slot": "seoul-bb", "site": "서울", "role": "BB", "name": "서울 백본", "model": "Aruba 3810M JL075A",
     "version": "KB.16.01.0009", "platform": "aos-s"},
    {"slot": "taepyeong-bb", "site": "태평", "role": "BB", "name": "태평 백본", "model": "Aruba 3810M JL074A",
     "version": "KB.16.01.0009", "platform": "aos-s"},
    {"slot": "dev-bb1", "site": DEV_SITE, "role": "BB", "name": "개발망 백본 1호기", "model": "Aruba 3810M JL075A",
     "version": "KB.16.10.0011", "platform": "aos-s", "skip": ["ospf"]},
    {"slot": "dev-bb2", "site": DEV_SITE, "role": "BB", "name": "개발망 백본 2호기", "model": "Aruba 3810M JL075A",
     "version": "KB.16.10.0011", "platform": "aos-s", "skip": ["ospf"]},
    {"slot": "dev-in1", "site": DEV_SITE, "role": "WLC", "cluster": "개발 IN", "standalone": True, "name": "개발망 IN 컨트롤러 1호기",
     "model": "Aruba7240XM", "version": "8.10.0.10 LSR", "platform": ""},
    {"slot": "dev-in2", "site": DEV_SITE, "role": "WLC", "cluster": "개발 IN", "standalone": True, "name": "개발망 IN 컨트롤러 2호기",
     "model": "Aruba7240XM", "version": "8.10.0.10 LSR", "platform": "",
     "skip": ["vrrp_master_only"]},   # VRRP는 Master 그룹만 운영(나머지 그룹은 일부러 내려 둠) → Master만 판정
    {"slot": "dev-out1", "site": DEV_SITE, "role": "WLC", "cluster": "개발 OUT", "standalone": True, "name": "개발망 OUT 컨트롤러 1호기",
     "model": "Aruba7220", "version": "8.10.0.10 LSR", "platform": ""},
    {"slot": "dev-out2", "site": DEV_SITE, "role": "WLC", "cluster": "개발 OUT", "standalone": True, "name": "개발망 OUT 컨트롤러 2호기",
     "model": "Aruba7220", "version": "8.10.0.10 LSR", "platform": ""},
]
FIXED = {f["slot"]: f for f in FIXED_DEVICES}
REMOTE_BACKBONES = [f for f in FIXED_DEVICES if f["role"] == "BB" and f["site"] != DEV_SITE]   # 예전 이름(호환)
REMOTE_SITES = {r["site"]: r for r in REMOTE_BACKBONES}
SITE_ALIASES = {"서울대": "서울", "태평로": "태평", "우면": "서초"}   # 예전 이름으로 저장된 설정도 그대로 읽음


def normalize_device(raw: dict[str, Any], index: int, *, loading: bool = False) -> dict[str, Any]:
    role = str(raw.get("role", "")).upper()
    if role not in ROLES:
        raise ConfigError(f"{index + 1}번째 장비: 역할은 BB / MM / WLC 중 하나여야 합니다.")
    host = str(raw.get("host", "")).strip()
    if not host and (raw.get("enabled", True) is not False or not str(raw.get("name", "")).strip()):
        raise ConfigError(f"{index + 1}번째 장비: 접속 주소(IP)를 입력하세요.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # Previously saved malformed addresses must still open for correction.
        if not loading and re.fullmatch(r"[0-9.]+", host):
            raise ConfigError(f"{index + 1}번째 장비: '{host}'는 올바른 IPv4 주소가 아닙니다.")
        if host and not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):
            raise ConfigError(f"{index + 1}번째 장비: '{host}'는 올바른 IP나 호스트명이 아닙니다.")
    name = str(raw.get("name", "")).strip() or host
    # 새 장비: 이름이 한글이면 영문 ID가 겹칠 수 있어 역할+IP로 만듦(예: bb-192-0-2-50)
    dev_id = str(raw.get("id", "")).strip() or re.sub(r"[^a-z0-9]+", "-", f"{role}-{host}".lower()).strip("-")
    if not host and not raw.get("id"):
        dev_id = f"{role.lower()}-{uuid.uuid4().hex}"
    device_type = str(raw.get("device_type") or "").strip().lower()
    if device_type and not re.fullmatch(r"[a-z0-9_]{2,40}", device_type):
        raise ConfigError(f"{index + 1}번째 장비: 장비 종류(device_type) '{device_type}'가 올바르지 않습니다.")
    protocol = str(raw.get("protocol", "telnet" if device_type.endswith("_telnet") else "ssh")).lower()
    if protocol not in ("ssh", "telnet"):
        protocol = "ssh"
    if protocol == "telnet" and role != "BB":
        raise ConfigError(f"{index + 1}번째 장비: Telnet 접속은 백본에서만 지원합니다.")
    # 백본 OS: comware(HPE Comware, 기본) / aos-s(ArubaOS-Switch: Aruba 3810M 등)
    site = re.sub(r"\s+", " ", str(raw.get("site") or "")).strip()[:20]
    site = SITE_ALIASES.get(site, site)
    slot = str(raw.get("slot") or "").strip()
    if not slot and role == "BB" and site in REMOTE_SITES:          # 예전 설정(서울·태평 백본)
        slot = REMOTE_SITES[site]["slot"]
    fx = FIXED.get(slot)
    if fx:                                                         # 고정 장비: 사업장·역할·OS·클러스터는 정해진 대로
        role, site = fx["role"], fx["site"]
    else:
        slot = ""
        site = MAIN_SITE                                  # 그 밖의 장비는 항상 기본 사업장(서초)
    platform = ""
    if role == "BB":
        platform = (raw.get("platform") or fx["platform"]) if fx and raw.get("driver_platform_verified") is True else (fx["platform"] if fx else raw.get("platform","comware"))
        if platform not in ("comware", "aos-s"):
            platform = "aos-s" if any(k in device_type for k in ("procurve", "osswitch")) else "comware"
        # Preserve the explicit requested driver; strict execution resolver rejects incompatible pairs.
    try:
        port = int(raw.get("port", 23 if protocol == "telnet" else 22))
    except (TypeError, ValueError):
        raise ConfigError(f"{name}: 포트는 숫자여야 합니다.")
    if not 1 <= port <= 65535:
        raise ConfigError(f"{name}: 포트는 1~65535 범위여야 합니다.")
    from .switch_identity import _display_text

    presentation = {}
    if not fx:
        try:
            label = _display_text(raw.get("model_label"))
        except ValueError:
            raise ConfigError(f"{index + 1}번째 장비: 표시용 모델명을 확인하세요.") from None
        if label:
            presentation["model_label"] = label
        for key in ("detected_model_label", "detected_hostname"):
            try:
                detected = _display_text(raw.get(key))
            except ValueError:
                detected = None
            if detected:
                presentation[key] = detected
    cred = "shared"
    return {
        **presentation,
        **({"registration_hold":raw["registration_hold"]} if raw.get("registration_hold") in ("model","account") else {}),
        **({"driver_review_required":True} if raw.get("driver_review_required") is True else {}),
        **({"driver_platform_verified":True} if raw.get("driver_platform_verified") is True else {}),
        "id": dev_id[:40],
        "name": name[:40],
        "role": role,
        "host": host,
        "port": port,
        "protocol": protocol,
        "device_type": device_type,
        "enabled": bool(raw.get("enabled", True)),
        "credential": cred,
        "cluster_primary": (bool(fx.get("primary")) if fx else bool(raw.get("cluster_primary", False))) if role == "WLC" else False,
        # WLC 클러스터 이름(예: IN, OUT). 모델이 다른 컨트롤러는 클러스터를 따로 둡니다.
        "cluster": (fx.get("cluster", "") if fx else re.sub(r"\s+", " ", str(raw.get("cluster") or "")).strip()[:20]) if role == "WLC" else "",
        "slot": slot,
        # 점검하지 않는 항목(예: 개발망 백본은 OSPF 미사용)
        "skip": list(fx.get("skip", [])) if fx else [],
        "group": str(raw.get("group", "")).strip()[:30],
        # 사업장: 서초(기본) / 서울·태평·개발망(고정 장비). 구성도에서 사업장별로 묶어 보여 줌.
        "site": site,
        "platform": platform,
    }


from .topology import normalize as normalize_topology


def management_address(host: str) -> str:
    """Compare management addresses without DNS queries or rewriting saved values."""
    host = host.strip()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host.lower().rstrip(".")
    return str(getattr(address, "ipv4_mapped", None) or address)


def duplicate_addresses(devices: list[dict]) -> dict[str, list[int]]:
    """Include disabled rows, but ignore empty placeholders for unconfigured devices."""
    rows: dict[str, list[int]] = {}
    for index, device in enumerate(devices, 1):
        address = management_address(device.get("host", ""))
        if address:
            rows.setdefault(address, []).append(index)
    return {address: group for address, group in rows.items() if len(group) > 1}


def duplicate_device_ids(devices: list[dict]) -> set[str]:
    return {devices[index - 1]["id"] for group in duplicate_addresses(devices).values() for index in group}


def validate(cfg: dict[str, Any], *, loading: bool = False, previous_devices=None) -> dict[str, Any]:
    raw_ssh = dict((cfg or {}).get("ssh") or {})
    from .model_command_policy import extra_item_parts
    from .model_command_metrics import parse_criteria
    raw_rules=(cfg or {}).get("model_metric_rules",{})
    if type(raw_rules) is not dict or len(raw_rules)>8192 or any(not extra_item_parts(key) for key in raw_rules):
        raise ConfigError("사용자 지표 정의를 확인하세요.")
    try:rules={key:parse_criteria(value).as_dict() for key,value in raw_rules.items()}
    except ValueError:raise ConfigError("사용자 지표 기준을 확인하세요.") from None

    cfg = _merge(DEFAULTS, cfg)
    cfg["model_metric_rules"]=rules
    devices = []
    for i, d in enumerate(cfg.get("devices") or []):
        # A legacy typo must not prevent disabling a device or its schedule.
        old = (previous_devices or {}).get(str(d.get("id", "")))
        unchanged = (old is not None and d.get("host") == old["host"]
                     and d.get("role") == old["role"] and (old["enabled"] or d.get("enabled") is False))
        devices.append(normalize_device(d, i, loading=loading or unchanged))
    if not loading:
        # Existing collisions may be corrected incrementally. Never add a member
        # to one or create a new collision, even from a stale settings patch.
        for address, rows in duplicate_addresses(devices).items():
            for index in rows:
                device = devices[index - 1]
                old = (previous_devices or {}).get(device["id"])
                if (not old or management_address(old["host"]) != address
                        or old["port"] != device["port"] or old["protocol"] != device["protocol"]
                        or not cfg["devices"][index - 1].get("id")):
                    positions = " · ".join(f"{row}행" for row in rows)
                    raise ConfigError(f"중복 IP 또는 호스트명 · {address} ({positions}) · 장비 주소를 확인하세요.")
    removed = cfg.get("removed_fixed_slots", [])
    if type(removed) is not list or any(type(slot) is not str or slot not in FIXED for slot in removed):
        raise ConfigError("삭제된 기본 장비 목록이 올바르지 않습니다.")
    cfg["removed_fixed_slots"] = sorted(set(removed))
    deleted_ids=cfg.get("removed_device_ids", [])
    if type(deleted_ids) is not list or len(deleted_ids)>100_000 or any(
            type(identifier) is not str or not 1<=len(identifier)<=40 for identifier in deleted_ids):
        raise ConfigError("삭제 장비 식별 기록이 올바르지 않습니다.")
    cfg["removed_device_ids"]=sorted(set(deleted_ids))


    ids = [d["id"] for d in devices]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise ConfigError(f"장비 ID가 중복됩니다: {', '.join(sorted(dup))}")
    # 클러스터마다 대표 WLC는 1대만
    seen_primary: set[str] = set()
    for d in devices:
        if d["role"] == "WLC" and d["cluster_primary"]:
            if d["cluster"] in seen_primary:
                d["cluster_primary"] = False
            seen_primary.add(d["cluster"])
    cfg["devices"] = devices
    s = cfg["schedule"]
    try:
        s["interval_minutes"] = int(s.get("interval_minutes", 60))
    except (TypeError, ValueError):
        raise ConfigError("점검 주기는 분 단위 숫자여야 합니다.")
    if not 5 <= s["interval_minutes"] <= 1440:
        raise ConfigError("점검 주기는 5분~1440분(24시간) 사이로 설정하세요.")
    s["enabled"] = bool(s.get("enabled", True))
    s["align_to_clock"] = bool(s.get("align_to_clock", True))
    s["background"] = bool(s.get("background", True))
    t = cfg["thresholds"]
    if not isinstance(t, dict):
        raise ConfigError("임계값 설정을 확인하세요.")
    for k, default in DEFAULTS["thresholds"].items():
        raw = t.get(k, default)
        minimum = 1 if k == "crc_min" else 0
        counter = k in ("crc_min", "client_min_total")
        try:
            value = float(raw)
            if isinstance(raw, bool) or not math.isfinite(value) or value < minimum:
                raise ValueError
            if (counter and not value.is_integer()) or (not counter and value > 100):
                raise ValueError
            t[k] = int(value) if counter else value
        except (TypeError, ValueError, OverflowError):
            if not loading:
                allowed = f"{minimum} 이상의 정수" if counter else "0~100 사이의 숫자"
                raise ConfigError(f"임계값 {k}는 {allowed}로 입력하세요.")
            import logging
            logging.getLogger("netcheck").warning("잘못된 임계값 %s에 기본값을 적용합니다.", k)
            t[k] = default
    for metric in ("cpu", "mem"):
        warn, crit = metric + "_warn", metric + "_crit"
        if t[warn] >= t[crit]:
            if not loading:
                raise ConfigError("주의 임계값은 장애 임계값보다 작아야 합니다.")
            import logging
            logging.getLogger("netcheck").warning("%s 주의·장애 임계값에 기본값을 적용합니다.", metric)
            t[warn], t[crit] = DEFAULTS["thresholds"][warn], DEFAULTS["thresholds"][crit]
    for k in ("radius_timeout_warn", "radius_timeout_crit", "radius_reject_warn", "radius_reject_crit",
              "radius_resp_warn_ms", "radius_resp_crit_ms"):
        t.pop(k, None)                                   # 예전 RADIUS 비율 기준(지금은 안 씀)
    ac = cfg["admin_clear"]
    if not isinstance(ac, dict):
        raise ConfigError("포트·RADIUS의 지우기 명령 설정을 확인하세요.")
    # 예전 버전에서 비워 두고 저장된 3810M 지우기 명령은 한 번만 기본값으로 채움(직접 지운 뒤로는 그대로 둠)
    if not cfg.get("admin_clear_v3"):
        # 비어 있거나 v1.6.13의 포트별 명령이면 global로(포트별은 장비 카운터가 안 지워짐)
        if str(ac.get("crc_aoss") or "").strip() in ("", "clear statistics {target}"):
            ac["crc_aoss"] = DEFAULTS["admin_clear"]["crc_aoss"]
        cfg["admin_clear_v3"] = True
    cfg.pop("admin_clear_v2", None)
    for k in DEFAULTS["admin_clear"]:
        try:
            ac[k] = check_clear_template(str(ac.get(k) or ""), k)
        except ConfigError:
            if not loading:
                raise
            # 구버전의 고정 포트 등을 전체 초기화로 바꾸지 않습니다. 원본 파일은 보존합니다.
            import logging
            logging.getLogger("netcheck").warning("기존 지우기 명령(%s)을 비활성화했습니다. 설정을 확인하세요.", k)
            ac[k] = ""
    for k in [k for k in ac if k not in DEFAULTS["admin_clear"]]:
        ac.pop(k)
    for role in ROLES:
        from .commands import check_console_command

        cmds = cfg["extra_commands"].get(role) or []
        valid = []
        for command in cmds:
            command = str(command)
            if not command.strip():
                continue
            reason = check_console_command(command)
            if reason:
                raise ConfigError(f"추가 명령({role}): {reason}")
            valid.append(command.strip())
        cfg["extra_commands"][role] = valid[:10]
    cfg["retention_days"] = max(1, min(365, int(cfg.get("retention_days", 30))))
    rep = cfg["report"]
    rep["excel_auto"] = bool(rep.get("excel_auto", True))
    rep["notify"] = bool(rep.get("notify", True))
    rep["open_after"] = rep["excel_auto"] and bool(rep.get("open_after", True))
    rep["folder"] = str(rep.get("folder") or "").strip()[:260]
    ssh = cfg["ssh"]
    # 이전 버전(공통 connect_timeout/command_timeout) → 백본·컨트롤러 따로
    old_conn, old_cmd = ssh.pop("connect_timeout", None), ssh.pop("command_timeout", None)
    ssh.pop("timeouts_v2", None)
    if old_conn is not None and "ctrl_connect_timeout" not in raw_ssh:
        ssh["ctrl_connect_timeout"] = max(int(old_conn), 60)
        ssh["bb_connect_timeout"] = max(int(old_conn), 120)
    if old_cmd is not None and "ctrl_command_timeout" not in raw_ssh:
        ssh["ctrl_command_timeout"] = max(int(old_cmd), 60)
        ssh["bb_command_timeout"] = max(int(old_cmd), 120)
    try:
        for k in ("bb_connect_timeout", "bb_command_timeout", "ctrl_connect_timeout", "ctrl_command_timeout", "parallel", "retries"):
            ssh[k] = int(ssh.get(k, DEFAULTS["ssh"][k]))
    except (TypeError, ValueError):
        raise ConfigError("접속 대기 시간은 초 단위 숫자여야 합니다.")
    for k, label, lo, hi in (("bb_connect_timeout", "백본 접속 대기", 10, 600), ("bb_command_timeout", "백본 명령 응답 대기", 10, 600),
                             ("ctrl_connect_timeout", "컨트롤러 접속 대기", 10, 600), ("ctrl_command_timeout", "컨트롤러 명령 응답 대기", 10, 600)):
        if not lo <= ssh[k] <= hi:
            raise ConfigError(f"{label} 시간은 {lo}~{hi}초 사이로 설정하세요.")
    rm = cfg["remote"]
    rm["enabled"] = bool(rm.get("enabled"))
    try:
        rm["port"] = int(rm.get("port") or 8780)
    except (TypeError, ValueError):
        raise ConfigError("모바일 보기 포트는 숫자여야 합니다.")
    if not 1024 <= rm["port"] <= 65535 or rm["port"] in (8765, 8766):
        raise ConfigError("모바일 보기 포트는 1024~65535 사이(8765·8766 제외)로 정하세요.")
    # v1.5.8: 장비 14대를 한 번에 점검(예전 기본 6대씩 → 3번에 나눠 점검해 느렸음)
    if ssh["parallel"] == 6 and not raw_ssh.get("parallel_v2"):
        ssh["parallel"] = 16
    ssh["parallel_v2"] = True
    ssh["parallel"] = max(1, min(16, ssh["parallel"]))
    ssh["retries"] = max(0, min(3, ssh["retries"]))
    try:
        cfg["topology"]=normalize_topology(cfg.get("topology"),cfg["devices"])
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    return cfg


def state_dir() -> Path | None:
    """버전을 바꿔도 남는 이 PC의 사용자 폴더(%LOCALAPPDATA%\\NetcheckCenter).
    NC_STATE_DIR로 바꿀 수 있고, GitHub 빌드 서버(CI)에서는 쓰지 않음."""
    import os

    if os.environ.get("NC_STATE_DIR"):
        return Path(os.environ["NC_STATE_DIR"])
    if os.environ.get("CI"):
        return None
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "NetcheckCenter"


BACKUP_NAME = "설정백업.dat"


_PRIVATE_DEVICE_REGISTRATION = "_device_registration"
_PRIVATE_MODEL_OVERRIDES = "_model_command_overrides"
_PRIVATE_MODEL_REGISTRY = "_model_registry"


def _registration_fingerprint(device):
    """Bind security-relevant endpoint fields, excluding cosmetic and pause flags."""
    from .device_account_scope import _target

    target = _target(dict(device, enabled=True))
    if target is None:
        return None
    encoded = json.dumps(("netcheck-registration-v1",target),ensure_ascii=True,
                         separators=(",",":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _advance_device_registrations(devices, prior):
    """Only currently registered endpoints can carry their private generation."""
    prior = prior if isinstance(prior,dict) else {}
    result = {}
    for device in devices:
        identifier, binding = device["id"], _registration_fingerprint(device)
        if binding is None:
            continue
        previous = prior.get(identifier)
        epoch = (previous[1] if isinstance(previous,list) and len(previous)==2
                 and previous[0]==binding and isinstance(previous[1],str)
                 and re.fullmatch(r"[a-f0-9]{32}",previous[1]) else uuid.uuid4().hex)
        result[identifier] = [binding,epoch]
    return result


class ConfigStore:
    """설정 파일(프로그램 폴더\\config\\config.json).
    backup=True: 저장할 때마다 PC 사용자 폴더에도 사본(장비 IP 등, Windows 암호화)을 남기고,
    새 버전을 다른 폴더에 받아 설정 파일이 없으면 그 사본으로 자동 복원합니다."""

    def __init__(self, path: Path, backup: bool = False) -> None:
        self.path = path
        self.backup = backup
        self.restored = False
        self.backup_warning = ""
        self.backup_write_failed = False
        # Final verified account admission may take a protected config snapshot.
        self._lock = threading.RLock()
        # Serialize initial file creation and registration migration by
        # canonical profile filename, not just this ConfigStore instance.
        from .secure import _key_file_lock
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with _key_file_lock(self.path.resolve()):
            self._cfg = self._load()
            prior = self._cfg.pop(_PRIVATE_DEVICE_REGISTRATION,None)
            from .model_command_overrides import ModelCommandOverrides
            self._model_overrides = ModelCommandOverrides.from_private_record(
                self._cfg.pop(_PRIVATE_MODEL_OVERRIDES,None))
            from .model_registry import ModelRegistry
            self._model_registry = ModelRegistry.load(self._cfg.pop(_PRIVATE_MODEL_REGISTRY,None))
            registered = _advance_device_registrations(self._cfg["devices"],prior)
            self._device_registrations = registered
            if registered != (prior or {}):
                try:
                    self._replace_config(self._cfg,registered)
                except OSError:
                    # Use only identities present on disk if migration could not
                    # be persisted. Other settings and common collection still load.
                    self._device_registrations = {k:v for k,v in registered.items()
                                                  if isinstance(prior,dict) and prior.get(k)==v}
        self._enabled_device_ids = frozenset(d["id"] for d in self._cfg["devices"] if d["enabled"])
        self._review_revision = 0

    def _replace_config(self,cfg,registrations,*,overrides=None,registry=None):
        tmp = self.path.with_suffix(".tmp")
        approved = self._model_overrides if overrides is None else overrides
        catalog = self._model_registry if registry is None else registry
        payload = {**cfg,_PRIVATE_DEVICE_REGISTRATION:registrations,
                   _PRIVATE_MODEL_REGISTRY:catalog.record(),
                   _PRIVATE_MODEL_OVERRIDES:approved.private_record()}
        with tmp.open("w",encoding="utf-8") as out:
            json.dump(payload,out,ensure_ascii=False,indent=2)
            out.flush()
            os.fsync(out.fileno())
        tmp.replace(self.path)

    def account_target_revision(self,device, *, require_enabled=False) -> str | None:
        """Private authority for an exact registered target, not a public config field."""
        if not isinstance(device,dict):
            return None
        binding = _registration_fingerprint(device)
        if binding is None:
            return None
        with self._lock:
            if require_enabled and (device.get("enabled") is not True
                                    or device["id"] not in self._enabled_device_ids):
                return None
            current = self._device_registrations.get(device["id"])
            return current[1] if current and current[0]==binding else None

    def backup_path(self) -> Path | None:
        d = state_dir() if self.backup else None
        return d / BACKUP_NAME if d else None

    def backup_status(self) -> dict[str, bool]:
        with self._lock:
            return {"backup_write_failed": self.backup_write_failed,
                    "backup_protected": bool(self.backup_warning)}

    def retry_backup(self) -> dict[str, bool]:
        """Retry the latest committed profile without applying settings or drafts."""
        with self._lock:
            if self.backup_write_failed:
                self._write_backup(self._cfg)
            return self.backup_status()

    def _backup_payload(self, cfg: dict[str, Any]) -> dict[str, Any]:
        from .model_registry import ModelRegistry
        registry = getattr(self, "_model_registry", None) or ModelRegistry.load(cfg.get(_PRIVATE_MODEL_REGISTRY))
        safe = {k: v for k, v in cfg.items() if k not in (
            _PRIVATE_DEVICE_REGISTRATION, _PRIVATE_MODEL_OVERRIDES, _PRIVATE_MODEL_REGISTRY, "onboarding")}
        safe[_PRIVATE_MODEL_REGISTRY] = registry.backup_record()
        return safe

    def _write_backup(self, cfg: dict[str, Any]) -> None:
        if self.backup_warning:
            return
        try:
            from tempfile import NamedTemporaryFile
            from .secure import protect_text

            bp = self.backup_path()
            if not bp:
                return
            bp.parent.mkdir(parents=True, exist_ok=True)
            data = protect_text(json.dumps(self._backup_payload(cfg), ensure_ascii=False))
            # Use a private temporary file and close it before Windows replace.
            out = NamedTemporaryFile(dir=bp.parent, suffix=".tmp", delete=False)
            tmp = Path(out.name)
            try:
                with out:
                    out.write(data.encode("utf-8"))
                # The copy may have become unreadable since startup.
                self._read_backup()
                tmp.replace(bp)
            finally:
                tmp.unlink(missing_ok=True)
            self.backup_write_failed = False
        except BackupReadError as exc:
            self.backup_warning = str(exc)
            self.backup_write_failed = False
        except Exception:  # The primary settings were already committed.
            import logging
            self.backup_write_failed = True
            logging.getLogger("netcheck").warning("설정 원본은 저장했지만 PC 사본을 갱신하지 못했습니다.")

    def _read_backup(self) -> dict[str, Any] | None:
        bp = self.backup_path()
        if not bp or not bp.exists():
            return None
        try:
            from .secure import unprotect_text

            text, _ = unprotect_text(bp.read_text(encoding="utf-8").strip())
            raw = json.loads(text)
            if not isinstance(raw, dict) or not isinstance(raw.get("devices"), list):
                raise ConfigError("장비 목록을 찾을 수 없습니다.")
            cfg = validate(raw, loading=True)
            cfg.pop("onboarding", None)
            cfg.pop(_PRIVATE_DEVICE_REGISTRATION,None)
            cfg.pop(_PRIVATE_MODEL_OVERRIDES,None)
            from .model_registry import ModelRegistry
            registry=ModelRegistry.load(cfg.pop(_PRIVATE_MODEL_REGISTRY,None))
            cfg[_PRIVATE_MODEL_REGISTRY]=registry.backup_record()
            return cfg
        except Exception as exc:
            raise BackupReadError(
                f"설정 사본({bp})을 읽을 수 없어 원본을 보존했습니다. "
                "저장한 Windows 계정에서 정상 사본을 복원하거나 해당 파일을 다른 위치에 보관한 뒤 다시 실행하세요."
            ) from exc

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            saved = self._read_backup()
            if saved is not None:                 # 새 버전/새 폴더: 예전에 쓰던 장비 IP·설정 복원
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(json.dumps(saved, ensure_ascii=False, indent=2), encoding="utf-8")
                self.restored = True
                import logging
                logging.getLogger("netcheck").info("PC에 저장된 설정 사본에서 장비 %d대 설정을 복원했습니다.", len(saved["devices"]))
                return saved
            if self.backup:
                # Only a new live installation uses these defaults. An existing
                # profile without a schedule field keeps its legacy behavior.
                raw = {"onboarding": True, "devices": [], "schedule": {"enabled": False}}
            else:
                example = self.path.with_name("config.example.json")
                raw = json.loads(example.read_text(encoding="utf-8")) if example.exists() else {}
            cfg = validate(raw)
            cfg.pop(_PRIVATE_DEVICE_REGISTRATION,None)
            cfg.pop(_PRIVATE_MODEL_OVERRIDES,None)
            cfg.pop(_PRIVATE_MODEL_REGISTRY,None)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            return cfg
        cfg = validate(json.loads(self.path.read_text(encoding="utf-8-sig")), loading=True)
        bp = self.backup_path()
        if bp and bp.exists():
            # A valid local profile remains usable, but must not replace a
            # damaged (or another Windows user's unreadable) recovery file.
            try:
                # Compare normalized, restorable fields only. Leave a stale
                # copy intact until an explicit retry or the next save.
                self.backup_write_failed = self._read_backup() != self._backup_payload(cfg)
            except BackupReadError as exc:
                self.backup_warning = str(exc)
        elif bp and cfg["devices"]:
            self._write_backup(cfg)
        return cfg

    def get(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._cfg)

    def review_snapshot(self) -> tuple[dict[str, Any], int]:
        """Return one in-process snapshot for stale-device review checks."""
        with self._lock:
            return copy.deepcopy(self._cfg), self._review_revision

    def _model_observation_current(self, observed):
        from .model_command_policy import VerifiedModel, ModelKey, model_identity_platform
        if type(observed) is not VerifiedModel or type(observed.key) is not ModelKey:
            return False
        device = next((d for d in self._cfg["devices"] if d["id"] == observed.device_id), None)
        return bool(device and device["role"] == observed.key.role
                    and model_identity_platform(device) == observed.key.platform
                    and self.account_target_revision(device, require_enabled=True) == observed.registration)

    def model_catalog(self, proofs):
        with self._lock:
            catalog=self._model_registry.public(self._cfg["devices"],
                {k:v[1] for k,v in self._device_registrations.items()},proofs)
            from .model_command_policy import ModelKey,extra_item_parts,extra_command_item,checked_model_command
            for model in catalog["models"]:
                key=ModelKey(model["role"],model["platform"],model["model"])
                from .portable_config import command_order
                order=command_order(self._cfg,(model["manufacturer"],model["model"],model["role"],model["platform"]))
                if order:model["drafts"].sort(key=lambda row:order.index(row["id"]) if row["id"] in order else len(order))
                active={extra_item_parts(item)[0]:(item,command) for item,command in self._model_overrides.extra_items_for(key)}
                for draft in model["drafts"]:
                    item=extra_command_item(draft["id"],draft["revision"],draft["mode"])
                    rule=self.model_metric_rule(item)
                    if rule is not None:draft["criteria"]=rule
                    proof=active.get(draft["id"])
                    draft["applied"]=bool(proof and proof[0]==item)
                    draft["previous_applied"]=bool(proof and proof[0]!=item)
                    try:checked_model_command(key,item,draft["command"]);draft["supported"]=True
                    except ValueError:draft["supported"]=False
            return catalog

    def model_catalog_compatible(self, observed):
        with self._lock:
            return self._model_observation_current(observed) and self._model_registry.compatible(observed)

    def model_catalog_conflict(self,observed):
        with self._lock:
            return self._model_registry.conflict(observed) if self._model_observation_current(observed) else None

    def confirm_model_catalog_conflict(self,observed,*,expected_revision):
        with self._lock:
            if expected_revision!=self._review_revision or not self.model_catalog_conflict(observed):return False
            catalog=self._model_registry.confirm_conflict(observed)
            overrides=self._model_overrides.without_device(observed.device_id,observed.registration)
            self._replace_config(self._cfg,self._device_registrations,registry=catalog,overrides=overrides)
            self._model_registry,self._model_overrides=catalog,overrides
            self._review_revision+=1
            self._write_backup(self._cfg)
            return True

    def register_model(self, manufacturer, model, role, platform, *, device_id=None):
        from .model_registry import identity
        from .model_command_policy import model_identity_platform
        key=identity(manufacturer,model,role,platform)
        with self._lock:
            binding=None
            if device_id is not None:
                device=next((d for d in self._cfg["devices"] if d["id"]==device_id),None)
                registration=self.account_target_revision(device,require_enabled=True)
                if not registration or (device["role"],model_identity_platform(device))!=key[2:]:
                    raise ConfigError("장비 구분 또는 OS가 등록하려는 모델과 다릅니다.")
                binding=device_id,registration
            catalog=self._model_registry.register(key,device=binding)
            if catalog!=self._model_registry:
                self._replace_config(self._cfg,self._device_registrations,registry=catalog)
                self._model_registry=catalog
                self._review_revision+=1
                self._write_backup(self._cfg)
            return True

    def save_model_draft(self, key, id_, revision, title, command, mode, *, criteria=None):
        from .model_registry import identity
        normalized=identity(*key)
        with self._lock:
            catalog,draft=self._model_registry.save_draft(normalized,id_,revision,title,command,mode)
            candidate=copy.deepcopy(self._cfg)
            if criteria is not None:
                from .model_command_policy import extra_command_item
                from .model_command_metrics import parse_criteria
                item=extra_command_item(draft["id"],draft["revision"],draft["mode"])
                rules=candidate.setdefault("model_metric_rules",{})
                if len(rules)>=8192:raise ValueError("사용자 지표 수 제한")
                rules[item]=parse_criteria(criteria).as_dict()
                draft["criteria"]=rules[item]
            self._replace_config(candidate,self._device_registrations,registry=catalog)
            self._cfg=candidate
            self._model_registry=catalog
            self._review_revision+=1
            self._write_backup(self._cfg)
            return draft

    def model_command_rank(self,key,item):
        from .portable_config import command_order
        from .model_command_policy import extra_item_parts
        with self._lock:
            order=command_order(self._cfg,key)
            parts=extra_item_parts(item)
            identity=parts[0] if parts else item
            return order.index(identity) if identity in order else len(order)

    def model_metric_rule(self,item):
        with self._lock:return copy.deepcopy(self._cfg.get("model_metric_rules",{}).get(item))

    def model_extra_proposals(self,proof):
        from .model_registry import observed_identity
        from .model_command_policy import checked_model_command,extra_command_item
        with self._lock:
            if not self.model_catalog_compatible(proof):return ()
            key=observed_identity(proof)
            rows=[]
            for model,id_,title,command,mode,revision in self._model_registry.drafts:
                if model!=key:continue
                item=extra_command_item(id_,revision,mode)
                try:normalized=checked_model_command(proof.key,item,command)
                except ValueError:continue
                rows.append(dict(item=item,default=normalized,examples=[normalized],label=title,extra=True,
                                 criteria=self.model_metric_rule(item)))
            current={r["item"] for r in rows}
            for item,command in self._model_overrides.extra_items_for(proof.key):
                if item not in current:
                    rows.append(dict(item=item,default=command,examples=[command],label=command+" · 현재 적용",extra=True,restore_only=True))
            return tuple(rows)

    def model_extra_proposal(self,proof,item,command):
        return any(r["item"]==item and r["default"]==command and not r.get("restore_only")
                   for r in self.model_extra_proposals(proof))

    def model_extra_commands(self,proof,*,account_mark=None,require_account=False):
        with self._lock:
            return self._model_overrides.extra_commands_for(proof,account_mark=account_mark,require_account=require_account) if self.model_catalog_compatible(proof) else ()

    def delete_model_draft(self, key, id_, revision):
        from .model_registry import identity
        normalized=identity(*key)
        with self._lock:
            from .model_command_policy import ModelKey,extra_item_parts
            if any(extra_item_parts(item)[0]==id_ for item,_ in self._model_overrides.extra_items_for(ModelKey(normalized[2],normalized[3],normalized[1]))):
                raise ValueError("적용된 명령을 먼저 검토 후 해제하세요.")
            catalog=self._model_registry.delete_draft(normalized,id_,revision)
            self._replace_config(self._cfg,self._device_registrations,registry=catalog)
            self._model_registry=catalog
            self._review_revision+=1
            self._write_backup(self._cfg)
            return True

    def save_model_execution_mode(self, key, item, mode):
        from .model_registry import identity
        normalized=identity(*key)
        with self._lock:
            catalog=self._model_registry.save_mode(normalized,item,mode)
            from .portable_config import consume_pending_model_mode
            candidate=consume_pending_model_mode(self._cfg,normalized,item,mode)
            self._replace_config(candidate,self._device_registrations,registry=catalog)
            self._cfg=candidate
            self._model_registry=catalog
            self._review_revision+=1
            self._write_backup(self._cfg)
            return True

    def model_execution_modes(self, observed, *, account_mark=None, require_account=False):
        with self._lock:
            if not self.model_catalog_compatible(observed):return ()
            from .model_command_policy import extra_item_parts
            return (*self._model_registry.execution_modes(observed),
                    *((item,extra_item_parts(item)[2]) for item,_ in self.model_extra_commands(observed,account_mark=account_mark,require_account=require_account)))

    def remember_model(self, observed):
        with self._lock:
            if not self._model_observation_current(observed):return False
            catalog,compatible=self._model_registry.observe(observed)
            if catalog!=self._model_registry:
                self._replace_config(self._cfg,self._device_registrations,registry=catalog)
                self._model_registry=catalog
                self._write_backup(self._cfg)
            return compatible

    def model_mode_hint(self,device):
        """Exact registered model linkage, not command execution authority."""
        with self._lock:
            registration=self.account_target_revision(device,require_enabled=True)
            row=next((r for r in self._model_registry.links if r[0]==device.get("id")
                      and r[1]==registration),None)
            if not row:return None,()
            key=row[2]
            return key,(*tuple((item,mode) for candidate,item,mode in self._model_registry.modes if candidate==key),
                        *self._model_overrides.extra_modes_for(device["id"],registration))

    def has_model_command_candidate(self, device):
        with self._lock:
            registration=self.account_target_revision(device,require_enabled=True)
            return bool(registration and self._model_overrides.has_candidate(device["id"],registration,metric_only=True))

    def model_command_for(self, observed, item, *, account_mark=None,require_account=False):
        """Private lookup after an independent current model observation."""
        with self._lock:
            return (self._model_overrides.command_for(observed,item,account_mark=account_mark,require_account=require_account)
                    if self.model_catalog_compatible(observed) else None)

    def apply_reviewed_model_command(self, review, token, tested, peers, item, command, *,
                                     owner, config_revision, account_revision, account_marks=()):
        """Caller must authenticate the owner and check the live account revision
        under its own admission lock. No public configuration path can invoke this.
        """
        with self._lock:
            if (type(config_revision) is not int or config_revision != self._review_revision
                    or type(peers) not in (tuple,list) or not 1<=len(peers)<=2048
                    or not self.model_catalog_compatible(tested)
                    or any(not self.model_catalog_compatible(p) for p in peers)):
                return False
            from .model_command_policy import extra_item_parts
            if extra_item_parts(item) and not self.model_extra_proposal(tested,item,command):
                return False
            revised = self._model_overrides.apply(review,token,tested,peers,item,command,
                owner=owner,config_revision=config_revision,account_revision=account_revision,account_marks=account_marks)
            if revised is None:
                return False
            from .portable_config import consume_pending_model_command
            from .model_registry import observed_identity
            parts=extra_item_parts(item)
            key=observed_identity(tested)
            mode=parts[2] if parts else dict(self._model_registry.execution_modes(tested)).get(item,"required")
            candidate=consume_pending_model_command(self._cfg,key,parts[0] if parts else item,
                    command,mode,self.model_metric_rule(item))
            self._replace_config(candidate,self._device_registrations,overrides=revised)
            self._cfg=candidate
            self._model_overrides = revised
            self._review_revision += 1
            return True

    def model_command_restore_binding(self, observed, item):
        with self._lock:
            if not self._model_observation_current(observed):
                return None
            return self._model_overrides.restore_binding(observed,item)

    def restore_model_command(self, key, item, *, expected_revision):
        """Trusted local settings caller; removes one model/item override only."""
        with self._lock:
            if type(expected_revision) is not int or expected_revision != self._review_revision:
                return False
            revised = self._model_overrides.restore(key,item)
            if revised == self._model_overrides:
                return False
            self._replace_config(self._cfg,self._device_registrations,overrides=revised)
            self._model_overrides = revised
            self._review_revision += 1
            return True

    def add_reviewed_switch(self, endpoint, display, *, expected_revision, alternate=False, group_id=None):
        """Persist one already-reviewed switch; never replace the submitted roster.

        Trusted application callers must claim the local review and recheck the
        account before entering here. This method does not perform a lookup or
        grant authority to use a custom command.
        """
        from .switch_identity import SwitchDisplay, SwitchIdentity
        from .switch_registration_review import SwitchEndpoint, checked_switch_endpoint

        if (type(endpoint) is not SwitchEndpoint or type(display) is not SwitchDisplay
                or type(display.observed) is not SwitchIdentity
                or (display.observed.role,display.observed.platform) not in (("BB","comware"),("BB","aos-s"),("WLC","aos8"),("MM","aos8"))
                or display.observed.status not in ("verified", "partial")
                or not (display.observed.hostname or display.observed.model_name)):
            raise ConfigError("확인된 스위치 정보를 다시 불러오세요.")

        with self._lock:
            if type(expected_revision) is not int or expected_revision != self._review_revision:
                raise ConfigError("장비 설정이 바뀌었습니다. 정보를 다시 불러오세요.")
            if checked_switch_endpoint(endpoint.host, endpoint.port, self._cfg["devices"]) != endpoint:
                raise ConfigError("스위치 주소를 다시 확인하세요.")
            candidate = copy.deepcopy(self._cfg)
            identifier = f"{display.observed.role.lower()}-{uuid.uuid4().hex}"
            candidate["devices"].append({
                "id": identifier, "name": display.display_name(endpoint.host),
                "host": endpoint.host, "port": endpoint.port, "protocol": "ssh",
                "role": display.observed.role, "platform": display.observed.platform, "model_label": display.model_label,
            })
            # RLock keeps the duplicate/revision checks and atomic save together.
            hold="account" if alternate else ("model" if display.observed.status!="verified" else None)
            if group_id is not None:
                if type(group_id) is not str or group_id and group_id not in {g["id"] for g in candidate["topology"]["groups"]}:
                    raise ConfigError("소속 그룹을 다시 확인하세요.")
                candidate["topology"]["membership"][identifier]=group_id or None
            saved = self.save(candidate, _reviewed_display=(identifier, display.observed),
                              _registration_hold=hold,_topology=group_id is not None)
            return next(d for d in saved["devices"] if d["id"] == identifier)

    def refresh_reviewed_switch_display(self, device_id, endpoint, observed, *, expected_revision):
        """Update cosmetic auto values for one already reviewed switch only.

        The caller must prove one owner-approved read on the exact trusted
        endpoint. Divergent or incomplete identities do not alter this row
        or grant authority for any model-specific commands.
        """
        from .switch_identity import SwitchIdentity, _display_text
        from .switch_registration_review import SwitchEndpoint

        if (type(device_id) is not str or type(endpoint) is not SwitchEndpoint
                or type(observed) is not SwitchIdentity or observed.status != "verified"):
            raise ConfigError("검증된 스위치 정보를 다시 확인하세요.")
        try:
            hostname, model = (_display_text(getattr(observed,key)) for key in ("hostname","model_name"))
        except ValueError:
            raise ConfigError("검증된 스위치 정보를 다시 확인하세요.") from None
        with self._lock:
            if type(expected_revision) is not int or expected_revision != self._review_revision:
                raise ConfigError("장비 설정이 바뀌었습니다. 정보를 다시 불러오세요.")
            matches = [d for d in self._cfg["devices"] if d["id"] == device_id]
            if len(matches) != 1:
                raise ConfigError("등록된 스위치를 다시 확인하세요.")
            old = matches[0]
            from .model_command_policy import model_identity_platform
            if (old["role"] != observed.role or old["slot"] or old["protocol"] != "ssh"
                    or (old["host"],old["port"]) != (endpoint.host,endpoint.port)
                    or model_identity_platform(old) != observed.platform or not hostname or not model
                    or (old.get("registration_hold")!="model" and
                        (not old.get("detected_model_label") or old["detected_model_label"] != model))):
                raise ConfigError("스위치 주소 또는 모델을 다시 확인하세요.")
            if old.get("detected_hostname") == hostname and old.get("registration_hold")!="model":
                return copy.deepcopy(old)
            saved = self.save(copy.deepcopy(self._cfg), _refreshed_display=(device_id,observed))
            return next(d for d in saved["devices"] if d["id"] == device_id)

    def delete_devices(self, rows, slots):
        """Compare exact selected snapshots; preserve all other current settings."""
        if (type(rows) is not list or len(rows)>5000 or type(slots) is not list
                or any(type(row) is not dict or not isinstance(row.get("id"),str) for row in rows)
                or any(type(slot) is not str or slot not in FIXED for slot in slots)
                or len({row["id"] for row in rows})!=len(rows)):
            raise ConfigError("삭제 대상을 확인하세요.")
        with self._lock:
            cfg=self.get()
            current={row["id"]:row for row in cfg["devices"]}
            if any(current.get(row["id"])!=row for row in rows):
                raise ConfigError("장비 목록이 변경되었습니다. 새로 확인하세요.")
            selected={row["id"] for row in rows}
            if any(row["slot"] in slots and row["id"] not in selected for row in current.values()):
                raise ConfigError("기본 장비가 등록되었습니다. 새로 확인하세요.")
            cfg["devices"]=[row for row in cfg["devices"] if row["id"] not in selected]
            cfg["removed_fixed_slots"]=sorted(set(cfg["removed_fixed_slots"])|set(slots))
            return self.save(cfg)

    def clear_account_hold(self, device_id, registration):
        with self._lock:
            cfg=self.get()
            row=next((d for d in cfg["devices"] if d["id"]==device_id),None)
            if (not row or row.get("registration_hold")!="account"
                    or self.account_target_revision(row)!=registration):
                raise ConfigError("장비가 변경되었습니다.")
            return self.save(cfg,_account_verified=device_id)
    def commit_driver_review(self, device_id, choice, *, expected_revision, exception_reentry):
        with self._lock:
            if expected_revision!=self._review_revision:
                raise ConfigError("장비 설정이 변경되었습니다.")
            cfg=self.get()
            row=next((d for d in cfg["devices"] if d["id"]==device_id),None)
            if row is None:raise ConfigError("장비를 다시 확인하세요.")
            row.update(choice)
            row["driver_platform_verified"]=True
            saved=self.save(cfg,_driver_review=(device_id,choice,exception_reentry))
            return next(d for d in saved["devices"] if d["id"]==device_id)

    def save_topology(self, proposed, expected):
        with self._lock:
            cfg=self.get()
            if cfg["topology"]!=expected:
                raise ConfigError("구성도가 변경되었습니다. 화면을 새로고침하세요.")
            try:
                cfg["topology"]=normalize_topology(proposed,cfg["devices"])
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            # Persist only layout. Normal settings revalidation may also
            # change unrelated internal fields and invalidate current review.
            self._replace_config(cfg,self._device_registrations)
            self._cfg=cfg
            self._write_backup(cfg)
            return copy.deepcopy(cfg)

    def save_settings_patch(self, before, after):
        """Apply only edits visible in the submitting Settings form.

        A polling snapshot or another window can change the roster after that
        form is rendered. Unchanged rows are not writes. Only the explicit
        delete_devices operation may remove a row from the Settings roster.
        """
        sections = {"devices", "schedule", "thresholds", "admin_clear", "ssh",
                    "remote", "report", "site_name", "retention_days"}
        row_fields = ("name", "host", "role", "port", "protocol", "enabled",
                      "device_type", "platform", "cluster", "cluster_primary",
                      "slot", "site", "model_label")
        if (type(before) is not dict or type(after) is not dict
                or set(before) != set(after) or not set(before) <= sections):
            raise ConfigError("설정 값을 확인하세요.")
        with self._lock:
            cfg = self.get()
            row_positions = []
            for section in before:
                if section == "devices":
                    if any(type(rows) is not list or len(rows)>5000 or any(
                            type(row) is not dict or type(row.get("id","")) is not str for row in rows)
                            for rows in (before[section], after[section])):
                        raise ConfigError("장비 설정을 확인하세요.")
                    previous = {d["id"]: normalize_device(d, i, loading=True)
                                for i, d in enumerate(before[section]) if d.get("id")}
                    if len(previous) != len(before[section]):
                        raise ConfigError("장비 ID를 확인하세요.")
                    current = {d["id"]: d for d in cfg["devices"]}
                    requested = {}
                    additions = []
                    submitted_order = []
                    for i, raw in enumerate(after[section]):
                        if not isinstance(raw, dict):
                            raise ConfigError("장비 설정을 확인하세요.")
                        identifier = raw.get("id")
                        if identifier in previous:
                            if identifier in requested:
                                raise ConfigError("장비 ID가 중복됩니다.")
                            requested[identifier] = raw
                            submitted_order.append(("existing", identifier))
                        elif identifier:
                            raise ConfigError("장비가 변경되었습니다.")
                        else:
                            submitted_order.append(("new", len(additions)))
                            additions.append(raw)
                    if requested.keys() != previous.keys():
                        raise ConfigError("장비 목록을 다시 확인하세요. 장비를 지우려면 ‘장비 삭제’를 사용하세요.")
                    for identifier, old in previous.items():
                        raw = requested[identifier]
                        now = current.get(identifier)
                        # Fixed-slot verified driver selection is a trusted
                        # property of the original endpoint, never client input.
                        proposed_raw = {**raw}
                        # Older forms omit controller display labels. Only an
                        # explicit empty label requests restoration of the default.
                        proposed_raw.setdefault("model_label", old.get("model_label"))
                        if old.get("driver_platform_verified") and all(raw.get(k)==old.get(k) for k in ("host","port","protocol","role")):
                            proposed_raw["driver_platform_verified"]=True
                        proposed = normalize_device(proposed_raw, 0)
                        if (proposed["protocol"] == "ssh" and proposed["port"] != 22
                                and any(proposed[k] != old[k] for k in ("protocol", "port", "host"))):
                            raise ConfigError("새 SSH 접속 대상은 22번 포트만 사용합니다.")
                        if old["host"] and not proposed["host"]:
                            raise ConfigError("등록된 장비의 접속 주소(IP)를 입력하세요.")
                        changed = {k: proposed.get(k) for k in row_fields
                                   if proposed.get(k) != old.get(k)}
                        restore = raw.get("restore_detected_hostname") is True
                        if not changed and not restore:
                            continue
                        if now is None or any(now.get(k) not in (old.get(k), v)
                                              for k, v in changed.items()):
                            raise ConfigError("장비가 변경되었습니다.")
                        # A changed target may not inherit a stale form's
                        # account/review authority.
                        if any(now.get(k) != old.get(k) for k in ("host","role","port","protocol","device_type","platform")):
                            raise ConfigError("장비가 변경되었습니다.")
                        now.update(changed)
                        if restore:
                            now["restore_detected_hostname"] = True
                    occupied = {d["slot"] for d in current.values() if d["slot"]}
                    for raw in additions:
                        added = normalize_device(raw, len(current))
                        if added["protocol"] == "ssh" and added["port"] != 22:
                            raise ConfigError("새 SSH 장비는 22번 포트만 사용합니다.")
                        if raw.get("slot") and raw["slot"] in occupied:
                            raise ConfigError("장비가 변경되었습니다.")
                    # Preserve old order and the same validation/identity
                    # retirement rules as the legacy complete settings save.
                    cfg["devices"] = list(current.values()) + additions
                    positions = {key:i for i,key in enumerate(current)}
                    row_positions = [positions.get(key) if kind=="existing" else len(current)+key
                                     for kind,key in submitted_order]
                elif isinstance(before[section], dict):
                    old, new = before[section], after[section]
                    if type(new) is not dict or not set(new) <= set(cfg[section]):
                        raise ConfigError("설정 값을 확인하세요.")
                    for key, value in new.items():
                        if value == old.get(key):
                            continue
                        if cfg[section].get(key) not in (old.get(key), value):
                            raise ConfigError("설정이 변경되었습니다.")
                        cfg[section][key] = value
                elif after[section] != before[section]:
                    if cfg[section] not in (before[section], after[section]):
                        raise ConfigError("설정이 변경되었습니다.")
                    cfg[section] = after[section]
            saved = self.save(cfg)
            return saved, [saved["devices"][i]["id"] if i is not None else None for i in row_positions]

    def save(self, new_cfg: dict[str, Any], *, _reviewed_display=None, _refreshed_display=None, _topology=False, _registration_hold=None, _driver_review=None, _account_verified=None) -> dict[str, Any]:
        with self._lock:
            previous = {d["id"]: d for d in self._cfg["devices"]}
            cfg = validate(new_cfg, previous_devices=previous)
            cfg.pop(_PRIVATE_DEVICE_REGISTRATION,None)  # never trust a browser/import-supplied identity
            cfg.pop(_PRIVATE_MODEL_OVERRIDES,None)
            cfg.pop(_PRIVATE_MODEL_REGISTRY,None)
            # This marker belongs to the installation, not the settings form.
            cfg.pop("onboarding", None)
            if self._cfg.get("onboarding") is True:
                if "enabled" not in new_cfg.get("schedule", {}):
                    cfg["schedule"]["enabled"] = False
                if not cfg["schedule"]["enabled"]:
                    cfg["onboarding"] = True
            # Retain old run IDs and baselines with the original device.
            # Renaming is cosmetic. A replacement endpoint starts fresh.
            # Ordinary browser saves cannot alter review-bound proposals, rules or private import intent.
            for field in ("model_metric_rules","portable_pending_models","portable_pending_devices","portable_source_ids","model_command_order","portable_reviewed_devices"):
                if field in self._cfg:cfg[field]=copy.deepcopy(self._cfg[field])
                else:cfg.pop(field,None)
            active_slots = {d["slot"] for d in cfg["devices"] if d["slot"]}
            removed_slots = {d["slot"] for d in previous.values() if d["slot"]} - active_slots
            cfg["removed_fixed_slots"] = sorted((set(cfg["removed_fixed_slots"])
                | set(self._cfg.get("removed_fixed_slots", ())) | removed_slots) - active_slots)

            removed_ids=set(self._cfg.get("removed_device_ids",()))
            removed_ids.update(set(previous)-{d["id"] for d in cfg["devices"]})
            for device, submitted in zip(cfg["devices"], new_cfg.get("devices") or ()):
                retired_reuse=device["id"] in removed_ids and device["id"] not in previous
                if retired_reuse:
                    device["id"]=f"{device['role'].lower()}-{uuid.uuid4().hex}"

                old = previous.get(device["id"])
                trusted_platform_review=_driver_review is not None and _driver_review[0]==device["id"]
                if not trusted_platform_review and not (old and old.get("driver_platform_verified") and
                        old["host"]==device["host"] and old["port"]==device["port"]):
                    device.pop("driver_platform_verified",None)
                    if device["slot"] and device["role"]=="BB":device["platform"]=FIXED[device["slot"]]["platform"]
                same_endpoint = old is not None and _registration_fingerprint(device) == _registration_fingerprint(old)
                reviewed = (_reviewed_display[1] if _reviewed_display is not None
                            and old is None and device["id"] == _reviewed_display[0]
                            and device["role"] == _reviewed_display[1].role else None)
                if (_refreshed_display is not None and same_endpoint and device["role"] == _refreshed_display[1].role
                        and device["id"] == _refreshed_display[0]):
                    reviewed = _refreshed_display[1]
                driver_verified=(_driver_review is not None and _driver_review[0]==device["id"]
                                 and device["platform"]==_driver_review[1]["platform"]
                                 and device["device_type"]==_driver_review[1]["device_type"])
                driver_change=bool(old and old["host"]==device["host"] and old["role"]==device["role"]
                    and (old["platform"],old["device_type"])!=(device["platform"],device["device_type"]))
                if driver_verified:
                    device.pop("driver_review_required",None)
                    pending=cfg.get("portable_pending_devices",{}).get(device["id"])
                    if pending:
                        from .portable_config import consume_pending_device
                        # The same transport test verified the exact account.
                        # An exception requiring re-entry is not yet ready.
                        result=consume_pending_device(cfg,device,
                            verified_target=tuple(device[k] for k in ("host","port","protocol","role")),
                            verified_driver=(device["platform"],device["device_type"]),
                            account_verified=not _driver_review[2])
                        for field in ("portable_pending_devices","portable_reviewed_devices"):
                            if field in result:cfg[field]=result[field]
                        if device["id"] in cfg.get("portable_pending_devices",{}):device["driver_review_required"]=True
                        device["enabled"]=False
                    if _driver_review[2]:
                        device["enabled"]=False
                elif (device.get("driver_review_required") or driver_change
                      or old and old.get("driver_review_required")):
                    device["driver_review_required"]=True
                    device["enabled"]=False
                device.pop("registration_hold",None)
                hold=old.get("registration_hold") if old and old["host"]==device["host"] and old["port"]==device["port"] else None
                if reviewed is not None and _reviewed_display is not None:
                    hold=_registration_hold
                elif reviewed is not None and hold=="model":
                    hold=None
                if driver_verified and _driver_review[2]:
                    hold="account"
                if _account_verified==device["id"] and hold=="account":
                    hold=None if old.get("detected_model_label") else "model"
                    device["enabled"]=False

                if retired_reuse:
                    hold="account"
                    device["enabled"]=False
                if hold:
                    if old and device["enabled"]:
                        raise ConfigError("먼저 장비 모델 또는 접속 계정을 확인하세요.")
                    device["registration_hold"]=hold
                    device["enabled"]=False
                for key, field in (("detected_model_label", "model_name"), ("detected_hostname", "hostname")):
                    device.pop(key, None)
                    if reviewed is not None:
                        from .switch_identity import _display_text

                        if detected := _display_text(getattr(reviewed, field)):
                            device[key] = detected
                    elif same_endpoint and old.get(key):
                        device[key] = old[key]
                if submitted.get("restore_detected_hostname") is True:
                    if not same_endpoint or device["slot"]:
                        raise ConfigError("자동 호스트명을 복원하려면 등록된 스위치 주소를 유지하세요.")
                    device["name"] = (device.get("detected_hostname") or device["host"])[:40]
                # These display labels are never used as model/command authority.
                # Keep only cosmetic metadata on the same endpoint. Older
                # settings forms omit the field; explicit null clears it.
                if old and old.get("model_label"):
                    if _registration_fingerprint(device) != _registration_fingerprint(old):
                        if submitted.get("model_label") == old["model_label"]:
                            device.pop("model_label", None)
                    elif "model_label" not in submitted:
                        device["model_label"] = old["model_label"]
                if old and (old["host"].casefold() != device["host"].casefold()
                            or old["role"] != device["role"]):
                    device["id"] = f"{device['role'].lower()}-{uuid.uuid4().hex}"
            # A changed endpoint is a different registration, not just a
            # display label change; do not reconnect historical account IDs.
            removed_ids.update(set(previous)-{d["id"] for d in cfg["devices"]})
            cfg["removed_device_ids"]=sorted(removed_ids)
            cfg["topology"]=normalize_topology(cfg["topology"] if _topology else self._cfg["topology"],cfg["devices"])
            registrations = _advance_device_registrations(cfg["devices"], self._device_registrations)
            catalog=self._model_registry.current_links({k:v[1] for k,v in registrations.items()})
            self._replace_config(cfg,registrations,registry=catalog)
            self._model_registry=catalog
            self._device_registrations = registrations
            self._enabled_device_ids = frozenset(d["id"] for d in cfg["devices"] if d["enabled"])
            self._cfg = cfg
            self._review_revision += 1
            self._write_backup(cfg)
        return copy.deepcopy(cfg)
