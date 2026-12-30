"""설정 파일(config/config.json) 읽기·검증·저장. 비밀번호는 여기에 저장하지 않습니다."""

from __future__ import annotations

import copy
import ipaddress
import json
import math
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


def normalize_device(raw: dict[str, Any], index: int) -> dict[str, Any]:
    role = str(raw.get("role", "")).upper()
    if role not in ROLES:
        raise ConfigError(f"{index + 1}번째 장비: 역할은 BB / MM / WLC 중 하나여야 합니다.")
    host = str(raw.get("host", "")).strip()
    if not host:
        raise ConfigError(f"{index + 1}번째 장비: 접속 주소(IP)를 입력하세요.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):
            raise ConfigError(f"{index + 1}번째 장비: '{host}'는 올바른 IP나 호스트명이 아닙니다.")
    name = str(raw.get("name", "")).strip() or host
    # 새 장비: 이름이 한글이면 영문 ID가 겹칠 수 있어 역할+IP로 만듦(예: bb-192-0-2-50)
    dev_id = str(raw.get("id", "")).strip() or re.sub(r"[^a-z0-9]+", "-", f"{role}-{host}".lower()).strip("-")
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
        platform = fx["platform"] if fx else "comware"     # 서울·태평·개발망 = ArubaOS-Switch
        if platform not in ("comware", "aos-s"):
            platform = "aos-s" if any(k in device_type for k in ("procurve", "osswitch")) else "comware"
        # OS를 직접 고른 경우 서로 맞지 않는 예전 장비 종류(device_type) 지정은 버림
        if (platform == "aos-s" and "comware" in device_type) or \
                (platform == "comware" and any(k in device_type for k in ("procurve", "osswitch"))):
            device_type = ""
    try:
        port = int(raw.get("port", 23 if protocol == "telnet" else 22))
    except (TypeError, ValueError):
        raise ConfigError(f"{name}: 포트는 숫자여야 합니다.")
    if not 1 <= port <= 65535:
        raise ConfigError(f"{name}: 포트는 1~65535 범위여야 합니다.")
    cred = "shared"
    return {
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


def validate(cfg: dict[str, Any], *, loading: bool = False) -> dict[str, Any]:
    raw_ssh = dict((cfg or {}).get("ssh") or {})
    cfg = _merge(DEFAULTS, cfg)
    devices = [normalize_device(d, i) for i, d in enumerate(cfg.get("devices") or [])]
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
        raise ConfigError("관리자 확인 지우기 명령 설정을 확인하세요.")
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
    rep["open_after"] = bool(rep.get("open_after", True))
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


class ConfigStore:
    """설정 파일(프로그램 폴더\\config\\config.json).
    backup=True: 저장할 때마다 PC 사용자 폴더에도 사본(장비 IP 등, Windows 암호화)을 남기고,
    새 버전을 다른 폴더에 받아 설정 파일이 없으면 그 사본으로 자동 복원합니다."""

    def __init__(self, path: Path, backup: bool = False) -> None:
        self.path = path
        self.backup = backup
        self.restored = False
        self._lock = threading.Lock()
        self._cfg = self._load()

    def backup_path(self) -> Path | None:
        d = state_dir() if self.backup else None
        return d / BACKUP_NAME if d else None

    def _write_backup(self, cfg: dict[str, Any]) -> None:
        bp = self.backup_path()
        if not bp:
            return
        try:
            from .secure import protect_text

            bp.parent.mkdir(parents=True, exist_ok=True)
            tmp = bp.with_suffix(".tmp")
            tmp.write_text(protect_text(json.dumps(cfg, ensure_ascii=False)), encoding="utf-8")
            tmp.replace(bp)
        except Exception as exc:  # pragma: no cover - 백업 실패는 저장을 막지 않음
            import logging
            logging.getLogger("netcheck").warning("설정 사본 저장 실패: %s", exc)

    def _read_backup(self) -> dict[str, Any] | None:
        bp = self.backup_path()
        if not bp or not bp.exists():
            return None
        try:
            from .secure import unprotect_text

            text, _ = unprotect_text(bp.read_text(encoding="utf-8").strip())
            return validate(json.loads(text), loading=True)
        except Exception as exc:
            import logging
            logging.getLogger("netcheck").warning("설정 사본을 읽지 못했습니다: %s", exc)
            return None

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
            example = self.path.with_name("config.example.json")
            raw = json.loads(example.read_text(encoding="utf-8")) if example.exists() else {}
            cfg = validate(raw)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            return cfg
        cfg = validate(json.loads(self.path.read_text(encoding="utf-8-sig")), loading=True)
        if cfg["devices"] and self.backup_path() and not self.backup_path().exists():
            self._write_backup(cfg)                   # 예전 버전에서 넘어온 설정도 바로 사본 남김
        return cfg

    def get(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._cfg)

    def save(self, new_cfg: dict[str, Any]) -> dict[str, Any]:
        cfg = validate(new_cfg)
        with self._lock:
            # Retain old run IDs and baselines with the original device.
            # Renaming is cosmetic. A replacement endpoint starts fresh.
            previous = {d["id"]: d for d in self._cfg["devices"]}
            for device in cfg["devices"]:
                old = previous.get(device["id"])
                if old and (old["host"].casefold() != device["host"].casefold()
                            or old["role"] != device["role"]):
                    device["id"] = f"{device['role'].lower()}-{uuid.uuid4().hex}"
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.path)
            self._cfg = cfg
        self._write_backup(cfg)
        return copy.deepcopy(cfg)
