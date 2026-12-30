"""ArubaOS-Switch(예: Aruba 3810M JL074A/JL075A, KB.16.x) 백본 출력 해석.

서초 백본(HPE Comware)과 명령·출력이 달라 따로 해석하고, 결과는 Comware 해석과 **같은 모양**으로 돌려줘
판정(evaluate)·엑셀·화면을 그대로 씁니다.

    show cpu                   → CPU 1 sec / 5 sec / 1 min 평균, 'from 300 sec ago'(5분)
    show system                → 소프트웨어 버전, 가동시간, 메모리(바이트 → KB로 환산)
    show interfaces brief      → 포트 Up/Down
    show lacp                  → 트렁크(Trk)별 LACP 포트 상태
    show ip ospf neighbor      → OSPF 인접
    show vrrp                  → VRRP 상태
    show system power-supply   → 전원
    show system fans           → 팬
    show logging -r            → 이벤트 로그(최근순) — 해석은 parsers.parse_logbuffer 가 함께 처리
"""

from __future__ import annotations

import re
from typing import Any

from .parsers import UNIT_SECONDS, VRRP_STATES, clean, valid_ip

PLATFORM = "aos-s"


def _int(s: str) -> int | None:
    try:
        return int(s.replace(",", ""))
    except (ValueError, AttributeError):
        return None


def parse_cpu(text: str) -> dict[str, Any] | None:
    """show cpu → 출력에 있는 시간대별 사용률과 슬롯별 사용률."""
    body = clean(text)
    out: dict[str, Any] = {}
    for num, unit, val in re.findall(r"(\d+)\s*(sec|min)\s*ave\s*:\s*(\d+(?:\.\d+)?)\s*percent", body, re.I):
        secs = int(num) * (60 if unit.lower() == "min" else 1)
        key = {1: "1s", 5: "5s", 60: "1m"}.get(secs)
        if key:
            out[key] = float(val)
    m = re.search(r"(\d+(?:\.\d+)?)\s*percent\s+busy\s*,\s*from\s+(\d+)\s*sec", body, re.I)
    if m and int(m.group(2)) >= 240:
        out["5m"] = float(m.group(1))
    if not out:
        m = re.search(r"CPU\s+Util\s*\(%\)\s*:\s*(\d+(?:\.\d+)?)", body, re.I)   # show system 의 순간값
        if not m:
            return None
        out = {"5s": float(m.group(1))}
    slot = {"slot": "1", "5s": out.get("5s"), "1m": out.get("1m"), "5m": out.get("5m")}
    out["slots"] = [slot]
    return out


def parse_uptime(text: str) -> int | None:
    m = re.search(r"Up\s*Time\s*:\s*([^\n]+?)(?:\s{2,}\S.*)?$", clean(text), re.I | re.M)
    if not m:
        return None
    total, found = 0, False
    for num, unit in re.findall(r"(\d+)\s*(years?|weeks?|days?|hours?|hrs?|minutes?|mins?|seconds?|secs?)", m.group(1), re.I):
        key = unit.lower().rstrip("s")
        key = {"hr": "hour"}.get(key, key)
        total += int(num) * UNIT_SECONDS.get(key, 0)
        found = True
    return total if found else None


def parse_system(text: str) -> dict[str, Any]:
    """show system → {'version','uptime','mem'(parse_mem 결과)}."""
    body = clean(text)
    info: dict[str, Any] = {}
    m = re.search(r"Software\s+revision\s*:\s*(\S+)", body, re.I)
    if m:
        info["version"] = m.group(1)
    info["uptime"] = parse_uptime(body)
    info["mem"] = parse_mem(body)
    return info


def parse_mem(text: str) -> dict[str, Any] | None:
    """show system 의 'Memory - Total : 바이트' / '- Free : 바이트' (스택이면 멤버별).
    → Comware와 같은 모양(KB 단위). 여유가 가장 적은 멤버 기준."""
    body = clean(text)
    parts = re.split(r"(?im)^\s*Member\s*:?\s*(\d+)\s*$", body)
    chunks = [("1", body)] if len(parts) == 1 else list(zip(parts[1::2], parts[2::2]))
    slots = []
    for slot, chunk in chunks:
        m = re.search(r"Memory\s*-\s*Total\s*:\s*([\d,]+)", chunk, re.I)
        if not m:
            continue
        rest = chunk[m.end():]
        f = re.search(r"(?:-\s*)?Free\s*:\s*([\d,]+)", rest, re.I)   # Memory 다음 첫 Free(뒤의 Buffers Free 아님)
        total_b, free_b = _int(m.group(1)), _int(f.group(1)) if f else None
        if not total_b or total_b < 1024 or free_b is None or free_b > total_b:
            return None
        total, free = total_b // 1024, free_b // 1024
        ratio = round(free / total * 100, 1)
        slots.append({"slot": slot, "total_kb": total, "used_kb": total - free, "free_kb": free, "free_ratio": ratio,
                      "unit_note": "장비 표시는 바이트(KB로 환산)"})
    if not slots:
        return None
    tight = min(slots, key=lambda x: x["free_ratio"] if x["free_ratio"] is not None else 101)
    return {"free_ratio": tight["free_ratio"], "used_pct": round(100 - tight["free_ratio"], 1),
            "total_kb": tight["total_kb"], "used_kb": tight["used_kb"], "free_kb": tight["free_kb"], "slots": slots}


def parse_port_errors(text: str) -> dict[str, int]:
    """show interfaces(포트 카운터 표) → {포트: Errors Rx}.
    '  Port  Total Bytes  Total Frames  Errors Rx  Drops Tx  Flow Ctrl  Bcast Limit' 표의 세 번째 숫자 열."""
    out: dict[str, int] = {}
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*([A-Za-z]{0,3}\d+(?:/[A-Za-z]?\d+)*|Trk\d+)\s+([\d,]+)\s+([\d,]+)\s+([\d,]+)\s+([\d,]+)\b", line)
        if m:
            v = _int(m.group(4))
            if v is not None:
                out[m.group(1)] = v
    return out


def parse_interfaces(text: str) -> dict[str, str]:
    """show interfaces brief → {포트: UP/DOWN/ADM}. 관리자가 끈 포트(Enabled No)는 ADM."""
    out: dict[str, str] = {}
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*([A-Za-z]{0,3}\d+(?:/[A-Za-z]?\d+)*|Trk\d+)\s+.*?\|\s*(?:Yes|No)\s+(Yes|No)\s+(Up|Down)\b",
                     line, re.I)
        if m:
            out[m.group(1)] = "ADM" if m.group(2).lower() == "no" else m.group(3).upper()
    return out


def parse_lacp(text: str) -> dict[str, dict[str, int]]:
    """show lacp → {Trk: {selected, unselected}} (포트 Up + LACP Success = selected)."""
    out: dict[str, dict[str, int]] = {}
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*(\S+)\s+(Active|Passive)\s+(Trk\d+)\s+(\S+)\s+(\S+)\s+(\S+)", line, re.I)
        if not m:
            continue
        g = out.setdefault(m.group(3), {"selected": 0, "unselected": 0})
        if m.group(4).lower() == "up" and m.group(6).lower() == "success":
            g["selected"] += 1
        else:
            g["unselected"] += 1
    return out


_OSPF_STATES = {"FULL": "Full", "2WAY": "2-Way", "2-WAY": "2-Way", "INIT": "Init", "DOWN": "Down", "ATTEMPT": "Attempt",
                "EXSTART": "ExStart", "EXCHANGE": "Exchange", "LOADING": "Loading"}


def parse_ospf(text: str, *, include_unreadable: bool = False) -> list[dict[str, str]]:
    """show ip ospf neighbor → [{router_id, address, state, interface, area}] (Comware 해석과 같은 키)."""
    peers = []
    for line in clean(text).split("\n"):
        toks = line.split()
        if len(toks) < 4 or not valid_ip(toks[0]):
            continue
        index = next((i for i, t in enumerate(toks[1:], 1) if t.upper().split("/")[0] in _OSPF_STATES), None)
        addr = next((t for t in toks[1:] if valid_ip(t)), "")
        if index is None:
            if include_unreadable and addr:
                peers.append({"router_id": toks[0], "address": addr, "state": "", "interface": addr, "area": ""})
            continue
        name, _, suffix = toks[index].upper().partition("/")
        state = _OSPF_STATES[name]
        # NbIfState describes the neighbor, never our local role.
        role = suffix or toks[index-1].upper()
        peer = {"router_id": toks[0], "address": addr, "state": state, "interface": addr, "area": ""}
        if role in ("DR", "BDR", "DROTHER", "P2P", "P-2-P", "POINT-TO-POINT"):
            peer["neighbor_role"] = role
        peers.append(peer)
    return peers


def parse_vrrp(text: str, *, include_unreadable: bool = False) -> list[dict[str, str]]:
    """show vrrp → [{interface:'VlanN', vrid, state, priority}] (Comware 해석과 같은 키)."""
    groups: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*VLAN\s*ID\s*:\s*(\d+)", line, re.I)
        if m:
            cur = {"interface": f"Vlan{m.group(1)}", "vrid": "", "state": "", "priority": ""}
            groups.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^\s*Virtual\s+Router\s+ID\s*:\s*(\d+)", line, re.I)
        if m:
            cur["vrid"] = m.group(1)
            continue
        m = re.match(r"^\s*(?:Virtual\s+Router\s+)?State\s*:\s*(\w+)", line, re.I)
        if m and not cur["state"]:
            st = m.group(1).capitalize()
            cur["state"] = {"Init": "Initialize"}.get(st, st)
            continue
        m = re.match(r"^\s*(?:Configured\s+|Current\s+)?Priority\s*:\s*(\d+)", line, re.I)
        if m and not cur["priority"]:
            cur["priority"] = m.group(1)
    return [g for g in groups if g["vrid"] and (include_unreadable or g["state"] in VRRP_STATES)]


def _hw_state(raw: str) -> str:
    s = raw.lower()
    if "not present" in s or "absent" in s:
        return "Absent"
    if any(k in s for k in ("fail", "fault", "error", "abnormal", "not ok", "not normal")):
        return "Fault"
    if re.fullmatch(r"(?:fan\s+)?(?:powered|ok|normal)", s.strip()):
        return "Normal"
    return raw.strip().capitalize() or "Unknown"


def parse_power(text: str) -> list[dict[str, str]]:
    """show system power-supply → [{slot,id,state(Normal/Absent/Fault),line}]."""
    items = []
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*(?:(\d+)/)?(\d+)\s+.*?\b(Powered|Not\s+Present|Off|Not\s*Supply|Failed|Fault\w*|Permanent\s+Failure|Aux\s+Failed)\b", line, re.I)
        if m:
            items.append({"slot": m.group(1) or "", "id": m.group(2), "state": _hw_state(m.group(3)), "line": line.strip()})
    return items


def parse_fans(text: str) -> list[dict[str, str]]:
    """show system fans → [{slot,id,state,line}]  예: 'Sys-1  | Fan OK  | 0'."""
    items = []
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*((?:\d+/)?(?:Sys|PS|Fan)-?\d+)\s*\|\s*([^|]+?)\s*\|\s*(\d+)", line, re.I)
        if m:
            items.append({"slot": "", "id": m.group(1), "state": _hw_state(m.group(2)), "line": line.strip()})
    return items
