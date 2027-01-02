"""장비 명령 출력 파서.

모든 파서는 예외를 던지지 않고, 해석에 실패하면 None 또는 빈 결과를 돌려줍니다.
'해석 실패'는 장비 장애가 아니라 '확인 불가'로 다뤄야 하기 때문입니다.
"""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Any

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)?")
PAGER_RE = re.compile(r"(?:-{2,}\s*more\s*-{2,}|<-+\s*more\s*-+>|press any key to continue)", re.I)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
ERROR_LINE_RE = re.compile(
    r"^\s*(?:%\s*(?:unrecognized|invalid|incomplete|ambiguous|too many|wrong|unknown)|"
    r"invalid input|parse error|unknown command|% ?error)",
    re.I | re.M,
)
DENIED_RE = re.compile(
    r"^\s*(?:%\s*)?(?:error\s*:\s*)?(?:(?:permission|access)\s+denied\b|"
    r"(?:command\s+)?authori[sz]ation\s+(?:failed|denied|failure)\b|"
    r"(?:you\s+are\s+|user\s+is\s+|command\s+)?not\s+(?:authori[sz]ed|permitted|allowed)\b|"
    r"insufficient\s+(?:privileges?|permissions?|rights)\b|unauthori[sz]ed\b)",
    re.I | re.M,
)
PENDING_CONFIRMATION_RE = re.compile(
    r"(?:[\[(]\s*(?:y(?:es)?\s*/\s*n(?:o)?|n(?:o)?\s*/\s*y(?:es)?|confirm)\s*[\])]|"
    r"\b(?:continue|proceed|are you sure)\s*\?)\s*[:?]?\s*$", re.I,
)


# --------------------------------------------------------------------------- 공통

def clean(text: str | bytes | None) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    text = ANSI_RE.sub("", text)
    if "\b" in text:
        out: list[str] = []
        for ch in text:
            if ch == "\b":
                if out:
                    out.pop()
            else:
                out.append(ch)
        text = "".join(out)
    text = PAGER_RE.sub("", text)
    return "\n".join(line.rstrip() for line in text.split("\n"))


def looks_like_error(text: str) -> bool:
    """거부 또는 추가 확인 대기 중인 응답은 명령 성공으로 사용할 수 없습니다."""
    body = clean(text)
    if not body.strip():
        return False
    lines = [l for l in body.split("\n") if l.strip()]
    if DENIED_RE.search(body) or PENDING_CONFIRMATION_RE.search(lines[-1]):
        return True
    # 짧은 출력에서 오류 문구가 보이면 거부로 판단
    return bool(ERROR_LINE_RE.search(body)) and len(lines) <= 6


def valid_ip(value: str) -> str | None:
    m = IPV4_RE.search(value or "")
    if not m:
        return None
    try:
        return str(ipaddress.IPv4Address(m.group(0)))
    except ValueError:
        return None


def to_int(value: str) -> int | None:
    v = (value or "").strip().replace(",", "")
    return int(v) if v.isdigit() and len(v) < 19 else None


def _norm(label: str) -> str:
    return re.sub(r"[\s_\-()]+", "", label).casefold()


SEPARATOR_RE = re.compile(r"^[\s\-=+]+$")
PROMPT_RE = re.compile(r"^\s*(?:\([^)]*\)\s*(?:\[[^\]]*\]\s*)?[#>]|<[^>]+>|\[[^\]]+\]|[\w.\-]+\s*[#>])\s*$")


def parse_table(
    text: str,
    aliases: dict[str, tuple[str, ...]],
    required: tuple[str, ...],
) -> list[dict[str, str]]:
    """고정 폭 표를 해석합니다. 머리글 바로 아래 '----' 구분선이 있으면 그 폭을 우선 사용합니다."""
    lines = clean(text).split("\n")
    lookup = {_norm(a): canon for canon, names in aliases.items() for a in names}
    for idx, line in enumerate(lines):
        if not line.strip() or len(line) > 4000:
            continue
        segs = [(m.group(0), m.start()) for m in re.finditer(r"\S+(?: \S+)*", line)]
        mapped: list[tuple[str, int]] = []
        seen: set[str] = set()
        for label, start in segs:
            canon = lookup.get(_norm(label))
            if canon and canon not in seen:
                mapped.append((canon, start))
                seen.add(canon)
        if not set(required).issubset(seen):
            # 머리글 사이가 공백 1칸인 표(예: 'Type IPv4 Address    Priority Connection-Type STATUS')
            hits = []
            for canon, names in aliases.items():
                best = None
                for a in sorted(names, key=len, reverse=True):
                    m = re.search(r"(?<![A-Za-z0-9-])" + re.escape(a) + r"(?![A-Za-z0-9-])", line, re.I)
                    if m:
                        best = m.start()
                        break
                if best is not None:
                    hits.append((canon, best))
            if not set(required).issubset({c for c, _ in hits}):
                continue
            hits.sort(key=lambda x: x[1])
            mapped = hits
            segs = [(c, s) for c, s in hits]
            seen = {c for c, _ in hits}

        # 열 시작 위치: 구분선이 있으면 구분선 기준
        all_starts = [s for _, s in segs]
        body_start = idx + 1
        if body_start < len(lines) and SEPARATOR_RE.match(lines[body_start] or " ") and "-" in lines[body_start]:
            dash_starts = [m.start() for m in re.finditer(r"[-=]+", lines[body_start])]
            if len(dash_starts) >= len(segs):
                remap = {}
                for _, s in segs:
                    remap[s] = min(dash_starts, key=lambda d: abs(d - s))
                all_starts = [remap[s] for s in all_starts]
                mapped = [(c, remap[s]) for c, s in mapped]
            body_start += 1
        all_starts = sorted(set(all_starts))

        rows: list[dict[str, str]] = []
        for raw in lines[body_start:]:
            if not raw.strip() or SEPARATOR_RE.match(raw) or PROMPT_RE.match(raw):
                continue
            if re.match(r"^\s*(?:total|number of|entries|displayed)\b", raw, re.I):
                continue
            row: dict[str, str] = {}
            for canon, start in mapped:
                nxt = [s for s in all_starts if s > start]
                end = nxt[0] if nxt else len(raw)
                # 값이 다음 열로 넘쳐 들어간 경우 단어 경계까지 확장
                while end < len(raw) and raw[end - 1] != " " and raw[end] != " ":
                    end += 1
                b = start
                while 0 < b < len(raw) and raw[b - 1] != " " and raw[b] != " ":
                    b += 1
                row[canon] = raw[b:end].strip()
            row["_line"] = raw.strip()
            rows.append(row)
        return rows
    return []


# --------------------------------------------------------------------------- 공용 지표

UNIT_SECONDS = {"year": 31536000, "week": 604800, "day": 86400, "hour": 3600, "hr": 3600, "minute": 60, "min": 60, "second": 1, "sec": 1}


def parse_uptime(text: str) -> int | None:
    body = clean(text)
    m = re.search(r"uptime\s+is\s+([^\n]+)", body, re.I)
    if not m:
        return None
    total = 0
    found = False
    for num, unit in re.findall(r"(\d+)\s*(years?|weeks?|days?|hours?|hrs?|minutes?|mins?|seconds?|secs?)", m.group(1), re.I):
        key = unit.lower().rstrip("s")
        total += int(num) * UNIT_SECONDS.get(key, 0)
        found = True
    return total if found else None


def parse_version(text: str) -> dict[str, str]:
    body = clean(text)
    info: dict[str, str] = {}
    m = re.search(r"MODEL:\s*([^)\s,]+)\)?,?\s*Version\s+([\w.\-]+)", body, re.I)
    if m:
        info["model"], info["version"] = m.group(1), m.group(2)
        return info
    m = re.search(r"Comware Software,\s*Version\s+([\d.]+)(?:,\s*(?:Release|ESS)\s+(\w+))?", body, re.I)
    if m:
        info["version"] = m.group(1) + (f" R{m.group(2)}" if m.group(2) else "")
    m = re.search(r"^\s*((?:HPE?|H3C)\s+.+?)\s+(?:Switch\s+)?uptime is", body, re.I | re.M)
    if m:
        info["model"] = m.group(1).strip()
    if "version" not in info:
        m = re.search(r"\bVersion\s+([\w.\-]+)", body)
        if m:
            info["version"] = m.group(1)
    return info


# --------------------------------------------------------------------------- CPU / 메모리

PCT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")


def parse_cpu_comware(text: str) -> dict[str, Any] | None:
    """show cpu summary / display cpu-usage summary / display cpu-usage
    → {'5s','1m','5m': 슬롯 중 최대값, 'slots': [{'slot','5s','1m','5m'}]}"""
    body = clean(text)
    slots: list[dict[str, Any]] = []
    in_table = False
    for line in body.split("\n"):
        low = line.lower()
        if re.search(r"5\s*sec", low) and re.search(r"1\s*min", low) and re.search(r"5\s*min", low):
            in_table = True  # 요약표 머리글: Slot CPU Last 5 sec Last 1 min Last 5 min
            continue
        if in_table:
            pcts = PCT_RE.findall(line)
            if len(pcts) >= 3:
                label = PCT_RE.sub("", line).split()
                slots.append({"slot": "/".join(t for t in label if t not in ("-",)) or str(len(slots) + 1),
                              "5s": float(pcts[-3]), "1m": float(pcts[-2]), "5m": float(pcts[-1])})
            elif line.strip() and not SEPARATOR_RE.match(line):
                in_table = bool(PCT_RE.search(line))
    if not slots:
        # 상세 형식: "Slot 1 CPU 0 CPU usage:" 아래 "6% in last 5 seconds"
        cur: dict[str, Any] | None = None
        labels = {"5s": r"5\s*sec(?:ond)?s?", "1m": r"1\s*min(?:ute)?s?", "5m": r"5\s*min(?:ute)?s?"}
        for line in body.split("\n"):
            m = re.search(r"slot\s+(\d+)(?:\s+cpu\s+(\d+))?", line, re.I)
            if m and "usage" in line.lower():
                cur = {"slot": m.group(1) + (f"/{m.group(2)}" if m.group(2) else "")}
                slots.append(cur)
                continue
            for key, lab in labels.items():
                v = re.search(rf"(\d+(?:\.\d+)?)\s*%\s*in\s+last\s+{lab}\b", line, re.I) or \
                    re.search(rf"\b{lab}\s*[:=]\s*(\d+(?:\.\d+)?)\s*%", line, re.I)
                if v:
                    if cur is None:
                        cur = {"slot": "1"}
                        slots.append(cur)
                    cur.setdefault(key, float(v.group(1)))
        slots = [x for x in slots if any(k in x for k in ("5s", "1m", "5m"))]
    if not slots:
        return None
    out: dict[str, Any] = {"slots": slots}
    for key in ("5s", "1m", "5m"):
        vals = [x[key] for x in slots if key in x]
        if vals:
            out[key] = max(vals)
    return out


def _num(tok: str) -> float | None:
    m = re.match(r"^(\d+(?:\.\d+)?)%?$", tok.replace(",", ""))
    value = float(m.group(1)) if m else None
    return value if value is not None and math.isfinite(value) else None


def parse_mem_comware(text: str) -> dict[str, Any] | None:
    """show memory summary / display memory summary / display memory
    → {'used_pct','free_ratio','total_kb','used_kb','free_kb', 'slots': [...]} (여유가 가장 적은 슬롯 기준)"""
    body = clean(text)
    slots: list[dict[str, Any]] = []
    header: list[str] | None = None
    cur_slot = ""
    for line in body.split("\n"):
        toks = line.split()
        if not toks:
            continue
        m = re.match(r"^\s*slot\s+(\d+)\s*:?\s*$", line, re.I)
        if m:
            cur_slot = m.group(1)
            continue
        names = [re.sub(r"[^a-z]", "", t.lower()) for t in toks]
        if "total" in names and "free" in names:
            header = names
            continue
        if header is None:
            continue
        if toks[0].lower().startswith("mem"):
            values, cols, slot = toks[1:], [h for h in header if h != "slot"], cur_slot or "1"
        elif header[0] == "slot" and re.match(r"^\d+(/\d+)*$", toks[0]):
            values, cols, slot = toks[1:], header[1:], toks[0]
        else:
            continue
        row = {c: _num(v) for c, v in zip(cols, values)}
        if row.get("total") is None or row.get("free") is None:
            return None
        total, free = row["total"], row["free"]
        used = row.get("used") if row.get("used") is not None else total - free
        if total <= 0 or free > total or not 0 <= used <= total:
            return None
        ratio = row.get("freeratio")
        if ratio is None:
            ratio = round(free / total * 100, 1)
        if not 0 <= ratio <= 100:
            return None
        slots.append({"slot": slot, "total_kb": int(total), "used_kb": int(used), "free_kb": int(free), "free_ratio": ratio})
    if not slots:
        ratios = [float(v) for v in re.findall(r"free\s*ratio\s*[:=]?\s*(\d+(?:\.\d+)?)\s*%", body, re.I)]
        if ratios:
            if any(value > 100 for value in ratios):
                return None
            free = min(ratios)
            return {"free_ratio": free, "used_pct": round(100 - free, 1), "slots": []}
        m = re.search(r"Total\s+(\d+)\s+Used\s+(\d+)", body, re.I)
        if m:
            t, u = to_int(m.group(1)), to_int(m.group(2))
            if not t or u is None or u > t:
                return None
            r = round((t - u) / t * 100, 1)
            return {"free_ratio": r, "used_pct": round(100 - r, 1), "total_kb": t, "used_kb": u, "free_kb": t - u,
                    "slots": [{"slot": "1", "total_kb": t, "used_kb": u, "free_kb": t - u, "free_ratio": r}]}
        return None
    tight = min(slots, key=lambda x: x["free_ratio"] if x["free_ratio"] is not None else 101)
    return {"free_ratio": tight["free_ratio"], "used_pct": round(100 - tight["free_ratio"], 1),
            "total_kb": tight["total_kb"], "used_kb": tight["used_kb"], "free_kb": tight["free_kb"], "slots": slots}


def parse_cpu_aruba(text: str) -> dict[str, float] | None:
    """show cpu / show cpuload → user, system, idle (%)."""
    body = clean(text)
    def grab(name: str) -> float | None:
        m = re.search(rf"\b{name}\s*[:=]?\s*(\d+(?:\.\d+)?)\s*%", body, re.I)
        return float(m.group(1)) if m else None
    user, system, idle = grab("user"), grab("system"), grab("idle")
    if user is None or system is None:
        return None
    if idle is None:
        idle = round(max(0.0, 100 - user - system), 1)
    return {"user": user, "system": system, "idle": idle, "1m": round(100 - idle, 1)}


def parse_mem_aruba(text: str) -> dict[str, float] | None:
    """show memory → Memory (Kb): total: X, used: Y, free: Z."""
    body = clean(text)
    m = re.search(r"total\s*:?\s*(\d+)\s*,?\s*used\s*:?\s*(\d+)\s*,?\s*free\s*:?\s*(\d+)", body, re.I)
    if not m:
        return None
    total, used, free = (to_int(x) for x in m.groups())
    if not total or used is None or free is None or used > total or free > total:
        return None
    pct = round(used / total * 100, 1)
    return {"total_kb": total, "used_kb": used, "free_kb": free, "used_pct": pct, "free_ratio": round(100 - pct, 1)}


LOG_LINE_RE = re.compile(r"^\s*%?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?::\d+)?(?:\s+\d{4})?)\s+(?P<host>.+?)\s+(?P<mod>[\w-]+)/(?P<sev>\d)/(?P<tag>[\w-]+)\s*:?\s*(?P<msg>.*)$")
SEVERITY = {0: "긴급", 1: "경보", 2: "치명", 3: "오류", 4: "경고", 5: "알림", 6: "정보", 7: "디버그"}
# ArubaOS-Switch(3810M 등) show logging: 'W 10/23/26 10:15:32 00077 ports: port 2 is now off-line'
AOSS_LOG_RE = re.compile(r"^\s*(?P<lv>[MEWID])\s+(?P<ts>\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<id>\d{4,5})\s+"
                         r"(?P<mod>[\w-]+)\s*:\s*(?P<msg>.*)$")
AOSS_SEVERITY = {"M": 2, "E": 3, "W": 4, "I": 6, "D": 7}   # Major=치명, Error=오류, Warning=경고, Info=정보, Debug


def parse_logbuffer(text: str, limit: int = 100) -> list[dict[str, Any]]:
    """show logbuffer reverse → 최근 로그(최대 limit줄). 해석 못 한 줄도 원문으로 남김."""
    out: list[dict[str, Any]] = []
    for line in clean(text).split("\n"):
        if not line.strip() or re.match(r"^\s*(log buffer|max buffer|actual buffer|dropped|overwritten|current messages)", line, re.I):
            continue
        m = LOG_LINE_RE.match(line)
        a = None if m else AOSS_LOG_RE.match(line)
        if m:
            sev = int(m.group("sev"))
            out.append({"time": m.group("ts"), "module": f"{m.group('mod')}/{m.group('tag')}", "severity": sev,
                        "severity_name": SEVERITY.get(sev, str(sev)), "message": m.group("msg").strip(), "raw": line.strip()})
        elif a:
            sev = AOSS_SEVERITY[a.group("lv")]
            out.append({"time": a.group("ts"), "module": f"{a.group('mod')}/{a.group('id')}", "severity": sev,
                        "severity_name": SEVERITY.get(sev, str(sev)), "message": a.group("msg").strip(), "raw": line.strip()})
        elif line.lstrip().startswith("%") or (out and line.startswith(" ")):
            if out and line.startswith(" "):
                out[-1]["message"] += " " + line.strip()
                continue
            out.append({"time": "", "module": "", "severity": None, "severity_name": "", "message": line.strip(), "raw": line.strip()})
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------- 백본(Comware)

LINK_STATES = ("UP", "DOWN", "ADM", "STBY")


def parse_interfaces(text: str) -> dict[str, str]:
    """display interface brief → {인터페이스: UP/DOWN/ADM/STBY}."""
    result: dict[str, str] = {}
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*([A-Za-z][\w\-]*\d[\w/:.\-]*)\s+(UP|DOWN|ADM|Stby)(?:\(s\))?\b", line, re.I)
        if m:
            result[m.group(1)] = m.group(2).upper()
    return result


def is_physical_or_agg(name: str) -> bool:
    n = name.upper()
    return not n.startswith(("VLAN", "LOOP", "NULL", "INLOOP", "REG", "TUNNEL", "M-", "MGE"))


def parse_lagg(text: str) -> dict[str, dict[str, int]]:
    """display link-aggregation summary → {BAGG: {selected, unselected}}."""
    result: dict[str, dict[str, int]] = {}
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*((?:BAGG|RAGG|Bridge-Aggregation|Route-Aggregation)\d+)\b(.*)$", line, re.I)
        if not m:
            continue
        rest = m.group(2)
        sm = re.search(r"Selected\s+(\d+)\s*/\s*(\d+)", rest, re.I)
        if sm:
            sel, tot = int(sm.group(1)), int(sm.group(2))
            result[m.group(1)] = {"selected": sel, "unselected": tot - sel}
            continue
        ints = [int(t) for t in rest.split() if t.isdigit()]
        if len(ints) >= 2:
            result[m.group(1)] = {"selected": ints[0], "unselected": ints[1]}
    return result


def feature_is_unused(text: str, feature: str) -> bool:
    """Recognize explicit unused-feature messages, never arbitrary unparsed output."""
    patterns = {
        "lagg": r"\bno\s+(?:link[- ]aggregation|aggregation|lacp|trunk)\s+(?:groups?|entries|ports?)\b|"
                r"\b(?:total(?:\s+number\s+of)?\s+(?:aggregation|trunk)\s+groups?)\s*[:=]\s*0\b",
        "ospf": r"\bospf(?:\s+process)?\s+(?:is\s+)?not\s+(?:enabled|configured|running)\b|"
                r"\bno\s+ospf\s+(?:process|neighbors?|peers?)\b|\bno\s+(?:ospf\s+)?neighbors?\s+(?:found|configured)\b",
        "vrrp": r"\bvrrp\s+(?:is\s+)?not\s+(?:enabled|configured|running)\b|"
                r"\bno\s+(?:vrrp|virtual\s+router)\s+(?:groups?|routers?|entries)\b|"
                r"\btotal\s+(?:number\s+of\s+)?virtual\s+routers?\s*[:=]\s*0\b",
    }
    pattern = patterns.get(feature)
    return bool(pattern and re.search(pattern, clean(text), re.I))


def feature_table_observed(text: str, feature: str) -> bool:
    """Recognize an empty table only after the feature parser returned no rows.

    Header recognition alone is insufficient: candidate rows whose state/counts
    could not be parsed are a failed observation, not evidence of an unused
    feature or of baseline objects disappearing.
    """
    text = clean(text)
    candidates = {
        "lagg": r"^\s*(?:BAGG|RAGG|Bridge-Aggregation|Route-Aggregation)\d+\b|^\s*\S+\s+\S+\s+Trk\d+\b",
        "ospf": r"^\s*(?:\d{1,3}\.){3}\d{1,3}\b",
        "vrrp": r"^\s*\S+\s+\d+\b|^\s*VLAN\s*ID\s*:",
    }
    candidate = candidates.get(feature)
    if candidate and re.search(candidate, text, re.I | re.M):
        return False
    headers = {
        "device": r"\bSlot\s+Type\b[^\n]*\bState\b",
        "power": r"\bPower(?:ID)?\s+State\b|\bPS#\s+[^\n]*\bState\b",
        "fan": r"\bFan[^\n]*\bState\b|\bNum\s*\|\s*State\s*\|\s*Failures\b",
        "lagg": r"\bAGG\b[^\n]*(?:Selected|Interface)\b|\bLACP\b[\s\S]*\b(?:TRUNK|Trunk)\b[\s\S]*\b(?:GROUP|Group)\b",
        "ospf": r"\bRouter\s+ID\b[^\n]*\b(?:Address|State)\b",
        "vrrp": r"\bInterface\s+VRID\s+State\b|\bVRRP\s+(?:Virtual\s+Router|Global)\s+Statistics\s+Information\b",
    }
    pattern = headers.get(feature)
    return feature_is_unused(text, feature) or bool(pattern and re.search(pattern, text, re.I))


OSPF_STATE_RE = re.compile(r"^(Full|2-?Way|Init|Down|ExStart|Exchange|Loading|Attempt)(?:/\S+)?$", re.I)


def parse_ospf(text: str, *, include_unreadable: bool = False) -> list[dict[str, str]]:
    """Optionally retain identified rows with an empty state for coverage checks."""
    peers: list[dict[str, str]] = []
    area = ""
    local = {}
    for line in clean(text).split("\n"):
        am = re.match(r"^\s*Area:\s*(\S+)", line, re.I)
        if am:
            area = am.group(1)
            continue
        # Use only explicitly labelled, interface-scoped local observations.
        context = re.match(r"\s*Interface\s*:\s*(\S+)", line, re.I)
        if context:
            entry = {}
            for key, label in (("local_role", r"(?:Local|Interface)\s+State"), ("network_type", r"Network\s+Type")):
                field = re.search(rf"\b{label}\s*:\s*([\w-]+)", line, re.I)
                if field:
                    entry[key] = field.group(1)
            local[area, context.group(1).rstrip(",")] = entry
            continue
        toks = line.split()
        if len(toks) >= 4 and valid_ip(toks[0]) and toks[0].count(".") == 3 and len(toks) > 1 and valid_ip(toks[1]):
            state = next((t for t in toks[2:] if OSPF_STATE_RE.match(t)), "")
            if not state and not include_unreadable:
                continue
            intf = next((t for t in reversed(toks[2:]) if t != state and not t.isdigit() and not OSPF_STATE_RE.match(t)), "")
            peers.append({"router_id": toks[0], "address": toks[1], "state": state, "interface": intf, "area": area,
                          **local.get((area, intf), {})})
            continue
        mm = re.search(r"Peer\s+(\S+)\s+State\s+(\S+)", line, re.I)  # 단순/모의 형식
        if mm:
            state = mm.group(2) if OSPF_STATE_RE.match(mm.group(2)) else ""
            if state or include_unreadable:
                peers.append({"router_id": mm.group(1), "address": mm.group(1), "state": state, "interface": "", "area": area})
    return peers


VRRP_ROLES = ("Master", "Backup")
VRRP_STATES = VRRP_ROLES + ("Initialize", "Inactive")


def parse_vrrp(text: str, *, include_unreadable: bool = False) -> list[dict[str, str]]:
    groups: list[dict[str, str]] = []
    for line in clean(text).split("\n"):
        # Keep the identity even if the State cell has no usable value.
        short = re.search(r"VRID\s+(\d+)\s+State\s+(\S+)(?:\s+Priority\s+(\d+))?", line, re.I)
        if short:
            interface, vrid, state, priority = "", *short.groups()
        else:
            row = re.match(r"^\s*(\S+)\s+(\d+)(?:\s+(\S+))?(?:\s+(\d+))?", line)
            if not row or row[1].lower().startswith("vrid"):
                continue
            interface, vrid, state, priority = row.groups()
        state = (state or "").capitalize()
        if state not in VRRP_STATES:
            if not include_unreadable or (interface and not re.search(r"\d", interface)):
                continue
            state = ""
        groups.append({"interface": interface, "vrid": vrid, "state": state, "priority": priority or ""})
    return groups


_VRRP_ID = re.compile(r"(?:virtual\s+router|VRID|VR)\s*[:=]?\s*(\d+)", re.I)
_VRRP_FROMTO = re.compile(r"\bfrom\s+([A-Za-z]+)\s+to\s+([A-Za-z]+)", re.I)
_VRRP_INTF = re.compile(r"\b(Vlan-interface\s?\d+|Vlanif\s?\d+|Vlan\s?\d+|(?:Ten-|Forty-|Hundred-|Twenty-Five-)?GigabitEthernet\s?[\d/:.]+|"
                        r"Route-Aggregation\s?\d+|Bridge-Aggregation\s?\d+|[A-Z][A-Za-z-]+\d+(?:/\d+)+)", re.I)
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}


def log_time_ts(text: str, now: float | None = None) -> float | None:
    """'Oct 22 10:15:32:123 2026' 같은 장비 로그 시각 → timestamp(연도가 없으면 올해/작년 추정)."""
    import time as _t
    from datetime import datetime as _dt

    a = re.match(r"^\s*(\d{2})/(\d{2})/(\d{2})\s+(\d{2}):(\d{2}):(\d{2})", text or "")   # ArubaOS-Switch MM/DD/YY
    if a:
        try:
            return _dt(2000 + int(a.group(3)), int(a.group(1)), int(a.group(2)),
                       int(a.group(4)), int(a.group(5)), int(a.group(6))).timestamp()
        except ValueError:
            return None
    m = re.match(r"^\s*([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?::\d+)?(?:\s+(\d{4}))?", text or "")
    if not m or m.group(1).lower() not in _MONTHS:
        return None
    now = now or _t.time()
    year = int(m.group(6)) if m.group(6) else _dt.fromtimestamp(now).year
    try:
        dt = _dt(year, _MONTHS[m.group(1).lower()], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
    except ValueError:
        return None
    if not m.group(6) and dt.timestamp() > now + 86400:
        dt = dt.replace(year=year - 1)
    return dt.timestamp()


def vrrp_group_key(intf: str, vrid: str) -> str:
    """show vrrp의 'Vlan20' 와 로그의 'Vlan-interface20' 를 같은 그룹으로 맞춤."""
    i = re.sub(r"\s+", "", intf or "")
    i = re.sub(r"(?i)^vlan(?:-interface|if)?(\d+)$", r"Vlan\1", i)
    return f"{i}/{vrid}"


def parse_vrrp_logs(text: str) -> list[dict[str, Any]]:
    """show logbuffer 출력에서 VRRP 상태 변경 로그(언제, 어느 그룹, 무엇→무엇)를 뽑습니다."""
    out: list[dict[str, Any]] = []
    for x in parse_logbuffer(text, 5000):
        blob = f"{x['module']} {x['message']}"
        if "vrrp" not in blob.lower():
            continue
        ft = _VRRP_FROMTO.search(x["message"])
        if not ft:
            continue
        vid = _VRRP_ID.search(x["message"])
        intf = _VRRP_INTF.search(x["message"])
        vrid = vid.group(1) if vid else ""
        out.append({
            "time": x["time"], "ts": log_time_ts(x["time"]), "vrid": vrid,
            "interface": (intf.group(1) if intf else ""),
            "group": vrrp_group_key(intf.group(1) if intf else "", vrid),
            "old": ft.group(1).capitalize(), "new": ft.group(2).capitalize(),
            "text": x["raw"][:400],
        })
    return out


# ------------------------------------------------------------------ 장애가 '언제' 일어났는지: 장비 로그 매칭

_INTF_ABBR = [
    (r"hundredgige?|hge", "HGE"), (r"fortygige?|fge", "FGE"), (r"twenty-?fivegige?|wge", "WGE"),
    (r"ten-?gigabitethernet|xge", "XGE"), (r"m-?gigabitethernet|mge", "MGE"), (r"gigabitethernet|ge", "GE"),
    (r"bridge-?aggregation|bagg", "BAGG"), (r"route-?aggregation|ragg", "RAGG"), (r"vlan-?interface|vlanif|vlan", "Vlan"),
]
_INTF_TOKEN = re.compile(r"\b((?:Hundred|Forty|Twenty-?Five)GigE|Ten-?GigabitEthernet|M-?GigabitEthernet|GigabitEthernet|"
                         r"Bridge-?Aggregation|Route-?Aggregation|Vlan-?interface|Vlanif|HGE|FGE|WGE|XGE|MGE|GE|BAGG|RAGG|Vlan)"
                         r"\s?(\d+(?:/\d+)*)", re.I)


def norm_intf(name: str) -> str:
    """'Ten-GigabitEthernet1/0/2', 'XGE1/0/2' → 'XGE1/0/2' (로그와 display 출력의 이름을 맞춤)."""
    m = _INTF_TOKEN.search(name or "")
    if not m:
        return (name or "").strip()
    kind = m.group(1).lower()
    for pat, short in _INTF_ABBR:
        if re.fullmatch(pat, kind):
            return f"{short}{m.group(2)}"
    return f"{m.group(1)}{m.group(2)}"


def _intfs_in(text: str) -> set[str]:
    return {norm_intf(m.group(0)) for m in _INTF_TOKEN.finditer(text or "")}


_KEY_MODULES = {
    "interface": ("IFNET", "LINK", "PHY", "PORT"),        # ArubaOS-Switch: 'ports'
    "lagg": ("LAGG", "LACP", "IFNET", "TRUNK", "PORTS"),
    "ospf": ("OSPF",),
    "vrrp": ("VRRP",),
    "power": ("DEV", "POWER", "PSU", "CHASSIS", "SYSTEM"),
    "fan": ("DEV", "FAN", "CHASSIS", "SYSTEM"),
    "device": ("DEV", "STM", "IRF", "BOARD"),
    "uptime": ("DEV", "SYSTEM", "REBOOT", "BOOT"),
}
_KEY_WORDS = {
    "power": ("power", "psu"), "fan": ("fan",), "device": ("board", "slot", "irf", "member", "card"),
    "uptime": ("reboot", "restart", "boot", "cold start", "warm start"),
}


_RECOVER = re.compile(r"(?i)\bto\s+up\b|changed to up|\bto\s+full\b|recover|\bnormal\b|to the active state|\bselected\b|\bto (master|backup)\b")


_INTERFACE_CHANGE = re.compile(
    r"\b(?:interface|port)\s+([\w./:-]+)\s+(?:changed to|is now)\s+(up|down|on-?line|off-?line)\b", re.I)


def interface_event_time(evidence, entry, start, end, *, recovered=False) -> float | None:
    """한 포트의 상태 전이가 두 관측 사이에 확인될 때만 발생 시각을 반환합니다."""
    if start is None or end is None or start >= end or len(evidence) != 1:
        return None
    name, _, state = evidence[0].partition(": ")
    m = _INTERFACE_CHANGE.search(entry["text"])
    if not m or state.upper() != "DOWN":
        return None

    def port_id(name):
        # norm_intf alone would silently truncate subinterfaces like XGE1/0/2.10.
        return (norm_intf(name) if _INTF_TOKEN.fullmatch(name) else name).casefold()

    up = m[2].lower().replace("-", "") in ("up", "online")
    if up != recovered or port_id(m[1]) != port_id(name):
        return None
    stamp = log_time_ts(entry.get("time", ""), now=end)
    return stamp if stamp is not None and start < stamp <= end else None


def recovery_log(key: str, evidence: list[str], logs: list[dict[str, Any]], *,
                 start=None, end=None) -> dict[str, Any] | None:
    """정상 복귀한 항목의 복구 시각(장비 로그)."""
    for x in related_logs(key, evidence, logs, limit=20):
        if key == "interface":
            stamp = interface_event_time(evidence, x, start, end, recovered=True)
            if stamp is not None:
                return {**x, "ts": stamp}
            continue
        if _RECOVER.search(x["text"]) and not re.search(r"(?i)\bdown\b|inactive|unselected", x["text"].split(":", 3)[-1]):
            return x
    return None


def related_logs(key: str, evidence: list[str], logs: list[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    """점검 항목(인터페이스 Down, OSPF, VRRP 등)과 관련된 장비 로그(최근순)를 찾아 발생 시각을 알려 줍니다."""
    mods = _KEY_MODULES.get(key)
    if not mods or not logs:
        return []
    ev_text = " ".join(evidence or [])
    want_intf = _intfs_in(ev_text)
    # ArubaOS-Switch: 근거가 '3: DOWN', 로그는 'port 3 is now off-line'
    want_ports = {m.group(1).upper() for e in (evidence or []) for m in [re.match(r"^\s*([A-Za-z]{0,3}\d+(?:/[A-Za-z]?\d+)*|Trk\d+):", e)] if m}
    want_ids = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", ev_text))           # OSPF router id
    want_bagg = {m for m in re.findall(r"(?i)\b(?:BAGG|Bridge-?Aggregation)\s?(\d+)", ev_text)}
    words = _KEY_WORDS.get(key, ())
    hits: list[tuple[int, dict]] = []
    for x in logs:
        mod = (x.get("module") or "").upper().split("/")[0]      # 모듈 이름만(태그 제외)
        msg = x.get("message") or ""
        if not any(mod.startswith(m) for m in mods):
            continue
        low = msg.lower()
        score = 1
        if key == "interface":
            got = _intfs_in(msg)
            ports = {p.upper() for p in re.findall(r"(?i)\bport\s+([A-Za-z]{0,3}\d+(?:/[A-Za-z]?\d+)*|Trk\d+)\b", msg)}
            if (want_intf or want_ports) and not (got & want_intf or ports & want_ports):
                continue
            score += 2 if (got & want_intf or ports & want_ports) else 0
            if "down" in low or "off-line" in low or "offline" in low:
                score += 1
        elif key == "lagg":
            got = _intfs_in(msg)
            bag = set(re.findall(r"(?i)(?:BAGG|Bridge-?Aggregation)\s?(\d+)", msg))
            if want_bagg and not (bag & want_bagg) and not ("lacp" in low or "aggregat" in low or "selected" in low):
                continue
        elif key == "ospf":
            # 로그의 Neighbor는 Router ID 또는 주소일 수 있어 ID·인터페이스 중 하나만 맞아도 우선
            if not re.search(r"(?i)neighbor|nbr|adjacen", msg + mod):
                continue
            ids = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", msg))
            if (want_ids and ids & want_ids) or (want_intf and _intfs_in(msg) & want_intf):
                score += 2
        elif words and not any(w in low for w in words):
            continue
        hits.append((score, x))
    if not hits:
        return []
    best = max(s for s, _ in hits)
    out = []
    for s, x in hits:            # 로그는 최근순(logbuffer reverse)
        if s < best and len(hits) > limit:
            continue
        out.append({"time": x.get("time", ""), "ts": log_time_ts(x.get("time", "")), "text": (x.get("raw") or msg)[:300]})
        if len(out) >= limit:
            break
    return out


BAD_HW = ("fault", "abnormal", "failed", "failure", "error", "offline")


def parse_power(text: str) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    slot = ""
    for line in clean(text).split("\n"):
        sm = re.match(r"^\s*Slot\s+(\d+)\s*:?\s*$", line, re.I)
        if sm:
            slot = sm.group(1)
            continue
        m = re.match(r"^\s*(\d+)\s+(Normal|Absent|Fault|Abnormal|Failed|Off|NotSupply|Not\s+Supply)\b", line, re.I)
        if not m:
            m = re.search(r"\b(?:Power(?:ID)?|PSU|PWR)\s*(\d+)\b[^\n]*?\bState\s*[:=]?\s*(\w+)", line, re.I)
        if m:
            items.append({"slot": slot, "id": m.group(1), "state": m.group(2).capitalize(), "line": line.strip()})
    return items


def parse_fan(text: str) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    slot = ""
    for line in clean(text).split("\n"):
        sm = re.match(r"^\s*Slot\s+(\d+)\s*:?\s*$", line, re.I)
        if sm:
            slot = sm.group(1)
            continue
        m = re.search(r"\bFan(?:\s+Frame|\s+Tray)?\s*(\d+)\s*(?:State)?\s*[:=]?\s*(Normal|Absent|Fault|Abnormal|Failed)\b", line, re.I)
        if m:
            items.append({"slot": slot, "id": m.group(1), "state": m.group(2).capitalize(), "line": line.strip()})
    return items


def parse_device_slots(text: str) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*(\d+)\s+(\S+)\s+(Master|Standby|Normal|Fault|Absent|Abnormal|Offline|Faulty)\b", line, re.I)
        if m:
            items.append({"slot": m.group(1), "type": m.group(2), "state": m.group(3).capitalize(), "line": line.strip()})
            continue
        m = re.match(r"^\s*Slot\s+(\d+)\s+State\s+(\w+)", line, re.I)
        if m:
            items.append({"slot": m.group(1), "type": "", "state": m.group(2).capitalize(), "line": line.strip()})
    return items


# --------------------------------------------------------------------------- Aruba MM / WLC

SWITCH_ALIASES = {
    "ip": ("IP Address", "Switch IP", "IPv4 Address"),
    "name": ("Name", "Switch Name", "Hostname", "Host Name"),
    "type": ("Type",),
    "model": ("Model",),
    "version": ("Version",),
    "status": ("Status",),
    "config_state": ("Configuration State", "Config State"),
}


def parse_show_switches(text: str) -> list[dict[str, str]]:
    rows = parse_table(text, SWITCH_ALIASES, ("ip", "status"))
    by_ip = {}
    for r in rows:
        status = (r.get("status") or "").strip()
        ip = valid_ip(r.get("ip", ""))
        if not ip and status:
            ip = valid_ip(r["_line"])
        if not status and not any(r.get(k) for k in ("name", "type", "model", "version", "config_state")):
            # An IP alone may be the cut-off tail of a failed command.
            continue
        if not ip or (ip in by_ip and by_ip[ip]["status"] != "-"):
            continue
        st = status.lower()
        by_ip[ip] = {
            "ip": ip,
            "name": r.get("name", ""),
            "type": r.get("type", ""),
            "model": r.get("model", ""),
            "version": r.get("version", ""),
            "status": "Up" if st == "up" else "Down" if st == "down" else status or "-",
            "config_state": r.get("config_state", ""),
        }
    return list(by_ip.values())


MEMBERSHIP_ALIASES = {
    "role": ("Type",),
    "ip": ("IPv4 Address", "IP Address", "IP"),
    "priority": ("Priority",),
    "conn": ("Connection-Type", "Connection Type"),
    "status": ("STATUS", "Status"),
}


def parse_membership(text: str) -> list[dict[str, Any]]:
    rows = parse_table(text, MEMBERSHIP_ALIASES, ("ip", "conn"))
    out = []
    for r in rows:
        ip = valid_ip(r.get("ip", ""))
        if not ip:
            continue
        status = r.get("status", "")
        state = status.split("(")[0].strip().upper() if status else ""
        # Narrow fixed-width tables can put the whole status word in the
        # preceding column. Keep the saved connection-type baseline stable.
        if not state and "status" in r:
            spill = re.search(r"\s+(CONNECTED|DISCONNECTED)$", r.get("conn", ""), re.I)
            if spill:
                state = spill.group(1).upper()
                status = f"{state} {status}".strip()
        if state in {"-", "--", "N/A", "UNKNOWN"}:
            state = ""
        role = ""
        rm = re.search(r"\((Leader|Member)", status, re.I)
        if rm:
            role = rm.group(1).capitalize()
        out.append({
            "ip": ip,
            "self": r.get("role", "").lower() == "self",
            "conn": r.get("conn", ""),
            "state": state,
            "role": role,
            "status_raw": status,
            **({"state_unreported": True} if "status" not in r and r.get("conn") else {}),
        })
    return out


def parse_load_distribution(text: str) -> dict[str, Any]:
    rows: dict[str, dict[str, int | None]] = {}
    total = None
    columns = None
    cell = r"(?:[\d,]+|[-–—]+|N/A|UNKNOWN)"
    pattern = re.compile(rf"(?<![\d.])((?:\d{{1,3}}\.){{3}}\d{{1,3}})\s+({cell})(?:\s+({cell}))?\s*$", re.I)
    for line in clean(text).split("\n"):
        header = re.search(r"(Active[ -]+Clients)\s+(Standby[ -]+Clients)", line, re.I)
        if header:
            columns = header.start(1), header.start(2)
            continue
        tm = re.search(r"Total\s*:?\s*Active[\s-]*Clients\s*[:=]?\s*([\d,]+)", line, re.I)
        if tm:
            total = to_int(tm.group(1))
            continue
        m = pattern.search(line)
        if not m or not valid_ip(m.group(1)):
            continue
        a, s = to_int(m.group(2)), to_int(m.group(3))
        if m.group(3) is None:
            # A single value has no identifiable role without column positions.
            if not columns or m.start(2) < columns[0]:
                continue
            if m.start(2) >= columns[1]:
                a, s = None, a
        rows[m.group(1)] = {"active": a, "standby": s}
    known = [r["active"] for r in rows.values() if r["active"] is not None]
    computed = sum(known)
    # Unlisted peers can make the reported total larger, never smaller.
    if total is not None and total < computed:
        return {"rows": rows, "total_active": None, "reported_total": total,
                "active_mismatch": {"reported": total, "sum": computed}}
    complete_sum = computed if rows and len(known) == len(rows) else None
    return {"rows": rows, "total_active": total if total is not None else complete_sum,
            "reported_total": total}


# ------------------------------------------------------------------ 컨트롤러(ArubaOS) 추가 점검

_ARUBA_TS = re.compile(r"^\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

# show log all 한 번으로 받아 파이썬에서 나눔(장비에서 로그 전체를 여러 번 검색하지 않도록)
ARUBA_LOG_GROUPS = (
    # key, 화면 이름, 찾는 문자열(대소문자 무시, 하나라도 있으면), 새로 생기면 판정
    ("wlog_alert", "로그 EMERG·ALERT", ("<EMERG", "<EM", "<ALRT", "<ALERT"), "crit"),
    ("wlog_crit", "로그 CRIT", ("<CRIT",), "warn"),
    ("wlog_vrrp", "로그 VRRP 상태 변경", ("VRRP state transitioned",), "warn"),
    ("wlog_13352", "로그 13352 INFO", ("<13352",), "info"),
)


def parse_aruba_log_groups(text: str, since: float | None) -> dict[str, dict[str, Any]]:
    """show log all → 그룹별 {total, new, new_lines, latest, ts_ok}. since 이후(지난 점검 이후)를 '새 로그'로 셈."""
    lines = [l.rstrip() for l in clean(text).split("\n") if l.strip()]
    out: dict[str, dict[str, Any]] = {}
    for key, _label, needles, _lv in ARUBA_LOG_GROUPS:
        hits = []
        low_needles = [n.lower() for n in needles]
        for l in lines:
            low = l.lower()
            if key == "wlog_13352":
                if "<13352" in low and "<info" in low:
                    hits.append(l)
            elif any(n in low for n in low_needles):
                if key == "wlog_alert" and "<emerg" not in low and "<alrt" not in low and "<alert" not in low \
                        and not re.search(r"<em(?:erg)?[>\s]", low):
                    continue
                hits.append(l)
        stamped = []
        for l in hits:
            m = _ARUBA_TS.match(l)
            stamped.append((log_time_ts(m.group(1)) if m else None, l))
        ts_ok = any(t for t, _ in stamped)
        new = [(t, l) for t, l in stamped if t and since and t > since] if ts_ok else []
        new.sort(key=lambda x: x[0], reverse=True)
        latest = max((t for t, _ in stamped if t), default=None)
        out[key] = {"total": len(hits), "new": len(new) if (ts_ok and since) else None,
                    "new_lines": [l for _, l in new][:6], "last_lines": hits[-3:], "latest": latest, "ts_ok": ts_ok}
    return out


def parse_vrrp_aruba(text: str) -> list[dict[str, str]]:
    """ArubaOS show vrrp: 'Virtual Router 1:' / 'Admin State UP, VR State BACKUP' / '..., vlan 99'."""
    groups: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*Virtual Router\s+(\d+)\s*:?", line, re.I)
        if m:
            cur = {"vrid": m.group(1), "state": "", "admin": "", "vlan": "", "ip": ""}
            groups.append(cur)
            continue
        if cur is None:
            continue
        m = re.search(r"Admin State\s+(\w+)\s*,\s*VR State\s+(\w+)", line, re.I)
        if m:
            cur["admin"], cur["state"] = m.group(1).upper(), m.group(2).capitalize()
        m = re.search(r"IP Address\s+([\d.]+).*?\bvlan\s+(\d+)", line, re.I)
        if m:
            cur["ip"], cur["vlan"] = m.group(1), m.group(2)
    return groups


# ------------------------------------------------------------------ 관리자 확인: RADIUS · 포트 링크 이벤트 · CRC

_RAD_ALIASES = {
    "server": ("Server", "Server Name", "Name", "Host"),
    "timeouts": ("Tmout", "Timeouts", "Timeout", "TimeOuts"),
    "avg_ms": ("AvgRspTm", "Avg Rsp Tm", "AvgRspTime", "Avg Response Time", "Avg Resp Time"),
    "requests": ("Tot Rq", "TotRq", "Total Requests", "Requests", "Tot Req"),
    "responses": ("Tot Rsp", "TotRsp", "Total Responses", "Responses"),
    "rd_err": ("Rd Err", "RdErr", "Read Errors"),
    "accepts": ("Acc", "Accepts", "Acc-Accepts", "Access-Accepts"),
    "rejects": ("Rej", "Rejects", "Acc-Rejects", "Access-Rejects"),
    "state": ("State", "Status"),
}
_RAD_ROWS = {   # 세로형(행 이름 → 값들) 출력의 행 이름
    "requests": ("acc-requests", "access-requests", "requests", "tot rq", "total requests"),
    "accepts": ("acc-accepts", "access-accepts", "accepts"),
    "rejects": ("acc-rejects", "access-rejects", "rejects"),
    "challenges": ("acc-challenges", "access-challenges", "challenges"),
    "timeouts": ("timeouts", "tmout", "timeout"),
    "avg_ms": ("avgrsptm", "avg rsp tm", "avg response time", "average response time"),
    "rd_err": ("rd err", "read errors", "bad authenticators", "malformed"),
    "unreachable": ("unreachable", "unreach"),
}


_RAD_COLS = {   # 실제 ArubaOS 열 이름(머리글 사이가 공백 1칸) → 키
    "server": "server", "raw rq": "raw_requests", "acc": "accepts", "rej": "rejects", "chal": "challenges",
    "tmout": "timeouts", "avgrsptm": "avg_ms", "tot rq": "requests", "tot rsp": "responses", "rd err": "rd_err",
    "bad auth": "bad_auth", "ukn rsp": "unknown", "mismatch rsp": "mismatch", "state": "state", "status": "state",
}


def _radius_dash_table(text: str) -> list[dict[str, Any]]:
    """'Server  Acct Rq Raw Rq … Acc  Rej … Tmout AvgRspTm Tot Rq Tot Rsp Rd Err Uptime SEQ' + '------ ------- …' 구분선.
    머리글 사이가 공백 1칸이라 구분선의 '-' 덩어리로 열을 나누고, 값은 공백으로 나눠 같은 순서로 맞춥니다."""
    lines = clean(text).split("\n")
    for i in range(len(lines) - 1):
        head, dash = lines[i], lines[i + 1]
        if not re.match(r"^\s*server\b", head, re.I) or not re.fullmatch(r"[\s-]+", dash or "") or dash.count("-") < 6:
            continue
        spans = [(m.start(), m.end()) for m in re.finditer(r"-+", dash)]
        labels = []
        for k, (a, b) in enumerate(spans):
            end = spans[k + 1][0] if k + 1 < len(spans) else len(head)
            labels.append(" ".join(head[a:end].split()).lower())
        if len(labels) < 3:
            continue
        out = []
        for row in lines[i + 2:]:
            toks = row.split()
            if not toks:
                if out:
                    break
                continue
            if len(toks) != len(labels):
                # Preserve incomplete server rows without guessing the position of a
                # missing counter. Later rows can still carry a valid warning.
                if (len(toks) > 1 and toks[0].lower() not in ("total", "entries", "displayed")
                        and all(re.fullmatch(r"[\d,./:-]+", value) for value in toks[1:])):
                    out.append({"server": toks[0]})
                    continue
                if out:
                    break
                continue
            d: dict[str, Any] = {}
            for lab, v in zip(labels, toks):
                key = _RAD_COLS.get(lab)
                if not key:
                    continue
                if key in ("server", "state"):
                    d[key] = v
                else:
                    n = to_int(v.split("/")[0])
                    if n is not None or key in ("accepts", "rejects"):
                        d[key] = n
            if d.get("server"):
                if "requests" not in d and "raw_requests" in d:
                    d["requests"] = d["raw_requests"]
                out.append(d)
        if out:
            return out
    return []


def parse_radius_stats(text: str) -> list[dict[str, Any]]:
    """show aaa authentication-server radius statistics → 서버별 {server, requests, responses, timeouts, rejects, avg_ms, rd_err, state}.
    표 형식(Server Tmout AvgRspTm Tot Rq Tot Rsp Rd Err …)과 세로 형식(Acc-Requests 800 760 …) 모두 읽음."""
    servers = _radius_dash_table(text)
    if servers:
        return servers
    servers = []
    for req in (("server", "timeouts"), ("server", "requests")):
        rows = parse_table(text, _RAD_ALIASES, req)
        rows = [r for r in rows if r.get("server") and not set(r["server"]) <= set("-")]
        if rows:
            for r in rows:
                d: dict[str, Any] = {"server": r["server"].split()[0]}
                for k in ("timeouts", "avg_ms", "requests", "responses", "rd_err", "accepts", "rejects"):
                    v = to_int((r.get(k) or "").split("/")[0]) if r.get(k) else None
                    if v is not None or (k in ("accepts", "rejects") and k in r):
                        d[k] = v
                if r.get("state"):
                    d["state"] = r["state"]
                servers.append(d)
            return servers
    # 세로 형식: 머리글 줄(서버 이름들) + '행이름  값 값 …'
    names: list[str] = []
    data: dict[str, dict[str, int | None]] = {}
    for line in clean(text).split("\n"):
        m = re.match(r"^\s*([A-Za-z][A-Za-z \-/]*?)\s{2,}([\d,-]+(?:\s+[\d,-]+)*)$", line)
        if m and names:
            label = m.group(1).strip().lower()
            vals = [to_int(v) for v in m.group(2).split()]
            key = next((k for k, al in _RAD_ROWS.items() if label in al), None)
            if key:
                for n, v in zip(names, vals):
                    if v is not None or key in ("accepts", "rejects"):
                        data.setdefault(n, {})[key] = v
            continue
        toks = line.split()
        if toks and len(toks) <= 8 and line.startswith(" " * 6) and not set(line.strip()) <= set("- ") \
                and not any(re.fullmatch(r"[\d,]+", t) for t in toks) and ":" not in line \
                and not re.search(r"(?i)statistics", line):
            names = toks
    for n in names:
        d = {"server": n, **data.get(n, {})}
        if "responses" not in d and d.get("accepts") is not None and d.get("rejects") is not None:
            d["responses"] = sum(d.get(k, 0) for k in ("accepts", "rejects", "challenges"))
        if len(d) > 1:
            servers.append(d)
    return servers


def _counter_token(token: str) -> int | None:
    if len(token) <= 32 and re.fullmatch(r"[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+", token):
        return int(token.replace(",", ""))
    return None


def parse_port_link_events(text: str) -> dict[str, list[int | None]]:
    """Preserve missing columns. Timestamps and ages are not event counts."""
    out = {}
    down_column = None
    for line in clean(text).splitlines():
        header = re.search(r"\bLink\s+Up\s+(Link\s+Down)\b", line, re.I)
        if header:
            down_column = header.start(1)
            continue
        m = re.match(r"^\s*((?:[A-Za-z]{1,4})?\d+/\d+/\d+|(?:[A-Za-z]{1,4})\d+/\d+)(?:\s+(.*))?$", line)
        if not m:
            continue
        rest = re.split(r"(?i)\b\d+\s*(?:days?|hours?|hrs?|mins?|minutes?|secs?|seconds?|weeks?)\b|\b\d+:\d+", m[2] or "")[0]
        tokens = rest.split()
        if down_column is not None:
            if len(tokens) == 1 and m.start(2) >= down_column:
                tokens.insert(0, "-")
            tokens = (tokens + ["-", "-"])[:2]
        elif not tokens:
            continue
        out[m[1]] = [_counter_token(t) for t in tokens[:4]]
    return out


def parse_crc_comware(text: str) -> dict[str, int | None]:
    """Read the entire token before CRC, never just a malformed number's suffix."""
    out = {}
    cur = ""
    for line in clean(text).split("\n"):
        m = re.match(r"^([A-Za-z][\w-]*\d+(?:/\d+)+)(?:\s+current state.*)?\s*$", line, re.I)
        if m:
            cur = m.group(1)
            continue
        if re.match(r"^[A-Za-z][\w-]*\d+\s*$", line):      # Vlan-interface10 등 다른 블록 시작
            cur = ""
            continue
        c = re.search(r"(\S+)\s+CRC\b", line)
        if c and cur and is_physical_or_agg(cur):
            out[cur] = _counter_token(c.group(1))
    return out
