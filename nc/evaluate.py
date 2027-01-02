"""수집 결과 → 장비별 점검 항목과 종합 상태.

상태 단계: ok(정상) < unknown(확인 불가) < warn(주의) < crit(장애)
접속·명령·해석 실패는 장비 장애로 단정하지 않고 '확인 불가'로 분리합니다.
"""

from __future__ import annotations

import json
import re
import statistics
import time
from copy import deepcopy
from typing import Any

from . import aoss as A
from . import parsers as P
from .collector import CmdResult, DeviceCollection
from .cluster_results import cluster_groups
from .commands import commands_for
from .model_command_metrics import parse_resource

RANK = {"ok": 0, "info": 0, "excluded":0, "unknown": 1, "warn": 2, "crit": 3}
LEVEL_LABEL = {"ok": "정상", "info": "참고", "excluded": "점검 제외", "unknown": "확인 불가", "warn": "주의", "crit": "장애"}


def worst(levels) -> str:
    best = "ok"
    for lv in levels:
        if RANK.get(lv, 0) > RANK[best]:
            best = lv
    return best


def check(key: str, label: str, level: str, summary: str, evidence: list[str] | None = None,
          cmd: CmdResult | None = None, source: str = "") -> dict[str, Any]:
    return {
        "key": key,
        "label": label,
        "level": level,
        "summary": summary,
        "evidence": [e for e in (evidence or []) if e][:12],
        "cmd_id": cmd.id if cmd else "",
        "command": cmd.command if cmd else "",
        "source": source,
    }


def fmt_uptime(sec: int | None) -> str:
    if sec is None:
        return "-"
    d, rem = divmod(int(sec), 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return f"{d}일 {h}시간"
    if h:
        return f"{h}시간 {m}분"
    return f"{m}분"


def _failed(key: str, label: str, r: CmdResult) -> dict[str, Any]:
    return check(key, label, "unknown", r.error or "출력을 해석하지 못했습니다.", [r.output[:300]] if r.output else [], r)


def _empty_feature(key: str, label: str, r: CmdResult) -> dict[str, Any]:
    if r.ok and P.feature_table_observed(r.output, key):
        return {**check(key, label, "info", "구성되지 않은 기능입니다.", [r.output[:300]], r), "not_applicable": True}
    return _failed(key, label, r)


# ------------------------------------------------------------------ 공통 지표

def _uptime_resolution(output: str) -> int | None:
    line = re.search(r"\bup\s*time\s*(?:is\s+|:\s*)([^\n]+)", output, re.I)
    if line:
        if re.search(r"\d+\s*(?:min(?:ute)?s?|sec(?:ond)?s?)\b", line[1], re.I):
            return 60
        if re.search(r"\d+\s*(?:hours?|hrs?)\b", line[1], re.I):
            return 3600
    return None


def _same_uptime_device(previous: dict, device: dict, info: dict) -> bool:
    if any(previous.get(k) is not None and device.get(k) is not None and previous[k] != device[k]
           for k in ("host", "role", "platform", "protocol", "port")):
        return False
    prior = previous.get("metrics") or {}
    return not (prior.get("model") and info.get("model") and prior["model"] != info["model"])


def _precise_uptime(previous: dict) -> bool:
    return any(_uptime_resolution(line) for c in previous.get("checks", []) if c["key"] == "uptime"
               for line in c.get("evidence", []))


def eval_common(dc: DeviceCollection, role: str, th: dict, prev: dict | None, metrics: dict, checks: list, now: float,
                platform: str = "", *, device: dict | None = None) -> None:
    aoss = role == "BB" and platform == "aos-s"   # ArubaOS-Switch 백본(3810M 등): show system / show cpu
    r = dc.results.get("version")
    if r:
        if r.ok:
            if aoss:
                sysinfo = A.parse_system(r.output)
                info = {"version": sysinfo["version"]} if sysinfo.get("version") else {}
                up = sysinfo.get("uptime")
            else:
                info = P.parse_version(r.output)
                up = P.parse_uptime(r.output)
            metrics.update({k: v for k, v in info.items()})
            metrics["uptime"] = up
            level, summary = "ok", f"가동 {fmt_uptime(up)}"
            prev_up = (prev or {}).get("uptime")
            prev_ts = (prev or {}).get("ts")
            resolution = _uptime_resolution(r.output)
            source = (prev or {}).get("uptime_source")
            changed = source is not None and not _same_uptime_device(source, device or {}, info)
            skipped = ""
            ev = [l for l in r.output.split("\n") if any(k in l.lower() for k in ("uptime", "up time", "reboot", "software revision"))][:3]
            if up is None:
                level, summary = "unknown", "장비 출력에서 가동시간을 확인할 수 없습니다."
            elif prev_up is not None and prev_ts:
                elapsed = now - prev_ts
                expected = prev_up + elapsed
                if changed:
                    skipped = "장비 변경"
                elif elapsed <= 0:
                    skipped = "점검 시각이 직전 측정 시각과 같거나 이전입니다."
                elif not resolution:
                    skipped = "일 단위 등으로 표시되어 시간·분 단위 비교가 어렵습니다."
                elif prev_up < 0 or (source is not None and not _precise_uptime(source)):
                    skipped = "직전 가동시간의 정밀도가 부족합니다."
                else:
                    tolerance = max(600, resolution)
                    if up + tolerance < expected and up < prev_up:
                        level, summary = "warn", f"재부팅 감지 · 가동 {fmt_uptime(up)}"
                    elif up + tolerance < elapsed:
                        level, summary = "warn", f"점검 사이 재시작 추정 · 가동 {fmt_uptime(up)}"
                    if level == "warn":
                        ev[:0] = [f"직전 가동 {fmt_uptime(prev_up)} · 점검 간격 {fmt_uptime(elapsed)}",
                                  f"연속 가동 예상 {fmt_uptime(expected)} · 현재 {fmt_uptime(up)}",
                                  "재시작 시각과 원인은 장비 로그 및 예정된 작업 내역에서 확인하세요."]
            elif resolution and up < 3600:
                level, summary = "warn", f"최근 재부팅: 가동 {fmt_uptime(up)}"
            item = check("uptime", "가동시간", level, summary, ev, r)
            if changed:
                item["identity_changed"] = True
            elif skipped:
                item["comparison_skipped"] = skipped
                # Keep the observation visible but preserve the last usable fleet reference.
                if elapsed <= 0 or not resolution:
                    item["skip_uptime_baseline"] = True
            elif level == "warn" and prev_up is not None and prev_ts:
                item["interval_start"] = prev_ts
            checks.append(item)
        else:
            checks.append(_failed("uptime", "가동시간", r))

    r = dc.results.get("cpu")
    if r:
        parsed = parse_resource(role,platform,"cpu",r.output) if r.ok else None
        if parsed:
            val = parsed.get("1m")
            metrics["cpu"] = val
            metrics["cpu_detail"] = parsed
            if "user" in parsed:
                detail = f"user {parsed['user']}% · system {parsed['system']}% · idle {parsed['idle']}%"
            else:
                names = {"1s": "Last 1 sec", "5s": "Last 5 sec", "1m": "Last 1 min", "5m": "Last 5 min"}
                detail = " · ".join(f"{label} {parsed[k]:g}%" for k, label in names.items() if parsed.get(k) is not None)
                if len(parsed.get("slots", [])) > 1:
                    detail += " (슬롯 중 최대)"
            if val is None:
                level, summary = "unknown", "1분 평균 CPU 사용률을 확인할 수 없습니다."
            else:
                level = "crit" if val >= th["cpu_crit"] else "warn" if val >= th["cpu_warn"] else "ok"
                summary = f"{val:g}%"
                if level != "ok":
                    summary += f" (기준 {th['cpu_warn']:g}%/{th['cpu_crit']:g}%)"
                elif "user" not in parsed:
                    summary += " (1분 평균)"
            checks.append(check("cpu", "CPU", level, summary, [detail], r))
        else:
            checks.append(_failed("cpu", "CPU", r))

    r = None if "memory" in dc.excluded else (dc.results.get("memory") or (dc.results.get("version") if aoss else None))   # 3810M: show system 안에 메모리
    if r:
        parsed = parse_resource(role,platform,"memory",r.output) if r.ok else None
        if parsed:
            val = parsed["used_pct"]
            metrics["mem"] = val
            metrics["mem_detail"] = parsed
            level = "crit" if val >= th["mem_crit"] else "warn" if val >= th["mem_warn"] else "ok"
            if role == "BB" and "free_kb" in parsed:
                detail = f"Free {parsed['free_kb'] // 1024:,}MB (FreeRatio {parsed['free_ratio']:g}%) / Total {parsed['total_kb'] // 1024:,}MB"
                if aoss:
                    detail += " · 장비는 바이트로 표시(MB로 환산)"
            elif "total_kb" in parsed:
                detail = f"Used {parsed['used_kb'] // 1024:,}MB / Total {parsed['total_kb'] // 1024:,}MB"
            else:
                detail = f"FreeRatio {parsed['free_ratio']:g}%"
            summary = f"{val:g}% 사용" + (f" (기준 {th['mem_warn']:g}%/{th['mem_crit']:g}%)" if level != "ok" else "")
            observation = check("memory", "메모리", level, summary, [detail], r)
            # Some parsers use row 1 for a device-wide total in a report.
            # A total without a slot identity cannot clear a slot alarm.
            if role == "BB" and not re.search(r"(?im)^\s*(?:slot(?:\s+|$)|member\s*:?\s*\d)", P.clean(r.output)):
                observation["aggregate_only"] = True
            checks.append(observation)
        else:
            checks.append(_failed("memory", "메모리", r))


# ------------------------------------------------------------------ 백본

def _ospf_check(peers, base, nb, result):
    """Compare the same link, even when one router is reached over several VLANs."""
    def identity(peer):
        return " | ".join(peer.get(k, "") for k in ("router_id", "area", "address", "interface"))

    # An identified row proves presence, but only a measured state can set a
    # baseline or close an incident on that specific adjacency.
    measured = [p for p in peers if p["state"]]
    unreadable = [p for p in peers if not p["state"]]
    old_ids = set(base.get("ospf", []))
    missing_ids = old_ids - {p["router_id"] for p in peers}
    old_links = set(base.get("ospf_adjacencies", []))
    missing = old_links - {identity(p) for p in peers}
    # Router-only legacy baselines cannot tell us how many links existed.
    absent = sorted(missing | (missing_ids - {k.split(" | ", 1)[0] for k in missing}))
    full = set(base.get("ospf_full", []))
    pending = set(base.get("ospf_pending", [])) | missing
    evidence = [f"{key}: 인접 사라짐" for key in absent]
    counts = {}
    warning = reference = allowed = recovery_pending = False
    bad = 0
    for peer in measured:
        key = identity(peer)
        raw, _, suffix = peer["state"].upper().partition("/")
        state = {"FULL": "Full", "2-WAY": "2-Way", "2WAY": "2-Way"}.get(raw, raw.title())
        counts[state] = counts.get(state, 0) + 1
        name = f"{peer['router_id']} ({peer['interface'] or peer['address']})"
        if state == "Full":
            full.add(key)
            pending.discard(key)
        elif state == "2-Way":
            remote = peer.get("neighbor_role", suffix).upper()
            local = peer.get("local_role", "").upper()
            network = peer.get("network_type", "").upper()
            required = (bool({local, remote} & {"DR", "BDR"}) or
                        bool({network, remote} & {"P2P", "P-2-P", "POINT-TO-POINT", "POINT-TO-MULTIPOINT", "VIRTUAL-LINK"}))
            if network in ("BROADCAST", "NBMA") and local == remote == "DROTHER":
                allowed = True
                full.discard(key)
                pending.discard(key)
                why = "양쪽 모두 DROther · 정상"
            elif required or key in full or key in pending:
                warning = True
                recovery_pending |= key in full or key in pending
                why = "Full 필요" if required else "이전 Full에서 변경" if key in full else "이전 이상"
                if key in pending:
                    why += " · 복구 미확인"
                pending.add(key)
            else:
                reference = True
                why = "양방향 통신 확인 · Full 필요 여부 미확인"
            evidence.append(f"{name} 2-Way · {why}")
        else:
            bad += 1
            pending.add(key)
            evidence.append(f"{name} {peer['state']}")
    if measured or missing:
        nb.update(ospf=sorted(old_ids | {p["router_id"] for p in measured}),
                  ospf_adjacencies=sorted(old_links | {identity(p) for p in measured}),
                  ospf_full=sorted(full), ospf_pending=sorted(pending))
    # A repaired link can return to Full while a different row is unreadable.
    # Retain that recovery until the whole table can be assessed in one poll.
    resolved = not pending and not absent and bool(base.get("ospf_pending") or base.get("ospf_resolution_pending"))
    if resolved and unreadable:
        nb["ospf_resolution_pending"] = True
    else:
        nb.pop("ospf_resolution_pending", None)
    if not unreadable and not absent and not bad and not counts.get("2-Way"):
        return check("ospf", "OSPF", "ok", f"인접 {len(peers)}개 모두 Full", [], result)
    if bad or absent:
        level = "crit"
    elif warning:
        level = "warn"
    elif unreadable:
        level = "unknown"
    else:
        level = "info" if reference else "ok"
    parts = [f"이웃 {len(peers)}개", f"Full {counts.get('Full', 0)}개"]
    parts.extend(f"{name} {n}개" for name, n in counts.items() if name != "Full")
    if absent:
        parts.append(f"인접 사라짐 {len(absent)}개")
    if unreadable:
        names = ", ".join(p["interface"] or p["address"] for p in unreadable[:3])
        parts.append(f"상태 확인 불가 {len(unreadable)}개 ({names})")
        evidence.extend(f"{p['router_id']} ({p['interface'] or p['address']}) · 목록에 있음 · 상태 확인 불가"
                        for p in unreadable)
    if warning:
        parts.append("Full 복구 미확인" if recovery_pending else "Full 연결 필요")
    elif reference:
        parts.append("Full 필요 여부 미확인")
    elif allowed:
        parts.append("양쪽 모두 DROther")
    observation = check("ospf", "OSPF", level, " · ".join(parts), evidence, result)
    if unreadable:
        observation["partial"] = True
    elif resolved:
        # An unrelated neighbor may still be informational at 2-Way.
        observation["resolved_links"] = True
    return observation


def eval_backbone(dc: DeviceCollection, base: dict, checks: list, metrics: dict, platform: str = "",
                  th: dict | None = None) -> dict:
    """base를 갱신한 사본을 돌려줍니다. platform='aos-s'면 ArubaOS-Switch(3810M 등) 해석을 씀."""
    nb = dict(base)
    aoss = platform == "aos-s"
    parse_power, parse_fan = (A.parse_power, A.parse_fans) if aoss else (P.parse_power, P.parse_fan)
    parse_interfaces = A.parse_interfaces if aoss else P.parse_interfaces
    parse_lagg = A.parse_lacp if aoss else P.parse_lagg
    parse_ospf = A.parse_ospf if aoss else P.parse_ospf
    parse_vrrp = A.parse_vrrp if aoss else P.parse_vrrp

    r = dc.results.get("device")
    if r:
        slots = P.parse_device_slots(r.output) if r.ok else []
        if slots:
            bad = [s for s in slots if s["state"].lower() in ("fault", "faulty", "abnormal", "offline")]
            now_ids = {s["slot"] for s in slots if s["state"].lower() not in ("absent",)}
            missing = sorted(set(base.get("slots", [])) - now_ids)
            if bad:
                checks.append(check("device", "슬롯/IRF", "crit", f"비정상 슬롯 {len(bad)}개", [s["line"] for s in bad], r))
            elif missing:
                checks.append(check("device", "슬롯/IRF", "crit", f"기준 대비 사라진 슬롯: {', '.join(missing)}", [], r))
            else:
                roles = ", ".join(f"{s['slot']}:{s['state']}" for s in slots)
                checks.append(check("device", "슬롯/IRF", "ok", f"{len(slots)}개 정상 ({roles})", [], r))
            if "slots" not in base:
                nb["slots"] = sorted(now_ids)
        elif r.ok and base.get("slots") and P.feature_table_observed(r.output, "device"):
            checks.append(check("device", "슬롯/IRF", "crit", "기준 대비 슬롯 목록 사라짐",
                                [f"{slot}: 목록에 없음" for slot in base["slots"]], r))
        else:
            checks.append(_failed("device", "슬롯/IRF", r))

    for key, label, parser in (("power", "전원", parse_power), ("fan", "팬", parse_fan)):
        r = dc.results.get(key)
        if not r:
            continue
        items = parser(r.output) if r.ok else []
        bkey = f"{key}_states"
        prev = base.get(bkey, {})
        cur = {f"{i['slot']}/{i['id']}": i["state"] for i in items}
        # Track the last definite state per slot and unit. An empty bay is
        # harmless initially but can neither erase a fault nor retire a monitor.
        observed = dict(prev)
        for unit, state in cur.items():
            if unit not in prev or state.lower() == "normal" or state.lower() in P.BAD_HW:
                observed[unit] = state
        if observed != prev:
            nb[bkey] = observed
        pending = sorted(unit for unit, state in prev.items() if state.lower() in P.BAD_HW
                         and cur.get(unit, "").lower() not in ("normal", *P.BAD_HW))
        bad = [i for i in items if i["state"].lower() in P.BAD_HW]
        lost = [i for i in items if i["state"].lower().replace(" ", "") in ("absent", "off", "notsupply")
                and prev.get(f"{i['slot']}/{i['id']}", "").lower() == "normal"]
        missing = [f"{unit}: 기준 대비 목록에 없음" for unit, state in prev.items()
                   if unit not in cur and state.lower() == "normal"]
        normal = sum(1 for i in items if i["state"].lower() == "normal")
        if not r.ok or (not items and not P.feature_table_observed(r.output, key)):
            # A failed read cannot establish that a healthy unit disappeared.
            item = _failed(key, label, r)
        elif bad or lost or missing:
            item = check(key, label, "crit", f"이상 {len(bad) + len(lost) + len(missing)}개 / 전체 {len(items)}개",
                         [i["line"] for i in bad + lost] + missing, r)
        elif pending:
            item = check(key, label, "unknown", "", [], r)
        elif not items:
            item = _failed(key, label, r)
        else:
            absent = len(items) - normal
            item = check(key, label, "ok", f"Normal {normal}개" + (f" · 미장착 {absent}개" if absent else ""), [], r)
        if pending:
            item["recovery_pending"] = pending
            item["partial"] = True
            names = ", ".join(unit.lstrip("/") for unit in pending)
            item["summary"] = " · ".join(filter(None, (item["summary"], f"{names} 복구 미확인")))
        checks.append(item)

    r = dc.results.get("interface")
    if r:
        intfs = parse_interfaces(r.output) if r.ok else {}
        if intfs:
            phys = {k: v for k, v in intfs.items() if P.is_physical_or_agg(k)}
            ups = {k for k, v in phys.items() if v == "UP"}
            metrics["intf_up"] = len(ups)
            metrics["intf_total"] = len(phys)
            if "intf_up" not in base:
                nb["intf_up"] = sorted(ups)
                checks.append(check("interface", "인터페이스", "ok", f"UP {len(ups)}개 기준 저장", [], r))
            else:
                was = set(base["intf_up"])
                down = sorted(n for n in was - ups if intfs.get(n) != "ADM")
                new = sorted(ups - was)
                nb["intf_up"] = sorted(was | ups)
                if down:
                    ev = [f"{n}: {intfs.get(n, '목록에 없음')}" for n in down]
                    checks.append(check("interface", "인터페이스", "crit", f"기준 대비 Down {len(down)}개: {', '.join(down[:4])}{' 외' if len(down) > 4 else ''}", ev, r))
                else:
                    s = f"UP {len(ups)}개 · 기준 대비 변화 없음"
                    if new:
                        s += f" · 새로 UP {len(new)}개"
                    checks.append(check("interface", "인터페이스", "ok", s, [f"새로 UP: {', '.join(new[:6])}"] if new else [], r))
        else:
            checks.append(_failed("interface", "인터페이스", r))

    r = dc.results.get("lagg")
    if r:
        groups = parse_lagg(r.output) if r.ok else {}
        if r.ok and (groups or (base.get("lagg") and P.feature_table_observed(r.output, "lagg"))):
            prev = base.get("lagg", {})
            dec = [f"{g}: Selected {prev[g]} → {v['selected']}" for g, v in groups.items() if g in prev and v["selected"] < prev[g]]
            gone = [f"{g}: 집계 그룹 사라짐" for g in prev if g not in groups]
            unsel = [f"{g}: Unselected {v['unselected']}" for g, v in groups.items() if v["unselected"] > 0]
            if dec or gone:
                checks.append(check("lagg", "LACP", "crit", "Selected 포트 감소", dec + gone, r))
            elif unsel:
                checks.append(check("lagg", "LACP", "warn", f"Unselected 포트 있음 ({len(unsel)}개 그룹)", unsel, r))
            else:
                checks.append(check("lagg", "LACP", "ok", f"{len(groups)}개 그룹 모두 Selected", [], r))
            merged = dict(prev)
            for g, v in groups.items():
                merged[g] = max(prev.get(g, 0), v["selected"])
            nb["lagg"] = merged
        else:
            checks.append(_empty_feature("lagg", "LACP", r))

    r = dc.results.get("ospf")
    if r:
        peers = parse_ospf(r.output, include_unreadable=True) if r.ok else []
        if r.ok and (peers or ((base.get("ospf") or base.get("ospf_adjacencies"))
                               and P.feature_table_observed(r.output, "ospf"))):
            checks.append(_ospf_check(peers, base, nb, r))
        else:
            checks.append(_empty_feature("ospf", "OSPF", r))

    r = dc.results.get("vrrp")
    if r:
        groups = parse_vrrp(r.output, include_unreadable=True) if r.ok else []
        if r.ok and (groups or (base.get("vrrp") and P.feature_table_observed(r.output, "vrrp"))):
            prev = {k: v for k, v in base.get("vrrp", {}).items() if v in P.VRRP_ROLES}
            observed = {f"{g['interface']}/{g['vrid']}": g["state"] for g in groups}
            cur = {k: v for k, v in observed.items() if v in P.VRRP_STATES}
            unreadable = sorted(observed.keys() - cur.keys())
            missing = [f"{k}: 기준 대비 그룹 사라짐" for k in prev if k not in observed]
            init = [f"{k} {v}" for k, v in cur.items() if v in ("Initialize", "Inactive")]
            changed = {k: prev[k] for k, v in cur.items()
                       if k in prev and prev[k] != v and v not in ("Initialize", "Inactive")}
            masters = sum(1 for v in cur.values() if v == "Master")
            metrics["vrrp"] = cur
            if missing or init:
                parts = ([f"그룹 사라짐 {len(missing)}개"] if missing else []) + ([f"비활성 그룹 {len(init)}개"] if init else [])
                checks.append(check("vrrp", "VRRP", "crit", " · ".join(parts), missing + init, r))
            elif changed:
                evidence = [f"{k}: {old} → {cur[k]}" for k, old in changed.items()]
                evidence.append("이력·보고서 → VRRP 이력에서 변경을 검토하세요. ‘확인 및 기준 재설정’ 후 다음 점검 역할을 새 기준으로 사용합니다.")
                role_check = check("vrrp", "VRRP", "warn", f"역할 변화 {len(changed)}개", evidence, r)
                checks.append({**role_check, "role_changes": changed})
            else:
                checks.append(check("vrrp", "VRRP", "ok", f"{len(cur)}개 그룹 · Master {masters} / Backup {len(cur) - masters}", [], r))
            if unreadable:
                c = checks[-1]
                message = ", ".join(unreadable[:4]) + " 상태 확인 불가"
                if c["level"] == "ok":
                    c.update(level="unknown", summary=message)
                else:
                    c["summary"] += " · " + message
                c.update(partial=True, unreadable_groups=unreadable)
                for k in unreadable:
                    prior = f" · 기준 {prev[k]}" if k in prev else ""
                    c["evidence"].append(f"{k}: 목록에 있음 · 상태 해석 불가{prior}")
            checks[-1]["baseline_roles"] = prev
            # Seed each group independently on its first real role.
            valid = {k: v for k, v in cur.items() if v in P.VRRP_ROLES}
            if valid or prev:
                nb["vrrp"] = {**valid, **prev}
        else:
            checks.append(_empty_feature("vrrp", "VRRP", r))
    # 링크 CRC(Comware: display interface): 관리자 확인 이후 crc_min(기본 30)개 이상 늘어난 링크
    r = dc.results.get("crc")
    if r is not None:
        th = th or {}
        aos = platform == "aos-s"
        crc = ((A.parse_port_errors if aos else P.parse_crc_comware)(r.output)) if r.ok else {}
        what, unit, lab = ("포트", "에러", "포트 수신 에러") if aos else ("링크", "CRC", "링크 CRC")
        if crc:
            metrics["crc"] = crc
            ack = base.get("crc_ack") or {}
            lim = th.get("crc_min", 30)
            items = []
            unreadable = [key for key, n in crc.items() if n is None]
            for intf, n in crc.items():
                if n is None:
                    continue
                inc = _delta(n, ack.get(intf, 0))
                if inc >= lim:
                    items.append({"target": intf, "value": n, "delta": inc,
                                  "detail": f"{unit} {n:,}개 · 기준 대비 +{inc:,}개 ≥ {lim:g}", "level": "warn"})
            nonzero = sum(1 for v in crc.values() if v)
            if items:
                c = check("crc", lab, "warn", f"{unit} {lim:g}개 이상 {what} {len(items)}개: " + ", ".join(i["target"] for i in items[:3])
                          + (" 외" if len(items) > 3 else ""), [f"{i['target']}: {i['detail']}" for i in items][:8], r)
            else:
                c = check("crc", lab, "ok", f"포트 {len(crc)}개 · {unit} {lim:g}개 이상 늘어난 {what} 없음"
                          + (f" · {unit} 1개 이상 포트 {nonzero}개(전체 지우기 대상)" if aos and nonzero else ""), [], r)
            if unreadable:
                c["partial"] = True
                note = f"{unit} 확인 불가 · " + ", ".join(unreadable[:3])
                if items:
                    c["summary"] += " · " + note
                else:
                    c.update(level="unknown", summary=note)
            c["items"] = items
            if items:
                c["table"] = {"cols": ["인터페이스" if not aos else "포트", f"{unit}(장비 값)", "확인 이후 증가"],
                              "rows": [[i["target"], i["value"], i["delta"]] for i in items], "levels": ["warn"] * len(items)}
            checks.append(c)
        elif not r.ok:
            checks.append(check("crc", "링크 CRC", "info", f"명령 실패(점검 결과에는 영향 없음): {r.error or '응답 없음'}", [], r))
    return nb


def eval_ifnet(dc, base, nb, checks, metrics, now) -> bool:
    from .ifnet_history import advance_parsed,parse_ifnet,pending
    result=dc.results.get("ifnet")
    prior=base.get("ifnet")
    if result is None:
        return False
    readable=False
    if result.ok:
        interface=dc.results.get("interface")
        states=P.parse_interfaces(interface.output) if interface and interface.ok else {}
        parsed=parse_ifnet(result.output)
        readable=parsed["readable"]
        state=advance_parsed(prior,parsed,observed=now,interface_states=states)
        if state is not None:
            nb["ifnet"]=state
    else:
        state=prior
    rows=pending(state)
    last_success = state.get("last_success") if state else None
    metrics["ifnet"]={"last_success":last_success, "failed":not readable,"pending_ports":len(rows)}
    summary = f"확인 필요 포트 {len(rows)}개 · 미확인 로그 {sum(r['count'] for r in rows)}건" if rows else ""
    if readable:
        level = "warn" if rows else "ok"
        summary = summary or "신규 IFNET 변동 없음"
    else:
        if result.ok:
            gap = "IFNET 일부 출력 해석 불가" if parsed["events"] else "IFNET 확인 불가 · 출력 해석 불가"
        else:
            gap = "IFNET 수집 실패 · " + (result.error or "응답 없음")
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(last_success)) if last_success is not None else "기록 없음"
        summary = " · ".join(filter(None, (summary, gap, "마지막 정상 수집 " + stamp)))
        level = "warn" if rows else "unknown" if result.ok else "info"
    c=check("ifnet","IFNET 변동",level,summary,[],result)
    if result.ok and not readable:
        c["unparsed"] = True
        if not rows:
            c["unassessed"] = True
    c["items"]=[{**r,"value":r["count"],"delta":r["count"],"level":"warn",
        "detail":f"PHY +{r['phy']} / LINK +{r['link']} · 실제 DOWN {r['down']}회 · {r['state']}"} for r in rows]
    if rows:
        c["table"]={"cols":["포트","PHY 증가","LINK 증가","실제 DOWN","최종 상태","마지막 발생"],
            "rows":[[r["display_port"],r["phy"],r["link"],r["down"],r["state"],r["last_time"]] for r in rows],
            "levels":["warn"]*len(rows)}
    checks.append(c)
    return readable


# ------------------------------------------------------------------ 컨트롤러(MM·WLC) 추가 점검

# 판정 규칙이 따로 있는 명령(나머지는 generic_check로 '원본 확인용' 항목을 만듦)
HANDLED_RESULTS = {"version", "cpu", "memory", "log", "device", "power", "fan", "interface", "lagg", "ospf", "vrrp", "crc", "ifnet",
                   "switches", "membership", "load", "wlog", "port", "acl", "radius", "ap_load"}


def _radius_answers(values: dict, has_pair: bool) -> int | None:
    """Tot Rsp is a fallback for older formats without either Acc or Rej column."""
    if not has_pair:
        return values.get("responses")
    acc, rej = values.get("accepts"), values.get("rejects")
    return None if acc is None or rej is None else acc + rej


def eval_radius(r: CmdResult, th: dict, base: dict, nb: dict, metrics: dict) -> dict[str, Any]:
    """RADIUS 인증 서버(show aaa authentication-server radius statistics): 서버별 Acc · Rej · Tmout.

    판정: 장비에 보이는 숫자 그대로 **Tmout이 Acc + Rej보다 크면 주의**, 아니면 정상.
      예) Acc 725, Rej 0, Tmout 91 → 91 < 725 → 정상
    관리자가 '지우기'를 했으면 그때부터 쌓인 값으로 비교합니다(장비 카운터를 지우면 장비 숫자와 같음).
    AvgRspTm·Tot Rq 등 다른 숫자는 표에 그대로 보여 주기만 합니다."""
    servers = P.parse_radius_stats(r.output)
    if not servers:
        return check("radius", "RADIUS 인증 서버", "unknown", "서버 통계를 읽지 못했습니다(원본 출력 확인)", [], r)
    keys = ("requests", "responses", "accepts", "rejects", "timeouts", "rd_err", "unreachable")
    cur_all = {s["server"]: {k: s.get(k) for k in keys + ("avg_ms",)} for s in servers}
    metrics["radius"] = dict(cur_all)
    ack = base.get("radius_ack") or {}
    nb["radius_last"] = cur_all
    fmt = lambda v: "-" if v is None else f"{v:,}"
    rows, levels, items, whys = [], [], [], {}
    for s in servers:
        name = s["server"]
        a = ack.get(name) or {}
        v = {k: _delta(s.get(k), a.get(k)) for k in keys} if a else {k: s.get(k) for k in keys}
        acc, rej, to = v.get("accepts"), v.get("rejects"), v.get("timeouts")
        has_pair = "accepts" in s or "rejects" in s
        ans = _radius_answers(v, has_pair)
        basis = "Acc+Rej" if has_pair else "Tot Rsp"
        if to is None or ans is None:
            lv, why = "unknown", f"Tmout 또는 {basis} 값 누락"
        elif to > ans:
            lv, why = "warn", f"Tmout {to:,} > {basis} {ans:,}"
        else:
            lv, why = "ok", ""
        if lv == "warn":
            items.append({"target": name, "value": f"Acc {fmt(acc)} · Rej {fmt(rej)} · Tmout {fmt(to)}" + (" (관리자 확인 이후)" if a else ""),
                          "delta": to, "detail": why, "level": lv})
        avg = s.get("avg_ms")
        rows.append([name, fmt(acc), fmt(rej), fmt(ans), fmt(to), f"{avg}ms" if avg is not None else "-",
                     fmt(v.get("requests")), LEVEL_LABEL[lv]])
        levels.append(lv)
        whys[name] = why
        metrics["radius"][name] = {**cur_all[name], "level": lv, "why": why,
                                   "answers": _radius_answers(s, has_pair), "after_ack": bool(a),
                                   "judged": {**v, "answers": ans}}
    level = worst(levels)
    since = " (확인한 서버는 확인 이후 증가분 적용)" if ack else ""
    if level == "ok":
        summ = f"서버 {len(servers)}대 모두 정상{since}"
    else:
        bad = [x["server"] for x, lv in zip(servers, levels) if lv != "ok"]
        counts = " · ".join(f"{LEVEL_LABEL[lv]} {levels.count(lv)}대" for lv in ("warn", "unknown") if lv in levels)
        summ = f"서버 {len(servers)}대 중 {counts}{since}: " + "; ".join(f"{n} {whys[n]}" for n in bad[:2])
    c = check("radius", "RADIUS 인증 서버", level, summ,
              ["기준: Tmout이 Acc + Rej보다 크면 주의 · 두 열이 없는 형식에서는 Tot Rsp 사용"], r)
    answer_col = "Acc+Rej" if all("accepts" in s or "rejects" in s for s in servers) else "응답 건수"
    c["table"] = {"cols": ["Server", "Acc", "Rej", answer_col, "Tmout", "AvgRspTm", "Tot Rq", "판정"], "rows": rows, "levels": levels}
    c["items"] = items
    return c


def generic_check(cid: str, r: CmdResult) -> dict[str, Any]:
    if r.assessed_metric is not None:
        metric=r.assessed_metric
        if not r.ok or metric["value"] is None:
            return check(cid,r.label,"unknown","측정값 또는 단위를 확인하지 못했습니다.",[],r)
        return check(cid,r.label,metric["level"],f"{metric['value']:g} {metric['unit']}",[],r)
    if not r.ok:
        return check(cid, r.label, "info", f"명령 실패(점검 결과에는 영향 없음): {r.error or '응답 없음'}", [], r)
    lines = [l for l in r.output.split("\n") if l.strip()]
    if not lines:
        return check(cid, r.label, "info", "해당하는 줄 없음", [], r)
    return check(cid, r.label, "info", f"{len(lines)}줄 · 원본 출력에서 확인", [l.strip()[:200] for l in lines[:3]], r)


def _opt_fail(key: str, label: str, r: CmdResult) -> dict[str, Any]:
    return check(key, label, "info", f"명령 실패(점검 결과에는 영향 없음): {r.error or '응답 없음'}", [], r)


def _delta(cur, ack):
    """누적 카운터의 '관리자 확인 이후' 증가분. 장비에서 지워져 값이 줄었으면 지금 값 그대로."""
    if cur is None:
        return None
    if ack is None:
        return cur
    return cur - ack if cur >= ack else cur


def eval_controller_extras(dc: DeviceCollection, metrics: dict, checks: list, since: float,
                           th: dict | None = None, base: dict | None = None, nb: dict | None = None,
                           vrrp_master_only: bool = False) -> None:
    """WLC 추가 명령: 로그(CRIT·ALRT·EMERG·VRRP·13352), VRRP 상태, 포트 링크 이벤트, ACL, RADIUS, AP 분배."""
    import datetime as _dt
    hm = _dt.datetime.fromtimestamp(since).strftime("%m/%d %H:%M")

    r = dc.results.get("wlog")
    if r is not None:
        if not r.ok:
            checks.append(_opt_fail("wlog", "로그", r))
        else:
            groups = P.parse_aruba_log_groups(r.output, since)
            for key, label, _needles, lv_new in P.ARUBA_LOG_GROUPS:
                g = groups[key]
                if not g["total"]:
                    checks.append(check(key, label, "ok" if lv_new != "info" else "info", "로그에 없음", [], r))
                    continue
                if g["new"] is None:     # 로그 시각을 읽지 못함 → 개수만
                    lv = "info"
                    summ = f"로그 전체에 {g['total']}건(시각을 읽지 못해 새로 생긴 건지 확인 불가)" if g["total"] else "없음"
                    ev = g["last_lines"]
                elif g["new"]:
                    lv = lv_new
                    summ = f"지난 점검({hm}) 이후 {g['new']}건 · 로그 전체 {g['total']}건"
                    ev = g["new_lines"]
                else:
                    lv = "ok" if lv_new != "info" else "info"
                    summ = f"지난 점검({hm}) 이후 없음" + (f" · 로그 전체 {g['total']}건" if g["total"] else "")
                    ev = []
                c = check(key, label, lv, summ, [e[:220] for e in ev], r)
                if g["new"] and g["latest"]:
                    c["logs"] = [{"time": "", "ts": g["latest"], "text": (g["new_lines"] or [""])[0][:300]}]
                checks.append(c)
            metrics["wlog"] = {k: {"total": v["total"], "new": v["new"]} for k, v in groups.items()}

    r = dc.results.get("vrrp")
    if r is not None:
        groups = P.parse_vrrp_aruba(r.output) if r.ok else []
        hidden = 0
        if vrrp_master_only and groups:
            # 이 장비는 Master 그룹만 운영(나머지는 일부러 내려 둠) → Master만 보고 나머지는 판정·이력에서 뺌
            keep = [g for g in groups if g["state"].upper() == "MASTER"]
            states_known = all(g["state"].upper() in ("MASTER", "BACKUP", "INIT") for g in groups)
            hidden, groups = len(groups) - len(keep), keep
            if not groups:
                if states_known:
                    c = check("vrrp", "VRRP", "info", f"Master 그룹 없음 · 내려 둔 그룹 {hidden}개는 판정에서 제외", [], r)
                    c["not_applicable"] = True
                else:
                    c = _failed("vrrp", "VRRP", r)
                checks.append(c)
        if groups:
            cur = {f"Vlan{g['vlan'] or '?'}/{g['vrid']}": g["state"] for g in groups}
            metrics["vrrp"] = cur          # 점검 사이 역할이 바뀌면 VRRP 이력에 남음
            bad = [f"VRID {g['vrid']} (vlan {g['vlan'] or '?'}): Admin {g['admin'] or '?'}, {g['state'] or '?'}"
                   for g in groups if g["state"].upper() not in ("MASTER", "BACKUP")]
            masters = sum(1 for v in cur.values() if v.upper() == "MASTER")
            if bad:
                checks.append(check("vrrp", "VRRP", "warn", f"Master/Backup 아닌 그룹 {len(bad)}개", bad, r))
            else:
                checks.append(check("vrrp", "VRRP", "ok", f"{len(cur)}개 그룹 · Master {masters} / Backup {len(cur) - masters}"
                                    + (f" · 내려 둔 그룹 {hidden}개 제외" if hidden else ""),
                                    [f"{k} {v}" for k, v in cur.items()][:8], r))
        elif not r.ok:
            checks.append(_opt_fail("vrrp", "VRRP", r))
        elif not hidden:
            checks.append(check("vrrp", "VRRP", "info", "VRRP 그룹 없음(구성되지 않았거나 출력 형식 다름 · 원본 확인)", [], r))

    th = th or {}
    base = base or {}
    nb = nb if nb is not None else {}

    r = dc.results.get("port")
    if r is not None:
        if not r.ok:
            checks.append(_opt_fail("port", "포트 링크 이벤트", r))
        else:
            ev = P.parse_port_link_events(r.output)
            metrics["port_events"] = {}
            ack = dict(base.get("port_ack") or {})
            last = dict(base.get("port_last") or {})
            gaps = dict(base.get("port_uncertain") or {})
            items, rows, levels = [], [], []
            missing, uncertain = set(), []
            for port, cur in ev.items():
                previous = ack.get(port, [])
                size = max(len(previous), len(cur))
                # With an Up/Down header the parser already supplies both
                # positions. A lone unlabelled count could be either column.
                if len(cur) == 1 and size > 1:
                    values = [None] * size
                else:
                    values = cur + [None] * (size - len(cur))
                metrics["port_events"][port] = values
                baseline = previous + [None] * (size - len(previous))
                prior = list(last.get(port, previous))
                prior += [None] * (size - len(prior))
                anchors = list(gaps.get(port, []))
                anchors += [None] * (size - len(anchors))
                deltas = []
                for i, value in enumerate(values):
                    if value is None:
                        missing.add(i)
                        deltas.append(None)
                        continue
                    if baseline[i] is None or value == 0:
                        # A directly measured zero starts a new counter interval.
                        baseline[i] = value
                        anchors[i] = None
                    elif prior[i] is not None and value < prior[i]:
                        # Without a zero we can only count growth observed
                        # after the drop, not infer a reset or exact total.
                        anchors[i] = value
                    prior[i] = value
                    start = anchors[i] if anchors[i] is not None else baseline[i]
                    deltas.append(value - start)
                last[port], ack[port] = prior, baseline
                if any(n is not None for n in anchors):
                    gaps[port] = anchors
                    uncertain.append(port)
                else:
                    gaps.pop(port, None)
                inc = sum(n for n in deltas if n is not None)
                partial = None in values or port in gaps
                display = " / ".join("미수집" if v is None else f"{v:,}" for v in values)
                rows.append([port, display, (f"최소 +{inc}" if inc else "확인 불가") if partial else inc])
                levels.append("warn" if inc else "unknown" if partial else "ok")
                if inc > 0:
                    detail = ("최소 " if partial else "") + f"링크 이벤트 +{inc:,}회"
                    if len(deltas) == 2:
                        for label, delta, anchor in zip(("Up", "Down"), deltas, anchors):
                            if delta is not None:
                                detail += f" · {label} " + ("최소 " if anchor is not None else "") + f"+{delta:,}"
                    items.append({"target": port, "value": display, "delta": inc,
                                  "detail": detail, "level": "warn"})
            if ev:
                nb.update(port_ack=ack, port_last=last)
                if gaps:
                    nb["port_uncertain"] = gaps
                else:
                    nb.pop("port_uncertain", None)
            if not ev:
                c = generic_check("port", r)
            elif items:
                c = check("port", "포트 링크 이벤트", "warn", f"확인 이후 링크 이벤트가 늘어난 포트 {len(items)}개",
                          [f"{i['target']}: {i['value']} · {i['detail']}" for i in items][:8], r)
            else:
                c = check("port", "포트 링크 이벤트", "ok", f"포트 {len(ev)}개 · 확인 이후 새 링크 이벤트 없음", [], r)
            if missing or uncertain:
                c["partial"] = True
                labels = {0: "Link Up", 1: "Link Down"}
                notes = []
                if missing:
                    notes.append(" · ".join(labels.get(i, f"{i+1}열") for i in sorted(missing)) + " 미수집")
                if uncertain:
                    c["uncertain_ports"] = uncertain
                    notes.append(", ".join(uncertain[:4]) + " 카운터 감소 · 0 미관측")
                note = " · ".join(notes)
                if items:
                    c["summary"] += " · " + note
                else:
                    c.update(level="unknown", summary=note + " · 전체 증가량 확인 불가")
            column = "이벤트 (Link Up / Link Down)" if any(len(row) == 2 for row in metrics["port_events"].values()) else "이벤트"
            c["table"] = {"cols": ["포트", column, "확인 이후 증가"], "rows": rows[:40],
                          "levels": levels[:40]}
            c["items"] = items
            checks.append(c)

    r = dc.results.get("acl")
    if r is not None:
        if not r.ok:
            checks.append(_opt_fail("acl", "ACL", r))
        else:
            lines = [l.strip() for l in r.output.split("\n") if l.strip()]
            checks.append(check("acl", "ACL", "info", lines[0][:160] if lines else "Total 줄 없음", lines[1:4], r))

    r = dc.results.get("radius")
    if r is not None:
        if not r.ok:
            checks.append(_opt_fail("radius", "RADIUS 인증 서버", r))
        else:
            checks.append(eval_radius(r, th, base, nb, metrics))

    r = dc.results.get("ap_load")
    if r is not None:
        if not r.ok:
            checks.append(_opt_fail("ap_load", "AP 분배", r))
        else:
            ld = P.parse_load_distribution(r.output)
            rows = ld["rows"]
            if rows:
                count = (f"{sum(v['active'] for v in rows.values())}대"
                         if all(v["active"] is not None for v in rows.values()) else "확인 불가")
                checks.append(check("ap_load", "AP 분배", "info",
                                    f"Active AP 합계 {count} · 컨트롤러 {len(rows)}대",
                                    [f"{ip}: Active {_load_value(v['active'])} / Standby {_load_value(v['standby'])}" for ip, v in rows.items()], r))
            else:
                checks.append(generic_check("ap_load", r))


# ------------------------------------------------------------------ 전체 평가

def _load_value(value: int | None, unit: str = "") -> str:
    return f"{value:,}{unit}" if value is not None else "미수집"

def _admin_coverage(device: dict, dc: DeviceCollection | None, metrics: dict, checks: list,
                    ifnet_readable: bool) -> dict[str, str]:
    """Record collection evidence separately from alert levels and acknowledgement."""
    coverage = {}
    skipped = device.get("skip") or ()
    for spec in commands_for(device["role"], platform=device.get("platform", "")):
        key = spec.id
        if key not in ("crc", "port", "radius", "ifnet"):
            continue
        if key in skipped or (dc is not None and key in dc.excluded):
            state = "excluded"
        elif dc is None:
            state = "unknown"
        elif not dc.connected:
            state = "unreachable"
        elif key not in dc.results:
            state = "unknown"
        elif not dc.results[key].ok:
            state = "command_failed"
        elif key == "ifnet":
            state = "ok" if ifnet_readable else "unparsed"
        elif key == "radius":
            # The worst level may be a warning even when another row is unreadable.
            levels = next((c.get("table", {}).get("levels") for c in checks if c["key"] == key), None)
            state = "ok" if levels and "unknown" not in levels else "unparsed"
        else:
            parsed = metrics.get("port_events" if key == "port" else "crc")
            partial = any(c.get("partial") for c in checks if c["key"] == key)
            state = "ok" if parsed and not partial else "unparsed"
        coverage[key] = state
    return coverage


def _check_peer_type(group: str, info: dict, ip: str, member: dict, link: dict, checks: list,
                     conn_base: dict, peer_types: dict) -> None:
    """Only compare a readable type reported by the same WLC for this peer."""
    conn = member["conn"].strip()
    if member["self"] or conn.upper() in ("", "N/A", "UNKNOWN", "-", "--"):
        return
    if member["state"] != "CONNECTED" and not member.get("state_unreported"):
        return
    conn_base.setdefault(ip, conn)
    observer = info["observer"]
    if not observer or info["source_ip"] == ip:
        return
    peers = peer_types.setdefault(group, {}).setdefault(observer, {})
    baseline = peers.setdefault(ip, conn)
    key = "cluster_type:" + json.dumps([group, observer, ip], ensure_ascii=False)
    if conn == baseline:
        link["observed_type"] = key
    else:
        source = info["membership_source"] or observer
        checks.append(check(key, f"클러스터 연결 방식 ({source})", "warn",
                            f"Connection-Type 변화: {baseline} → {conn}", [member["status_raw"]], source=source))


def evaluate_run(
    cfg: dict,
    collections: dict[str, DeviceCollection],
    clusters: dict[str, Any] | None,
    baselines: dict[str, dict],
    prev_metrics: dict[str, dict],
    now: float | None = None,
    *, device_recheck: bool = False,
) -> tuple[dict[str, Any], dict[str, dict]]:
    now = now or time.time()
    th = cfg["thresholds"]
    devices = [d for d in cfg["devices"] if d["enabled"]]
    by_ip = {d["host"]: d for d in devices}
    new_baselines: dict[str, dict] = {}
    results: dict[str, dict] = {}

    for d in devices:
        dc = collections.get(d["id"])
        checks: list[dict] = []
        metrics: dict[str, Any] = {}
        ifnet_readable = False
        base = baselines.get(d["id"], {})
        if dc is None or not dc.connected:
            err = dc.error if dc else "수집되지 않음"
            kind = dc.error_kind if dc else ""
            checks.append(check("ssh", "SSH 접속", "unknown", err, [], source=kind))
        else:
            eval_common(dc, d["role"], th, prev_metrics.get(d["id"]), metrics, checks, now, d.get("platform", ""), device=d)
            if d["role"] == "BB":
                nb = eval_backbone(dc, base, checks, metrics, d.get("platform", ""), th)
                if d.get("platform")=="comware":
                    ifnet_readable = eval_ifnet(dc,base,nb,checks,metrics,now)
                if nb != base:
                    new_baselines[d["id"]] = nb
            lr = dc.results.get("log")
            if lr is not None:
                logs = P.parse_logbuffer(lr.output, 100) if lr.ok else []
                metrics["log"] = logs[:100]
                if lr.ok:
                    vl = P.parse_vrrp_logs(lr.output)
                    if vl:
                        metrics["vrrp_logs"] = vl[:50]
                    # 장애·주의 항목마다 관련 장비 로그를 붙여 '언제' 일어났는지 보여 줌
                    all_logs = P.parse_logbuffer(lr.output, 3000)
                    for c in checks:
                        if c["level"] in ("warn", "crit"):
                            rel = P.related_logs(c["key"], c["evidence"] + [c["summary"]], all_logs)
                            if c["key"] == "interface":
                                # Keep raw context. The engine knows the original observation window.
                                for entry in rel:
                                    entry["ts"] = None
                            elif c["key"] == "uptime":
                                # Old reboots can remain in the log for months.
                                start = (prev_metrics.get(d["id"]) or {}).get("ts") or now - 3600
                                rel = [x for x in rel if x.get("ts") and start < x["ts"] <= now]
                            if rel:
                                c["logs"] = rel
                serious = [x for x in logs if x["severity"] is not None and x["severity"] <= 3]
                if not lr.ok:
                    checks.append(check("log", "로그", "info", "로그를 가져오지 못했습니다(점검 결과에는 영향 없음)", [], lr))
                else:
                    checks.append(check("log", "로그", "info",
                                        f"최근 {len(logs)}건 중 오류급 이상 {len(serious)}건" if logs else "로그 없음",
                                        [f"{x['time']} {x['module']} {x['message']}"[:200] for x in serious[:5]], lr))
            if d["role"] in ("MM", "WLC"):
                # A successful uptime read does not imply that the command log was collected.
                pts = (prev_metrics.get(d["id"]) or {}).get("wlog_ts")
                since = pts or (now - 60 * int(cfg["schedule"].get("interval_minutes", 60)))
                nbc = dict(base)
                eval_controller_extras(dc, metrics, checks, since, th, base, nbc,
                                       vrrp_master_only="vrrp_master_only" in (d.get("skip") or []))
                if nbc != base:
                    new_baselines[d["id"]] = nbc
            if dc.excluded:
                platform = d.get("platform", "")
                labels = {s.id: s.label for s in commands_for(d["role"], platform=platform)}
                labels.update(ospf="OSPF", memory="메모리")
                if platform != "aos-s":
                    labels["crc"] = "CRC"
                for item, reason in dc.excluded.items():
                    excluded = check(item, labels.get(item, item), "excluded", reason)
                    checks.append({**excluded, "excluded": True, "not_applicable": True})
            # 판정 규칙이 없는 명령(직접 추가한 명령 등)도 점검 항목에 보이게
            for cid, r in dc.results.items():
                if cid in HANDLED_RESULTS or any(c.get("cmd_id") == cid for c in checks):
                    continue
                checks.append(generic_check(cid, r))
        results[d["id"]] = {
            "id": d["id"], "name": d["name"], "role": d["role"], "host": d["host"], "group": d.get("group", ""),
            "cluster": d.get("cluster", ""), "site": d.get("site", ""), "platform": d.get("platform", ""), "protocol": d.get("protocol", "ssh"),
            "port": d.get("port", 23 if d.get("protocol") == "telnet" else 22),
            "connected": bool(dc and dc.connected), "error": (dc.error if dc else ""),
            "duration": round((dc.finished - dc.started), 1) if dc and dc.finished else None,
            "metrics": metrics, "checks": checks,
        }
        coverage = _admin_coverage(d, dc, metrics, checks, ifnet_readable)
        if coverage:
            results[d["id"]]["admin_coverage"] = coverage

    # ---------------- MM: show switches → WLC 상관분석
    mm_reports: dict[str, list[dict]] = {}
    mm_sources: list[str] = []
    mm_gap = "excluded" if any(d["role"] == "MM" for d in cfg["devices"]) else "unregistered"
    if device_recheck:
        mm_gap = "not_checked"
    unknown_status = set()
    for d in devices:
        if d["role"] != "MM":
            continue
        dc = collections.get(d["id"])
        if "switches" in (d.get("skip") or ()) or (dc and "switches" in dc.excluded):
            continue
        mm_gap = "unavailable"
        r = dc.results.get("switches") if dc and dc.connected else None
        if not r:
            continue
        rows = P.parse_show_switches(r.output) if r.ok else []
        unknown = {row["ip"] for row in rows if row["status"].upper() in {"-", "--", "N/A", "UNKNOWN"}}
        unknown_status.update(unknown)
        rows = [row for row in rows if row["ip"] not in unknown]
        if not rows and not unknown:
            results[d["id"]]["checks"].append(_failed("switches", "관리 컨트롤러", r))
            continue
        up = sum(1 for x in rows if x["status"] == "Up")
        unreg_down = [x for x in rows if x["status"] != "Up" and x["ip"] not in by_ip]
        level = "warn" if unreg_down else "unknown" if unknown else "ok"
        ev = [f"{x['name'] or x['ip']} ({x['ip']}) {x['status']}" for x in rows if x["status"] != "Up"]
        note = f" · 상태 확인 불가 {len(unknown)}대" if unknown else ""
        results[d["id"]]["checks"].append(check("switches", "관리 컨트롤러", level, f"Up {up} / 전체 {len(rows) + len(unknown)}{note}", ev, r))
        results[d["id"]]["metrics"]["managed_up"] = up
        results[d["id"]]["metrics"]["managed_total"] = len(rows) + len(unknown)
        mm_sources.append(d["name"])
        for row in rows:
            mm_reports.setdefault(row["ip"], []).append({**row, "source": d["name"]})

    def report_priority(row: dict) -> tuple:
        # A second manager can report an outage even when the first is healthy.
        sync = row.get("config_state", "").upper()
        return (row["status"] == "Down", row["status"] != "Up", sync not in ("", "UPDATE SUCCESSFUL"),
                bool(sync), row["source"])

    mm_by_ip = {ip: max(rows, key=report_priority) for ip, rows in mm_reports.items()}
    mm_source = ", ".join(sorted(mm_sources)) or None

    # ---------------- 클러스터(IN/OUT 등 여러 개)
    gdata: dict[str, dict] = {}
    cl_base = baselines.get("__cluster__", {})
    # Old databases only have an IP → type table. Its observer is unknown,
    # so retain it for compatibility but never use it for peer comparisons.
    conn_base = dict(cl_base.get("conn_type", {}))
    peer_types = deepcopy(cl_base.get("peer_types", {}))
    last_sources = dict(cl_base.get("membership_sources", {}))
    registered = {d["host"] for d in cfg["devices"] if d["role"] == "WLC"}
    for gname, cl in cluster_groups(clusters).items():
        mem: dict[str, dict] = {}
        ld: dict[str, Any] = {"rows": {}, "total_active": None}
        mr: CmdResult | None = cl.get("membership")
        lr: CmdResult | None = cl.get("load")
        if mr and mr.ok:
            mem = {x["ip"]: x for x in P.parse_membership(mr.output)}
        if lr and lr.ok:
            ld = P.parse_load_distribution(lr.output)
        # A subtotal (or even a reported total) cannot replace missing peers
        # when calculating the median. Keep the individual measurements.
        expected = {d["host"] for d in devices if d["role"] == "WLC"
                    and d.get("cluster", "") == gname and d.get("site") != "개발망"}
        expected.update(mem)
        missing = expected.difference(ld["rows"])
        missing.update(ip for ip, row in ld["rows"].items() if row["active"] is None)
        if missing:
            if not ld.get("active_mismatch"):
                ld["total_active"] = ld.get("reported_total")
            ld["missing"] = missing
        member_source = cl.get("membership_source") or cl.get("source")
        load_source = cl.get("load_source") or cl.get("source")
        sources = list(dict.fromkeys(s for s in (member_source, load_source) if s))
        source_id = cl.get("membership_source_id")
        if not source_id and member_source == cl.get("source"):
            source_id = cl.get("source_id")
        source_ip = next((d["host"] for d in devices if d["id"] == source_id), None)
        source_ip = source_ip or next((ip for ip, m in mem.items() if m["self"]), None)
        observer = source_ip or source_id or member_source
        leaders = [by_ip.get(ip, {}).get("name", ip) for ip, m in mem.items() if m["role"] == "Leader"]
        gdata[gname] = {"membership": mem, "load": ld, "source": ", ".join(sources) or None,
                        "membership_source": member_source, "load_source": load_source,
                        "leaders": leaders, "source_ip": source_ip, "observer": observer,
                        "membership_result": mr, "load_result": lr}
        if mem and observer and member_source:
            last = last_sources.get(gname)
            if last and last["observer"] != observer:
                gdata[gname]["previous_source"] = last["name"]
            last_sources[gname] = {"observer": observer, "name": member_source}
        if missing and ld["rows"]:
            gdata[gname]["distribution_gap"] = {
                "observed": sum(row["active"] is not None for row in ld["rows"].values()),
                "expected": len(expected.union(ld["rows"])),
                "missing": sorted(missing), "unregistered": sorted(missing - registered),
            }
    empty_group = {"membership": {}, "load": {"rows": {}, "total_active": None}, "source": None,
                   "membership_result": None, "load_result": None}

    for d in devices:
        if d["role"] != "WLC":
            continue
        res = results[d["id"]]
        ip = d["host"]
        g = gdata.get(d.get("cluster", ""), empty_group)
        membership, load = g["membership"], g["load"]
        cl_source, load_source = g.get("membership_source"), g.get("load_source")
        total_active = load.get("total_active")
        mm = mm_by_ip.get(ip)
        if d.get("site") == "개발망":
            continue                              # 개발망: MM 관리 밖 단독 컨트롤러 → 클러스터 점검 안 함
        elif mm_by_ip and (mm or ip not in unknown_status):
            if mm is None:
                res["checks"].append(check("mm_status", "MM 보고 상태", "warn", "MM의 show switches 목록에 없음", [], source=mm_source))
            else:
                evidence = [f"{row['source']} · {ip} {row['status']} {row.get('config_state', '')}".rstrip()
                            for row in mm_reports[ip]]
                cs = mm.get("config_state", "")
                if mm["status"] != "Up":
                    level, summary = "crit", f"{mm['source']}에서 {mm['status']} 상태로 보고"
                elif cs and cs.upper() != "UPDATE SUCCESSFUL":
                    level, summary = "warn", f"Up · 구성 동기화 {cs}"
                else:
                    level, summary = "ok", "Up" + (f" · {cs}" if cs else "")
                res["checks"].append(check("mm_status", "MM 보고 상태", level, summary, evidence, source=mm["source"]))
                res["metrics"]["mm_status"] = mm["status"]
        elif mm_gap == "unavailable":
            detail = "관리 목록에 있으나 상태 값이 없습니다." if ip in unknown_status else "관리 목록을 확인할 수 없습니다."
            c = check("mm_status", "MM 보고 상태", "unknown", f"MM 보고 확인 불가 · {detail}")
            res["checks"].append({**c, "unassessed": True})
        if not membership:
            mr = g["membership_result"]
            c = (_failed("cluster", "클러스터 연결", mr) if mr is not None else
                 check("cluster", "클러스터 연결", "unknown", "클러스터 멤버십이 수집되지 않았습니다."))
            c["source"] = cl_source
            res["checks"].append(c)
        else:
            m = membership.get(ip)
            if m is None:
                res["checks"].append(check("cluster", "클러스터 연결", "warn", "group-membership 목록에 없음", [], source=cl_source))
            else:
                state = m["state"]
                if state and state != "CONNECTED":
                    c = check("cluster", "클러스터 연결", "crit", state, [m["status_raw"]], source=cl_source)
                elif m.get("state_unreported"):
                    c = check("cluster", "클러스터 연결", "ok", f"멤버 등록 확인 · 연결 상태 미제공 · {m['conn']}", source=cl_source)
                    c["unassessed"] = True
                elif not state:
                    c = check("cluster", "클러스터 연결", "unknown", "멤버 등록 확인 · 연결 상태 확인 불가", [m["status_raw"]], source=cl_source)
                else:
                    role = f" ({m['role']})" if m["role"] else ""
                    c = check("cluster", "클러스터 연결", "ok", f"{state}{role} · {m['conn']}", [], source=cl_source)
                res["checks"].append(c)
                res["metrics"]["cluster_role"] = m["role"]
                res["metrics"]["conn_type"] = m["conn"]
                if len(g["leaders"]) > 1 and m["role"] == "Leader":
                    role_check = check("cluster_role", "클러스터 역할", "unknown",
                                       f"Leader {len(g['leaders'])}대 보고 · 역할 확인 필요",
                                       g["leaders"], source=cl_source)
                    res["checks"].append({**role_check, "partial": True})

                _check_peer_type(d.get("cluster", ""), g, ip, m, c, res["checks"], conn_base, peer_types)
        lrow = load["rows"].get(ip)
        if not load["rows"]:
            lr = g["load_result"]
            c = (_failed("clients", "Client 분배", lr) if lr is not None else
                 check("clients", "Client 분배", "unknown", "Client 분배가 수집되지 않았습니다."))
            c["source"] = load_source
            res["checks"].append(c)
        elif lrow is None:
            res["checks"].append(check("clients", "Client 분배", "warn", "load distribution 목록에 없음", [],
                                       g["load_result"], source=load_source))
        else:
            res["metrics"]["active"] = lrow["active"]
            res["metrics"]["standby"] = lrow["standby"]
            active = _load_value(lrow["active"], "명")
            standby = _load_value(lrow["standby"], "명")
            mismatch = load.get("active_mismatch")
            if mismatch:
                c = check("clients", "Client 분배", "unknown", "합계 불일치 · 분배 확인 불가",
                          [f"장비 보고 {mismatch['reported']:,}명 · 행 합계 {mismatch['sum']:,}명",
                           f"Active {active} · Standby {standby}"], source=load_source)
                res["checks"].append({**c, "partial": True})
                continue
            others = [v["active"] for k, v in load["rows"].items() if k != ip and v["active"] is not None]
            if load.get("missing"):
                count = len(others)
                peers = count + len(load["missing"] - {ip})
                c = check("clients", "Client 분배", "unknown",
                          f"Active {active} · 비교 대상 {count}/{peers}대 · 분배 확인 불가",
                          [f"Standby {standby}"], source=load_source)
                res["checks"].append({**c, "partial": True})
                continue
            med = statistics.median(others) if others else None
            low_total = (total_active or 0) < th["client_min_total"]
            if med and not low_total and lrow["active"] < med * th["client_ratio_pct"] / 100:
                res["checks"].append(check("clients", "Client 분배", "warn",
                                           f"Active {lrow['active']:,}명 · 같은 클러스터 다른 WLC 중앙값 {med:,.0f}명의 {th['client_ratio_pct']:g}% 미만",
                                           [f"Standby {standby}"], source=load_source))
            else:
                note = " · 전체 사용량 낮음" if low_total else ""
                res["checks"].append(check("clients", "Client 분배", "ok", f"Active {active} · Standby {standby}{note}", [], source=load_source))

    cluster_base = {"conn_type": conn_base, "peer_types": peer_types, "membership_sources": last_sources}
    if any(v != cl_base.get(k, {}) for k, v in cluster_base.items()):
        new_baselines["__cluster__"] = {**cl_base, **cluster_base}

    # ---------------- 상태 계산
    for res in results.values():
        lv = [c["level"] for c in res["checks"] if not c.get("unassessed")]
        if not res["connected"]:
            # MM이 Down을 명시했다면 장애, 아니면 확인 불가
            res["status"] = "crit" if "crit" in lv else "unknown"
        else:
            res["status"] = worst(lv)
        res["issues"] = sum(1 for c in res["checks"] if c["level"] in ("warn", "crit"))

    cluster_members = []
    for d in devices:
        if d["role"] != "WLC":
            continue
        res = results[d["id"]]
        g = gdata.get(d.get("cluster", ""), empty_group)
        m = g["membership"].get(d["host"], {})
        lrow = g["load"]["rows"].get(d["host"]) or {}
        cluster_members.append({
            "id": d["id"], "name": d["name"], "ip": d["host"], "status": res["status"], "cluster": d.get("cluster", ""),
            "model": res["metrics"].get("model", ""),
            "mm_status": (mm_by_ip.get(d["host"]) or {}).get("status", ""),
            **({"mm_coverage": "missing" if mm_by_ip and d["host"] not in unknown_status else mm_gap}
               if d.get("site") != "개발망" and d["host"] not in mm_by_ip else {}),
            "config_state": (mm_by_ip.get(d["host"]) or {}).get("config_state", ""),
            "state": m.get("state", ""), "role": m.get("role", ""), "conn": m.get("conn", ""),
            **({"state_unreported": True} if m.get("state_unreported") else {}),
            "active": lrow.get("active"), "standby": lrow.get("standby"),
            **({"partial_load": True} if lrow and None in lrow.values() else {}),
        })
    cluster_summary = []
    for gname in dict.fromkeys(d.get("cluster", "") for d in devices if d["role"] == "WLC"):
        g = gdata.get(gname, empty_group)
        mem = [c for c in cluster_members if c["cluster"] == gname]
        leaders = g.get("leaders", [])
        cluster_summary.append({
            "name": gname, "members": len(mem), "source": g["source"],
            "membership_source": g.get("membership_source"), "load_source": g.get("load_source"),
            "connected": sum(1 for c in mem if c["state"] == "CONNECTED"),
            "mm_up": sum(1 for c in mem if c["mm_status"] == "Up"),
            "leader": leaders[0] if len(leaders) == 1 else "",
            **({"leaders": leaders} if len(leaders) > 1 else {}),
            **{k: g[k] for k in ("previous_source", "distribution_gap") if k in g},
            "total_active": g["load"].get("total_active") if g["load"]["rows"] else None,
            **({"active_mismatch": g["load"]["active_mismatch"]} if g["load"].get("active_mismatch") else {}),
            "model": next((c["model"] for c in mem if c["model"]), ""),
            "standalone": bool(mem) and all(d.get("site") == "개발망" for d in devices
                                            if d["role"] == "WLC" and d.get("cluster", "") == gname),
        })
    totals = [c["total_active"] for c in cluster_summary if c["total_active"] is not None]
    total_active = sum(totals) if totals else None

    counts = {k: 0 for k in ("ok", "unknown", "warn", "crit")}
    for res in results.values():
        counts["ok" if res["status"] == "info" else res["status"]] += 1
    overall = worst(r["status"] for r in results.values()) if results else "unknown"
    summary = {
        "site_name": cfg.get("site_name"),
        "thresholds": dict(th),
        "overall": overall,
        "counts": counts,
        "total_devices": len(results),
        "total_active": total_active,
        "mm_source": mm_source,
        "cluster_source": ", ".join(f"{c['name'] or '클러스터'} {c['source']}" for c in cluster_summary if c["source"]) or None,
        "cluster": cluster_members,
        "clusters": cluster_summary,
    }
    return {"summary": summary, "devices": results}, new_baselines
