"""수집 결과 → 장비별 점검 항목과 종합 상태.

상태 단계: ok(정상) < unknown(확인 불가) < warn(주의) < crit(장애)
접속·명령·해석 실패는 장비 장애로 단정하지 않고 '확인 불가'로 분리합니다.
"""

from __future__ import annotations

import statistics
import time
from typing import Any

from . import aoss as A
from . import parsers as P
from .collector import CmdResult, DeviceCollection
from .cluster_results import cluster_groups
from .model_command_metrics import parse_resource

RANK = {"ok": 0, "info": 0, "excluded":0, "unknown": 1, "warn": 2, "crit": 3}
LEVEL_LABEL = {"ok": "정상", "info": "정상", "excluded":"점검 제외", "unknown": "확인 불가", "warn": "주의", "crit": "장애"}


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

def eval_common(dc: DeviceCollection, role: str, th: dict, prev: dict | None, metrics: dict, checks: list, now: float,
                platform: str = "") -> None:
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
            if up is None:
                level, summary = "unknown", "장비 출력에서 가동시간을 확인할 수 없습니다."
            elif prev_up is not None and prev_ts:
                expected = prev_up + (now - prev_ts)
                if up + 600 < expected and up < prev_up:
                    level, summary = "warn", f"재부팅 감지: 이전 점검 이후 다시 시작됨(가동 {fmt_uptime(up)})"
            elif up < 3600:
                level, summary = "warn", f"최근 재부팅: 가동 {fmt_uptime(up)}"
            ev = [l for l in r.output.split("\n") if any(k in l.lower() for k in ("uptime", "up time", "reboot", "software revision"))][:3]
            checks.append(check("uptime", "가동시간", level, summary, ev, r))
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
            checks.append(check("memory", "메모리", level, summary, [detail], r))
        else:
            checks.append(_failed("memory", "메모리", r))


# ------------------------------------------------------------------ 백본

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
        # Failed observations are not evidence that a previously healthy unit vanished.
        if not r.ok:
            checks.append(_failed(key, label, r))
            continue
        if not items and (not prev or not P.feature_table_observed(r.output, key)):
            checks.append(_failed(key, label, r))
            continue
        cur = {f"{i['slot']}/{i['id']}": i["state"] for i in items}
        bad = [i for i in items if i["state"].lower() in P.BAD_HW]
        lost = [i for i in items if i["state"].lower().replace(" ", "") in ("absent", "off", "notsupply")
                and prev.get(f"{i['slot']}/{i['id']}", "").lower() == "normal"]
        missing = [f"{unit}: 기준 대비 목록에 없음" for unit, state in prev.items()
                   if unit not in cur and state.lower() == "normal"]
        normal = sum(1 for i in items if i["state"].lower() == "normal")
        if bad or lost or missing:
            checks.append(check(key, label, "crit", f"이상 {len(bad) + len(lost) + len(missing)}개 / 전체 {len(items)}개",
                                [i["line"] for i in bad + lost] + missing, r))
        elif not items:
            checks.append(_failed(key, label, r))
        else:
            absent = len(items) - normal
            checks.append(check(key, label, "ok", f"Normal {normal}개" + (f" · 미장착 {absent}개" if absent else ""), [], r))
        if bkey not in base:
            nb[bkey] = cur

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
        peers = parse_ospf(r.output) if r.ok else []
        if r.ok and (peers or ((base.get("ospf") or base.get("ospf_adjacencies"))
                               and P.feature_table_observed(r.output, "ospf"))):
            bad = [p for p in peers if not p["state"].lower().startswith(("full", "2-way"))]
            now_ids = {p["router_id"] for p in peers}
            missing = sorted(set(base.get("ospf", [])) - now_ids)
            # Keep legacy router IDs for persisted-data consumers. The separate identity
            # tracks redundant adjacencies; legacy IDs acquire only identities observed
            # now, so migration never guesses how many links a router used to have.
            now_adj = {" | ".join(p.get(k, "") for k in ("router_id", "area", "address", "interface")) for p in peers}
            old_adj = set(base.get("ospf_adjacencies", []))
            missing_adj = sorted(old_adj - now_adj)
            if bad or missing or missing_adj:
                ev = ([f"{p['router_id']} ({p['interface']}) {p['state']}" for p in bad]
                      + [f"{m}: 인접 사라짐" for m in missing]
                      + [f"{m}: 인접 사라짐" for m in missing_adj])
                parts = ([f"Full 아님 {len(bad)}개"] if bad else []) + ([f"인접 사라짐 {len(missing_adj) or len(missing)}개"] if missing or missing_adj else [])
                checks.append(check("ospf", "OSPF", "crit", " · ".join(parts), ev, r))
            else:
                checks.append(check("ospf", "OSPF", "ok", f"인접 {len(peers)}개 모두 Full", [], r))
            nb["ospf"] = sorted(set(base.get("ospf", [])) | now_ids)
            nb["ospf_adjacencies"] = sorted(old_adj | now_adj)
        else:
            checks.append(_empty_feature("ospf", "OSPF", r))

    r = dc.results.get("vrrp")
    if r:
        groups = parse_vrrp(r.output) if r.ok else []
        if r.ok and (groups or (base.get("vrrp") and P.feature_table_observed(r.output, "vrrp"))):
            prev = base.get("vrrp", {})
            cur = {f"{g['interface']}/{g['vrid']}": g["state"] for g in groups}
            missing = [f"{k}: 기준 대비 그룹 사라짐" for k in prev if k not in cur]
            init = [f"{k} {v}" for k, v in cur.items() if v in ("Initialize", "Inactive")]
            changed = [f"{k}: {prev[k]} → {v}" for k, v in cur.items() if k in prev and prev[k] != v and v not in ("Initialize", "Inactive")]
            masters = sum(1 for v in cur.values() if v == "Master")
            metrics["vrrp"] = cur
            if missing or init:
                parts = ([f"그룹 사라짐 {len(missing)}개"] if missing else []) + ([f"비활성 그룹 {len(init)}개"] if init else [])
                checks.append(check("vrrp", "VRRP", "crit", " · ".join(parts), missing + init, r))
            elif changed:
                checks.append(check("vrrp", "VRRP", "warn", f"역할 변화 {len(changed)}개",
                                    changed + ["확인했으면 ‘VRRP 이력’ 탭에서 ‘확인 · 초기화’를 누르세요(현재 역할을 새 기준으로)."], r))
            else:
                checks.append(check("vrrp", "VRRP", "ok", f"{len(cur)}개 그룹 · Master {masters} / Backup {len(cur) - masters}", [], r))
            if "vrrp" not in base:
                nb["vrrp"] = cur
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
            for intf, n in crc.items():
                inc = _delta(n, ack.get(intf, 0))
                if inc >= lim:
                    items.append({"target": intf, "value": n, "delta": inc,
                                  "detail": f"{unit} {n}개(관리자 확인 이후 +{inc}) ≥ {lim:g}", "level": "warn"})
            nonzero = sum(1 for v in crc.values() if v)
            if items:
                c = check("crc", lab, "warn", f"{unit} {lim:g}개 이상 {what} {len(items)}개: " + ", ".join(i["target"] for i in items[:3])
                          + (" 외" if len(items) > 3 else ""), [f"{i['target']}: {i['detail']}" for i in items][:8], r)
            else:
                c = check("crc", lab, "ok", f"포트 {len(crc)}개 · {unit} {lim:g}개 이상 늘어난 {what} 없음"
                          + (f" · {unit} 1개 이상 포트 {nonzero}개(전체 지우기 대상)" if aos and nonzero else ""), [], r)
            c["items"] = items
            if items:
                c["table"] = {"cols": ["인터페이스" if not aos else "포트", f"{unit}(장비 값)", "확인 이후 증가"],
                              "rows": [[i["target"], i["value"], i["delta"]] for i in items], "levels": ["warn"] * len(items)}
            checks.append(c)
        elif not r.ok:
            checks.append(check("crc", "링크 CRC", "info", f"명령 실패(점검 결과에는 영향 없음): {r.error or '응답 없음'}", [], r))
    return nb


def eval_ifnet(dc, base, nb, checks, metrics, now):
    from .ifnet_history import advance,pending
    result=dc.results.get("ifnet")
    prior=base.get("ifnet")
    if result is None:
        return
    if result.ok:
        interface=dc.results.get("interface")
        states=P.parse_interfaces(interface.output) if interface and interface.ok else {}
        state=advance(prior,result.output,observed=now,interface_states=states)
        nb["ifnet"]=state
    else:
        state=prior
    rows=pending(state)
    metrics["ifnet"]={"last_success":state.get("last_success") if state else None,
                     "failed":not result.ok,"pending_ports":len(rows)}
    summary=(f"확인 필요 포트 {len(rows)}개 · 신규 로그 {sum(r['count'] for r in rows)}건"
             if rows else "신규 IFNET 변동 없음" if result.ok else "IFNET 수집 실패")
    if not result.ok:
        summary="IFNET 수집 실패 · "+(result.error or "응답 없음")+" · 이전 확인 대기 유지"
    level="warn" if rows else "info" if not result.ok else "ok"
    c=check("ifnet","IFNET 변동",level,summary,[],result)
    c["items"]=[{**r,"value":r["count"],"delta":r["count"],"level":"warn",
        "detail":f"PHY +{r['phy']} / LINK +{r['link']} · 실제 DOWN {r['down']}회 · {r['state']}"} for r in rows]
    if rows:
        c["table"]={"cols":["포트","PHY 증가","LINK 증가","실제 DOWN","최종 상태","마지막 발생"],
            "rows":[[r["display_port"],r["phy"],r["link"],r["down"],r["state"],r["last_time"]] for r in rows],
            "levels":["warn"]*len(rows)}
    checks.append(c)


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
            metrics["port_events"] = ev
            ack = dict(base.get("port_ack") or {})
            first = "port_ack" not in base
            items, rows = [], []
            for port, cur in ev.items():
                a = ack.get(port)
                if a is None:                      # 처음 보는 포트: 지금 값을 기준으로
                    ack[port] = cur
                    a = cur
                inc = sum(max(0, c - (a[i] if i < len(a) else 0)) if c >= (a[i] if i < len(a) else 0) else c
                          for i, c in enumerate(cur))
                rows.append([port, " / ".join(str(x) for x in cur), inc])
                if inc > 0:
                    items.append({"target": port, "value": " / ".join(str(x) for x in cur), "delta": inc,
                                  "detail": f"확인 이후 링크 이벤트 {inc}회 늘어남", "level": "warn"})
            if first or ack != base.get("port_ack"):
                nb["port_ack"] = ack
            if not ev:
                c = generic_check("port", r)
            elif items:
                c = check("port", "포트 링크 이벤트", "warn", f"확인 이후 링크 이벤트가 늘어난 포트 {len(items)}개",
                          [f"{i['target']}: {i['value']} (+{i['delta']})" for i in items][:8], r)
            else:
                c = check("port", "포트 링크 이벤트", "ok", f"포트 {len(ev)}개 · 확인 이후 새 링크 이벤트 없음", [], r)
            c["table"] = {"cols": ["포트", "이벤트(장비 표시 그대로)", "확인 이후 증가"], "rows": rows[:40],
                          "levels": ["warn" if row[2] else "ok" for row in rows[:40]]}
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
                checks.append(check("ap_load", "AP 분배", "info",
                                    f"Active AP 합계 {sum(v['active'] for v in rows.values())}대 · 컨트롤러 {len(rows)}대",
                                    [f"{ip}: Active {v['active']} / Standby {v['standby']}" for ip, v in rows.items()], r))
            else:
                checks.append(generic_check("ap_load", r))


# ------------------------------------------------------------------ 전체 평가

def evaluate_run(
    cfg: dict,
    collections: dict[str, DeviceCollection],
    clusters: dict[str, Any] | None,
    baselines: dict[str, dict],
    prev_metrics: dict[str, dict],
    now: float | None = None,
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
        base = baselines.get(d["id"], {})
        if dc is None or not dc.connected:
            err = dc.error if dc else "수집되지 않음"
            kind = dc.error_kind if dc else ""
            checks.append(check("ssh", "SSH 접속", "unknown", err, [], source=kind))
        else:
            eval_common(dc, d["role"], th, prev_metrics.get(d["id"]), metrics, checks, now, d.get("platform", ""))
            if d["role"] == "BB":
                nb = eval_backbone(dc, base, checks, metrics, d.get("platform", ""), th)
                if d.get("platform")=="comware":
                    eval_ifnet(dc,base,nb,checks,metrics,now)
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
            for item,reason in dc.excluded.items():
                checks.append({**check(item,item,"excluded",reason), "excluded":True,"not_applicable":True})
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

    # ---------------- MM: show switches → WLC 상관분석
    mm_reports: dict[str, list[dict]] = {}
    mm_sources: list[str] = []
    for d in devices:
        if d["role"] != "MM":
            continue
        dc = collections.get(d["id"])
        r = dc.results.get("switches") if dc and dc.connected else None
        if not r:
            continue
        rows = P.parse_show_switches(r.output) if r.ok else []
        if not rows:
            results[d["id"]]["checks"].append(_failed("switches", "관리 컨트롤러", r))
            continue
        up = sum(1 for x in rows if x["status"] == "Up")
        unreg_down = [x for x in rows if x["status"] != "Up" and x["ip"] not in by_ip]
        level = "warn" if unreg_down else "ok"
        ev = [f"{x['name'] or x['ip']} ({x['ip']}) {x['status']}" for x in rows if x["status"] != "Up"]
        results[d["id"]]["checks"].append(check("switches", "관리 컨트롤러", level, f"Up {up} / 전체 {len(rows)}", ev, r))
        results[d["id"]]["metrics"]["managed_up"] = up
        results[d["id"]]["metrics"]["managed_total"] = len(rows)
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
    for gname, cl in cluster_groups(clusters).items():
        mem: dict[str, dict] = {}
        ld: dict[str, Any] = {"rows": {}, "total_active": None}
        mr: CmdResult | None = cl.get("membership")
        lr: CmdResult | None = cl.get("load")
        if mr and mr.ok:
            mem = {x["ip"]: x for x in P.parse_membership(mr.output)}
        if lr and lr.ok:
            ld = P.parse_load_distribution(lr.output)
        member_source = cl.get("membership_source") or cl.get("source")
        load_source = cl.get("load_source") or cl.get("source")
        sources = list(dict.fromkeys(s for s in (member_source, load_source) if s))
        gdata[gname] = {"membership": mem, "load": ld, "source": ", ".join(sources) or None,
                        "membership_source": member_source, "load_source": load_source,
                        "membership_result": mr, "load_result": lr}
    empty_group = {"membership": {}, "load": {"rows": {}, "total_active": None}, "source": None,
                   "membership_result": None, "load_result": None}
    cl_base = baselines.get("__cluster__", {})
    conn_base = dict(cl_base.get("conn_type", {}))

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
        elif mm_by_ip:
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
                state = m["state"] or "CONNECTED"
                prev_ct = conn_base.get(ip)
                if m["state"] and m["state"] != "CONNECTED":
                    res["checks"].append(check("cluster", "클러스터 연결", "crit", f"{m['state']}", [m["status_raw"]], source=cl_source))
                elif prev_ct and m["conn"] and m["conn"] != prev_ct:
                    res["checks"].append(check("cluster", "클러스터 연결", "warn", f"Connection-Type 변화: {prev_ct} → {m['conn']}", [m["status_raw"]], source=cl_source))
                else:
                    role = f" ({m['role']})" if m["role"] else ""
                    res["checks"].append(check("cluster", "클러스터 연결", "ok", f"{state}{role} · {m['conn']}", [], source=cl_source))
                res["metrics"]["cluster_role"] = m["role"]
                res["metrics"]["conn_type"] = m["conn"]
                if m["conn"] and ip not in conn_base:
                    conn_base[ip] = m["conn"]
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
            others = [v["active"] for k, v in load["rows"].items() if k != ip]
            med = statistics.median(others) if others else None
            low_total = (total_active or 0) < th["client_min_total"]
            if med and not low_total and lrow["active"] < med * th["client_ratio_pct"] / 100:
                res["checks"].append(check("clients", "Client 분배", "warn",
                                           f"Active {lrow['active']:,}명 · 같은 클러스터 다른 WLC 중앙값 {med:,.0f}명의 {th['client_ratio_pct']:g}% 미만",
                                           [f"Standby {lrow['standby']:,}명"], source=load_source))
            else:
                note = " · 전체 사용량 낮음" if low_total else ""
                res["checks"].append(check("clients", "Client 분배", "ok", f"Active {lrow['active']:,} · Standby {lrow['standby']:,}{note}", [], source=load_source))

    if conn_base != cl_base.get("conn_type", {}):
        new_baselines["__cluster__"] = {**cl_base, "conn_type": conn_base}

    # ---------------- 상태 계산
    for res in results.values():
        lv = [c["level"] for c in res["checks"]]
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
            "config_state": (mm_by_ip.get(d["host"]) or {}).get("config_state", ""),
            "state": m.get("state", ""), "role": m.get("role", ""), "conn": m.get("conn", ""),
            "active": lrow.get("active"), "standby": lrow.get("standby"),
        })
    cluster_summary = []
    for gname in dict.fromkeys(d.get("cluster", "") for d in devices if d["role"] == "WLC"):
        g = gdata.get(gname, empty_group)
        mem = [c for c in cluster_members if c["cluster"] == gname]
        cluster_summary.append({
            "name": gname, "members": len(mem), "source": g["source"],
            "membership_source": g.get("membership_source"), "load_source": g.get("load_source"),
            "connected": sum(1 for c in mem if c["state"] == "CONNECTED"),
            "mm_up": sum(1 for c in mem if c["mm_status"] == "Up"),
            "leader": next((c["name"] for c in mem if c["role"] == "Leader"), ""),
            "total_active": g["load"].get("total_active") if g["load"]["rows"] else None,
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
