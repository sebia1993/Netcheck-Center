"""Derive Active Client coverage from one saved run without changing its verdict."""

from __future__ import annotations

from collections import defaultdict


def _count(value) -> bool:
    return type(value) is int and value >= 0


def cluster_overview(run: dict) -> dict:
    """Use verified group totals. The old aggregate can be a partial sum."""
    summary = run["summary"]
    groups = {g.get("name", ""): g for g in summary.get("clusters") or []}
    members = defaultdict(list)
    devices = defaultdict(list)
    for row in summary.get("cluster") or []:
        members[row.get("cluster", "")].append(row)
    for device in run["devices"].values():
        if device["role"] == "WLC":
            devices[device.get("cluster", "")].append(device)

    totals = {}
    mismatches = {}
    conflicts = {}
    source_changes = {}
    distribution = {}
    distribution_counts = []
    standalone = []
    for name in dict.fromkeys([*groups, *members, *devices]):
        group = groups.get(name, {})
        saved = devices[name]
        if group.get("standalone") or (saved and all(d.get("site") == "개발망" for d in saved)):
            standalone.append(name)
            continue
        rows = members[name]
        if group.get("previous_source") and group.get("membership_source"):
            source_changes[name] = f"멤버 조회 장비 변경 · {group['previous_source']} → {group['membership_source']}"
        # Older runs can still reveal multiple leaders in their individual
        # member rows, even when the saved header selected only the first.
        leaders = group.get("leaders") or [m["name"] for m in rows if m.get("role") == "Leader"]
        if len(leaders) > 1:
            conflicts[name] = f"Leader {len(leaders)}대 보고 · 역할 확인 필요 · " + ", ".join(leaders)
        gap = group.get("distribution_gap")
        if gap:
            distribution_counts.append(
                f"{name or '이름 없는 클러스터'} 분배 수집 {gap['observed']}/{gap['expected']}대")
            distribution[name] = f"분배 수집 {gap['observed']}/{gap['expected']}대 · 분배 확인 불가 · " + ", ".join(
                ip + " 미수집" + (" (미등록 멤버)" if ip in gap["unregistered"] else "")
                for ip in gap["missing"])
        count = group.get("members")
        expected = max(1, len(saved), count if _count(count) else 0)
        active = group.get("total_active")
        # Older snapshots kept the raw reported total. Only compare known
        # Active values, without turning gaps into zeroes or rewriting verdicts.
        discrepancy = group.get("active_mismatch") or {}
        reported = discrepancy.get("reported", active)
        observed = discrepancy.get("sum", sum(m["active"] for m in rows if _count(m.get("active"))))
        if _count(reported) and _count(observed) and reported < observed:
            mismatches[name] = f"합계 불일치 · 장비 보고 {reported:,}명 / 행 합계 {observed:,}명"
            active = None
        # Older parsers could compute a subtotal from only the rows they understood.
        complete = len(rows) >= expected and all(_count(m.get("active")) for m in rows)
        # New runs with a recorded gap retain only an explicit device total.
        totals[name] = active if (complete or gap) and _count(active) else None

    missing = [name for name, value in totals.items() if value is None]
    measured = [value for value in totals.values() if value is not None]
    total = sum(measured) if measured else None
    label = ""
    if totals:
        value = f"{total:,}명" if total is not None else "확인 불가"
        label = f"Active Client {value} · {len(totals)}개 클러스터"
        if distribution_counts:
            label = f"Active Client {value} · 총인원 수집 {len(measured)}/{len(totals)}"
        if missing:
            names = ", ".join(name or "이름 없는 클러스터" for name in missing)
            if not distribution_counts:
                label += f" 중 {len(measured)}개 수집"
            label += f" · {names} 확인 불가"
        elif not distribution_counts:
            label += " 모두 수집"
    elif not standalone and summary.get("total_active") is not None:
        label = "Active Client 확인 불가"
    # The cluster tab shows details alongside the affected groups. The main
    # screen and both exports need the full text in one place.
    details = "".join(f" · {name or '이름 없는 클러스터'} {reason}"
                      for notices in (mismatches, distribution, conflicts, source_changes)
                      for name, reason in notices.items())
    coverage = " · ".join([label, *distribution_counts])
    return {"eligible": len(totals), "missing": missing, "total": total, "totals": totals,
            "standalone": standalone, "label": label + details, "coverage_label": coverage,
            "mismatches": mismatches, "distribution": distribution, "conflicts": conflicts,
            "source_changes": source_changes}


def report_members(run: dict, overview: dict) -> list[dict]:
    """Keep a missing observation distinct from a measured zero or explicit Down."""
    members = list(run["summary"].get("cluster") or [])
    observed = {row.get("id") for row in members}
    for key, device in run["devices"].items():
        if device["role"] == "WLC" and key not in observed:
            members.append({"id": key, "name": device["name"], "ip": device["host"],
                            "cluster": device.get("cluster", "")})
    rows = []
    mm_labels = {"unregistered": "MM 미등록", "excluded": "MM 점검 제외",
                 "missing": "관리 목록에 없음", "unavailable": "확인 불가", "not_checked": "이번 회차 미점검"}
    for m in members:
        state = m.get("state") or ("연결 상태 미제공" if m.get("state_unreported") else "확인 불가")
        if m.get("role"):
            state += f" ({m['role']})"
        missing = "미수집" if m.get("partial_load") else "확인 불가"
        rows.append({**m, "standalone": m.get("cluster", "") in overview["standalone"],
                     "mm_status": m.get("mm_status") or mm_labels.get(m.get("mm_coverage"), "확인 불가"), "state": state,
                     "active": m["active"] if _count(m.get("active")) else missing,
                     "standby": m["standby"] if _count(m.get("standby")) else missing})
    return rows
