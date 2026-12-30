"""Read-only port and RADIUS coverage for one inspection, independent of warnings."""
from __future__ import annotations


def _legacy_coverage(device: dict) -> dict:
    """Older snapshots have checks, parsed metrics and command receipts only."""
    role = device.get("role")
    if role not in ("BB", "WLC"):
        return {}
    checks = {c["key"]: c for c in device.get("checks") or [] if "key" in c}
    commands = {c["cmd_id"]: c for c in device.get("commands") or [] if "cmd_id" in c}
    metrics = device.get("metrics") or {}
    keys = ["crc"] if role == "BB" else ["port", "radius"]
    if role == "BB" and (device.get("platform") == "comware" or
                         "ifnet" in checks or "ifnet" in commands or "ifnet" in metrics):
        keys.append("ifnet")

    def status(key):
        check = checks.get(key, {})
        receipt = commands.get(key, {})
        values = metrics.get("port_events" if key == "port" else key)
        if check.get("excluded") or check.get("not_applicable") or check.get("level") == "excluded":
            return "excluded"
        if device.get("connected") is False:
            return "unreachable"
        if receipt.get("ok") is False:
            return "command_failed"
        if key == "ifnet":
            if (values or {}).get("failed"):
                return "command_failed"
            return "ok" if (values or {}).get("failed") is False else "unknown"
        if check.get("level") == "unknown" or "unknown" in (check.get("table") or {}).get("levels", []):
            return "unparsed"
        if not values:
            return "unparsed" if receipt.get("ok") or values is not None else "unknown"
        if key == "radius" and any(row.get("level") not in ("ok", "warn", "crit") for row in values.values()):
            return "unparsed"
        return "ok"

    return {key: status(key) for key in keys}


def observation_view(run: dict) -> dict:
    """Project older all-clear text using only evidence saved with this run."""
    unconfirmed = {m.get("id") for m in run["summary"].get("cluster") or []
                   if not m.get("state") and not m.get("state_unreported")
                   and "CONNECTED" not in (m.get("conn") or "").upper().split()}
    devices = {}
    for key, device in run["devices"].items():
        devices[key] = device
        ifnet_gap = (device.get("admin_coverage") or {}).get("ifnet") == "unparsed"
        if not ifnet_gap and key not in unconfirmed:
            continue
        checks = []
        for c in device.get("checks", []):
            if c.get("key") == "ifnet" and ifnet_gap and not c.get("unparsed"):
                alarm = c.get("level") in ("warn", "crit")
                note = "IFNET 확인 불가 · 출력 해석 불가"
                c = {**c, "unparsed": True, "level": c["level"] if alarm else "unknown",
                     "summary": c["summary"] + " · " + note if alarm else note}
            elif (c.get("key") == "cluster" and key in unconfirmed and c.get("level") == "ok"
                  and c.get("summary", "").startswith("CONNECTED")):
                c = {**c, "level": "unknown", "summary": "멤버 등록 확인 · 연결 상태 기록 없음"}
            checks.append(c)
        devices[key] = {**device, "checks": checks}
    return {**run, "devices": devices}


def admin_overview(run: dict) -> dict:
    complete = excluded = not_applicable = 0
    gaps = {}
    for device_id, device in run["devices"].items():
        statuses = device.get("admin_coverage")
        if statuses is None:
            statuses = _legacy_coverage(device)
        failures = {k: v for k, v in statuses.items() if v not in ("ok", "excluded")}
        if failures:
            gaps[device_id] = failures
        elif "ok" in statuses.values():
            complete += 1
        elif statuses:
            excluded += 1
        else:
            not_applicable += 1
    return {"complete": complete, "gaps": gaps, "excluded": excluded, "not_applicable": not_applicable}


def verdict_overview(run: dict) -> dict:
    """One presentation for the selected run and its completion notification."""
    summary = run["summary"]
    total = summary.get("total_devices", len(run["devices"]))
    counts = summary.get("counts", {})
    excluded = 0
    groups = {}
    unreported = {m["id"] for m in summary.get("cluster") or [] if m.get("state_unreported")}
    labels = {"ifnet": "포트 변동(IFNET)", "crc": "CRC·수신 오류", "port": "포트 링크 이벤트",
              "radius": "RADIUS", "mm_status": "MM 보고"}
    for device_id, device in run["devices"].items():
        checks = {c["key"]: c for c in device.get("checks", []) if "key" in c}
        excluded += sum(c.get("level") == "excluded" for c in device.get("checks", []))
        if device.get("connected") is False:
            continue
        coverage = device.get("admin_coverage") or {}
        for key, label in labels.items():
            item = checks.get(key, {})
            if item.get("not_applicable") or item.get("level") == "excluded":
                continue
            if (coverage.get(key) in ("unparsed", "command_failed", "unknown")
                    or item.get("unparsed") or item.get("unassessed")):
                groups.setdefault(label + " 확인 불가", []).append(device_id)
        if device_id in unreported:
            groups.setdefault("WLC 연결 상태 미제공", []).append(device_id)

    notices = [{"label": f"{label} {len(ids)}대", "ids": ids} for label, ids in groups.items()]
    overall = summary.get("overall")
    title = {"crit": "장애 발생", "warn": "주의 필요", "unknown": "일부 확인 불가",
             "ok": "모두 정상"}.get(overall, "판정 기록 없음")
    if not total:
        title = "점검 대상 없음"
    elif overall == "ok":
        if notices:
            title = f"장비 {total}대 정상"
        elif excluded:
            title = "점검한 항목 정상"
    elif overall == "unknown" and counts.get("unknown") == total:
        title = "전체 확인 불가"
    return {"title": title, "notices": notices, "excluded": excluded}
