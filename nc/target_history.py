"""Track measured alarms by target in the saved device result, across partial reads."""
from __future__ import annotations


ALARM = ("warn", "crit")
KEYS = ("cpu", "memory", "crc", "port", "radius")


def partial_cpu(result):
    metrics = result.get("metrics") or {}
    if metrics.get("cpu") is None:
        return False
    slots = (metrics.get("cpu_detail") or {}).get("slots", [])
    return bool(result.get("missing_cpu_slots")) or any(s.get("1m") is None for s in slots) or any(
        c.get("key") == "cpu" and c.get("recovery_pending") for c in result.get("checks", []))


def partial_memory(result):
    return (result.get("metrics") or {}).get("mem") is not None and bool(result.get("missing_mem_slots"))


def readings(key, device, check, thresholds):
    """Only explicitly measured normal targets may close a previous alarm."""
    if not check or check.get("not_applicable") or check.get("level") == "info":
        return {}
    metrics = device.get("metrics") or {}
    if key == "cpu":
        if not all(k in thresholds for k in ("cpu_warn", "cpu_crit")):
            return {}
        return {str(slot["slot"]): ("crit" if slot["1m"] >= thresholds["cpu_crit"] else
                                    "warn" if slot["1m"] >= thresholds["cpu_warn"] else "ok")
                for slot in metrics.get("cpu_detail", {}).get("slots", [])
                if slot.get("slot") is not None and slot.get("1m") is not None}
    if key == "memory":
        if check.get("aggregate_only") or not all(k in thresholds for k in ("mem_warn", "mem_crit")):
            return {}
        levels = {}
        for slot in (metrics.get("mem_detail") or {}).get("slots", []):
            if slot.get("slot") is not None and slot.get("free_ratio") is not None:
                used = round(100 - slot["free_ratio"], 1)
                levels[str(slot["slot"])] = ("crit" if used >= thresholds["mem_crit"] else
                                             "warn" if used >= thresholds["mem_warn"] else "ok")
        return levels
    if key == "radius":
        return {name: stats.get("level") for name, stats in metrics.get("radius", {}).items()
                if stats.get("level") in (*ALARM, "ok")}
    alerts = {item["target"]: item["level"] for item in check.get("items", [])}
    uncertain = set(check.get("uncertain_ports", []))
    return {name: alerts.get(name, "ok")
            for name, value in metrics.get("port_events" if key == "port" else "crc", {}).items()
            if value is not None and (key != "port" or name in alerts or (None not in value and name not in uncertain))}


def _target(key, name):
    return f"슬롯 {name}" if key in ("cpu", "memory") else name


def update_targets(prev, cur, dev_id, previous_checks, current, ts, events):
    """Return keys whose transitions have been handled at target granularity."""
    device = cur["devices"][dev_id]
    previous = (prev or {}).get("devices", {}).get(dev_id, {})
    prev_ts = (prev or {}).get("started")
    handled = set()
    for key in KEYS:
        before = previous_checks.get(key, {})
        check = current.get(key)
        old = previous.get("target_alarms", {}).get(key, {})
        prior = readings(key, previous, before, (prev or {}).get("summary", {}).get("thresholds", {}))
        if not old and before.get("level") in ALARM:
            # Upgrade a snapshot from before target tracking using its own thresholds.
            old = {name: dict(level=level, since=before.get("since") or prev_ts,
                              last_ok=before.get("last_ok"))
                   for name, level in prior.items() if level in ALARM}
            if len(old) > 1 and key in ("crc", "port", "radius"):
                # The old check-wide window cannot identify individual starts.
                for alarm in old.values():
                    alarm.update(last_ok=None, since=None)
        now = readings(key, device, check, cur.get("summary", {}).get("thresholds", {}))
        if (key in ("cpu", "memory") and previous.get("host") == device.get("host")
                and previous.get("platform") == device.get("platform")):
            # A missing healthy slot breaks the trend too. Remember the full
            # set across failures and excluded runs without inventing slots.
            field = "missing_cpu_slots" if key == "cpu" else "missing_mem_slots"
            expected = set(prior) | set(previous.get(field, [])) | set(old)
            if expected - now.keys():
                device[field] = sorted(expected - now.keys())
                if key == "memory" and partial_memory(device) and check:
                    check["partial"] = True
                    count = f"일부 수집 {len(now)}/{len(expected | now.keys())} 슬롯" if now else "슬롯별 값 미확인"
                    absent = ", ".join(device[field])
                    check["summary"] = f"{count} · 슬롯 {absent} 미수집 · 수집값 {check['summary']}"
        if key == "crc" and check and previous.get("host") == device.get("host"):
            counters = (previous.get("metrics") or {}).get("crc", {})
            for item in check.get("items", []):
                prior_value = counters.get(item["target"])
                value = item.get("value")
                if isinstance(prior_value, int) and isinstance(value, int) and value >= prior_value:
                    item["detail"] += f" · 직전 전체 점검 대비 +{value - prior_value:,}개"
        if key == "port":
            # A shortened row may have lost the very counter that increased.
            # Keep its expected width through gaps and upgrades of older runs.
            before_ports = (previous.get("metrics") or {}).get("port_events", {})
            ports = (device.get("metrics") or {}).get("port_events", {})
            for item in (check or {}).get("items", []):
                current_values = ports.get(item["target"], [])
                prior_values = before_ports.get(item["target"], [])
                if current_values and len(current_values) == len(prior_values) and all(
                        a is not None and b is not None and a >= b for a, b in zip(current_values, prior_values)):
                    diff = sum(current_values) - sum(prior_values)
                    item["detail"] += f" · 직전 전체 점검 대비 +{diff:,}회"
            old = {name: {**alarm, "columns": alarm.get("columns", len(before_ports.get(name) or []))}
                   for name, alarm in old.items()}
            for name, alarm in old.items():
                if now.get(name) == "ok" and len(ports[name]) < alarm["columns"]:
                    del now[name]
        alarms = {}
        for name, level in now.items():
            if level not in ALARM:
                continue
            last_ok = prev_ts if prior.get(name) == "ok" else None
            alarms[name] = {**old.get(name, dict(since=ts, last_ok=last_ok)), "level": level}
            if key == "port":
                alarms[name]["columns"] = max(alarms[name].get("columns", 0), len(ports[name]))
        missing = {name: alarm for name, alarm in old.items() if name not in now}
        if alarms or missing:
            device.setdefault("target_alarms", {})[key] = {**alarms, **missing}
        if not old or not check or check.get("not_applicable"):
            continue
        if missing:
            names = ", ".join(_target(key, n) for n in sorted(missing))
            check["recovery_pending"] = sorted(missing)
            note = f"{names} 복구 미확인"
            if check["level"] == "ok":
                check.update(level="unknown", summary=(check["summary"] + " · " + note
                                                       if key == "memory" and check.get("partial") else note))
            else:
                check["summary"] += " · " + note
        if not now:
            # Full command failures and exclusions follow the common incident path.
            continue
        handled.add(key)
        label = f"{device['name']} · {check['label']}"
        for name in old:
            if now.get(name) == "ok":
                events.append((dev_id, "ok", "recovered",
                               f"{label} {_target(key, name)} 정상 복귀", None, None))
        for name, alarm in alarms.items():
            if old.get(name, {}).get("level") != alarm["level"]:
                events.append((dev_id, alarm["level"], "new",
                               f"{label} {_target(key, name)}: {check['summary']}", None, alarm["last_ok"]))
        if alarms:
            first = min(alarms.values(), key=lambda item: item.get("since") or ts)
            check["since"] = first.get("since") or ts
            if first.get("last_ok") is not None:
                check["last_ok"] = first["last_ok"]
        elif missing:
            first = next(iter(missing.values()))
            device.setdefault("unobserved_issues", {})[key] = {
                **first, "label": check["label"], "summary": check["summary"]}
    return handled
