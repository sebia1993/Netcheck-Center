"""점검 회차 1건을 인쇄·보고용 단일 HTML로 만듭니다."""

from __future__ import annotations

import html
import time
from collections import Counter

from .cluster_overview import cluster_overview, report_members
from .admin_overview import observation_view
from .evaluate import LEVEL_LABEL, fmt_uptime
from .target_history import partial_cpu, partial_memory

ROLE_ORDER = {"BB": 0, "MM": 1, "WLC": 2}
ROLE_NAME = {"BB": "백본", "MM": "Mobility Master", "WLC": "WLC"}
COLOR = {"ok": "#1d7f5f", "info": "#435f87", "excluded":"#5b6577", "unknown": "#5b6577", "warn": "#a76700", "crit": "#c0342b"}


def _e(v) -> str:
    return html.escape(str(v if v is not None else "-"))


def check_breakdown(checks: list[dict]) -> str:
    """Separate informational and skipped checks from measured results."""
    counts = Counter(c["level"] for c in checks)
    levels = ("crit", "warn", "unknown", "ok", "info", "excluded")
    return " · ".join(f"{'제외' if key == 'excluded' else LEVEL_LABEL[key]} {counts[key]}"
                      for key in levels if counts[key])


def unobserved_notes(device: dict) -> dict[str, str]:
    """Prior measured alarms, kept separate from this report's counts and findings."""
    checks = {c.get("key"): c for c in device.get("checks", [])}
    notes = {}
    for key, old in (device.get("unobserved_issues") or {}).items():
        current = checks.get(key, {})
        if (old.get("level") not in ("warn", "crit") or current.get("not_applicable")
                or current.get("excluded") or current.get("partial") or current.get("recovery_pending")
                or current.get("level") in ("ok", "warn", "crit", "excluded")):
            continue
        label = current.get("label") or old.get("label") or key
        notes[key] = f"{label} · 마지막 측정 {LEVEL_LABEL[old['level']]} · 현재 확인 불가"
    return notes


def inspection_label(run: dict) -> str:
    if run.get("trigger") == "device-recheck":
        target = next(iter(run["devices"].values()), {})
        return f"{target.get('host') or '장비 1대'} 단독 재점검"
    return "자동 점검" if run.get("trigger") == "auto" else "수동 점검"


def report_site(run: dict) -> str:
    # Older runs predate the inspection-time site snapshot.
    site = run["summary"].get("site_name")
    return site.strip() if isinstance(site, str) and site.strip() else "당시 사업장명 미기록"


def html_filename(run: dict) -> str:
    stamp = time.strftime("netcheck_report_%Y%m%d_%H%M%S", time.localtime(run["started"]))
    return f"{stamp}_r{int(run['id'])}.html"


def render(run: dict, site: str = "") -> str:
    run = observation_view(run)
    site = report_site(run)
    s = run["summary"]
    t = time.strftime("%Y-%m-%d %H:%M", time.localtime(run["started"]))
    counts = s.get("counts", {})
    devs = sorted(run["devices"].values(), key=lambda d: (ROLE_ORDER.get(d["role"], 9), d["name"]))
    rows = []
    for d in devs:
        m = d.get("metrics", {})
        breakdown = check_breakdown(d["checks"])
        cpu = "일부 수집" if partial_cpu(d) else (f"{m['cpu']}%" if m.get("cpu") is not None else "-")
        mem = "일부 수집" if partial_memory(d) else (f"{m['mem']}%" if m.get("mem") is not None else "-")
        rows.append(
            f"<tr><td>{_e(ROLE_NAME.get(d['role']))}</td><td><b>{_e(d['name'])}</b><br><small>{_e(d['host'])}</small></td>"
            f"<td><span class='b' style='background:{COLOR[d['status']]}'>{LEVEL_LABEL[d['status']]}</span><br><small>{_e(breakdown)}</small></td>"
            f"<td class='n'>{_e(cpu)}</td>"
            f"<td class='n'>{_e(mem)}</td>"
            f"<td>{_e(fmt_uptime(m.get('uptime')))}</td><td class='n'>{d.get('issues', 0)}</td></tr>"
        )
    details = []
    for d in devs:
        items = []
        notes = unobserved_notes(d)
        for c in d["checks"]:
            ev = "".join(f"<div class='ev'>{_e(x)}</div>" for x in c.get("evidence", []))
            note = notes.pop(c.get("key"), None)
            if note:
                ev = f"<div class='ev'>{_e(note)}</div>" + ev
            cmd = f"<code>{_e(c['command'])}</code>" if c.get("command") else (f"<small>출처: {_e(c['source'])}</small>" if c.get("source") else "")
            items.append(
                f"<tr><td style='color:{COLOR[c['level']]};font-weight:600'>{LEVEL_LABEL[c['level']]}</td>"
                f"<td>{_e(c['label'])}</td><td>{_e(c['summary'])}{ev}</td><td>{cmd}</td></tr>"
            )
        for note in notes.values():
            items.append(f"<tr><td>이전 측정</td><td colspan='3'>{_e(note)}</td></tr>")
        details.append(f"<h3>{_e(d['name'])} <small>{_e(d['host'])}</small></h3><table class='d'>{''.join(items)}</table>")
    overview = cluster_overview(run)
    clients = f"<p class='clients'>{_e(overview['label'])}</p>" if overview["label"] else ""
    cluster_rows = []
    for c in report_members(run, overview):
        cells = ("<td colspan='5'>단독 운영</td>" if c["standalone"] else
                 f"<td>{_e(c['mm_status'])}</td><td>{_e(c['state'])}</td><td>{_e(c.get('conn') or '-')}</td>"
                 f"<td class='n'>{_e(c['active'])}</td><td class='n'>{_e(c['standby'])}</td>")
        cluster_rows.append(f"<tr><td>{_e(c.get('name'))}<br><small>{_e(c.get('cluster', ''))}</small></td>"
                            f"<td>{_e(c.get('ip'))}</td>{cells}</tr>")
    return f"""<!doctype html><html lang="ko"><head><meta charset="utf-8"><title>{_e(site)} 점검 보고서 {t}</title>
<style>
body{{font-family:"Segoe UI","Malgun Gothic",sans-serif;color:#1b2433;margin:32px auto;max-width:1000px;padding:0 16px;font-size:14px}}
h1{{font-size:22px;margin:0}} h2{{font-size:16px;margin:28px 0 8px;border-bottom:2px solid #1b2433;padding-bottom:4px}}
h3{{font-size:14px;margin:18px 0 6px}} small{{color:#5b6577;font-weight:400}}
table{{border-collapse:collapse;width:100%}} td,th{{border-bottom:1px solid #d9dee6;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#eef1f5;font-weight:600}} .n{{text-align:right;font-variant-numeric:tabular-nums}}
.b{{color:#fff;border-radius:3px;padding:1px 8px;font-size:12px}} .ev{{font-family:Consolas,monospace;font-size:12px;color:#5b6577}}
code{{font-family:Consolas,monospace;font-size:12px}} .meta{{color:#5b6577;margin-top:4px}}
.kpi{{display:flex;gap:24px;margin-top:16px}} .kpi div b{{display:block;font-size:22px}}
.clients{{font-weight:600;overflow-wrap:anywhere}}
@media print{{body{{margin:0}} h2{{break-after:avoid}} table{{break-inside:auto}}}}
</style></head><body>
<h1>{_e(site)} 무선망 점검 보고서</h1>
<div class="meta">점검 시각 {t} · 회차 #{run['id']} · {_e(inspection_label(run))}</div>
<div class="kpi"><div><b style="color:{COLOR[s['overall']]}">{LEVEL_LABEL[s['overall']]}</b>종합</div>
<div><b>{counts.get('crit', 0)}</b>장애</div><div><b>{counts.get('warn', 0)}</b>주의</div>
<div><b>{counts.get('unknown', 0)}</b>확인 불가</div><div><b>{counts.get('ok', 0)}</b>정상</div></div>
{clients}
<h2>장비 요약</h2><table><tr><th>구분</th><th>장비</th><th>상태</th><th class='n'>CPU</th><th class='n'>메모리</th><th>가동시간</th><th class='n'>이상 항목</th></tr>{''.join(rows)}</table>
{'<h2>WLC 클러스터</h2><table><tr><th>WLC</th><th>IP</th><th>MM 보고</th><th>클러스터</th><th>Connection-Type</th><th class=n>Active</th><th class=n>Standby</th></tr>' + ''.join(cluster_rows) + '</table>' if cluster_rows else ''}
<h2>항목별 결과</h2>{''.join(details)}
</body></html>"""
