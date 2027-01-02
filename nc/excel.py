"""점검 회차 1건 → 엑셀 보고서(.xlsx).

시트
- 점검 결과: 사내 점검표 양식(무선 백본스위치 / 모빌리티 마스터 / 무선 컨트롤러)
- 요약: 장비별 상태, CPU·메모리, 이상 항목
- 백본 CPU·메모리: 슬롯별 Last 5 sec / 1 min / 5 min, Total / Used / Free / FreeRatio
- MM CPU·메모리 / WLC CPU·메모리: 장비별 CPU user / system / idle, Memory Total / Used / Free (MM과 WLC를 시트로 나눔)
- WLC RADIUS: 인증 서버별 Acc / Rej / Tmout / AvgRspTm (장비 누적값 그대로) + 판정
- 백본 로그: show logbuffer reverse (최근순, 오류급 이상 강조)
- 백본 VRRP: 그룹별 현재 역할, 장비 로그의 VRRP 상태 변경 시각
- 점검 항목: 모든 판단 근거
- 원본 출력: 장비가 보낸 실제 응답(확인용)
"""

from __future__ import annotations

import hashlib
import io
import logging
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from .cluster_overview import cluster_overview, report_members
from .admin_overview import observation_view
from .evaluate import LEVEL_LABEL, fmt_uptime, worst
from .report import check_breakdown, inspection_label, report_site, unobserved_notes
from .target_history import partial_cpu, partial_memory

FONT = "맑은 고딕"
INK = "172033"
FILL = {"ok": "DCEFE6", "info": "E8EFF8", "excluded": "EEF1F5", "warn": "F6E8CC", "crit": "F8DCD8", "unknown": "E6E1F3"}
TEXT = {"ok": "1B8460", "info": "435F87", "excluded": "5B6577", "warn": "8A5600", "crit": "B42318", "unknown": "5B4A99"}
ROLE_ORDER = {"BB": 0, "MM": 1, "WLC": 2}
ROLE_NAME = {"BB": "백본", "MM": "MM", "WLC": "WLC"}
THIN = Side(style="thin", color="CCD3DC")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
PCT = "pct"                 # 장비 표시처럼 값 자체를 '14%' 글자로 저장(아이폰·미리보기 등 어떤 뷰어에서도 % 보이게)
NUM = "General"
ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
log = logging.getLogger("netcheck.excel")


def _literal(cell, v: Any):
    """Keep diagnostic strings literal, even for leading '=' or Excel error names."""
    if isinstance(v, str):
        cell.value = ILLEGAL.sub("", v)[:32000]
        cell.data_type = "s"
    else:
        cell.value = v
    return cell


def _raw_chunks(text: str):
    # Excel counts supplementary characters as two UTF-16 code units.
    text = ILLEGAL.sub("", text)
    offset = 0
    while offset < len(text):
        size = min(len(text) - offset, 32000)
        if size > 16000 and len(text[offset:offset + size].encode("utf-16-le")) > 64000:
            size = 16000
        yield text[offset:offset + size]
        offset += size


def _pct(v: Any) -> float | None:
    return None if v is None else float(v)


def _mb(kb: Any) -> float | None:
    return None if kb is None else int(kb)


class Sheet:
    def __init__(self, ws, title: str, headers: list[tuple[str, int]], subtitle: str = "") -> None:
        self.ws = ws
        ws.sheet_view.showGridLines = False
        _literal(ws["A1"], title)
        ws["A1"].font = Font(name=FONT, size=14, bold=True, color=INK)
        if subtitle:
            _literal(ws["A2"], subtitle)
            ws["A2"].font = Font(name=FONT, size=9, color="5D6879")
        self.hrow = 4
        for i, (h, w) in enumerate(headers, start=1):
            c = ws.cell(row=self.hrow, column=i, value=h)
            c.font = Font(name=FONT, size=10, bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor=INK)
            c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            c.border = BORDER
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.row_dimensions[self.hrow].height = 30
        ws.freeze_panes = ws.cell(row=self.hrow + 1, column=1)
        self.row = self.hrow
        self.ncol = len(headers)

    def add(self, values: list[Any], fmts: dict[int, str] | None = None, level: str | None = None,
            level_col: int | None = None, wrap: set[int] | None = None, row_fill: str | None = None) -> None:
        self.row += 1
        for i, v in enumerate(values, start=1):
            if fmts and fmts.get(i) == PCT and isinstance(v, (int, float)):
                v = f"{v:g}%"                                  # 14.0 → '14%', 10.5 → '10.5%'
            c = _literal(self.ws.cell(row=self.row, column=i), v)
            c.font = Font(name=FONT, size=10)
            c.border = BORDER
            c.alignment = Alignment(horizontal="left", vertical="top", wrap_text=bool(wrap and i in wrap))
            if fmts and i in fmts and v is not None and fmts[i] != PCT:
                c.number_format = fmts[i]
            if row_fill:
                c.fill = PatternFill("solid", fgColor=row_fill)
        if level and level_col:
            c = self.ws.cell(row=self.row, column=level_col)
            c.fill = PatternFill("solid", fgColor=FILL.get(level, "FFFFFF"))
            c.font = Font(name=FONT, size=10, bold=True, color=TEXT.get(level, INK))
            c.alignment = Alignment(horizontal="left", vertical="top")

    def gap(self) -> None:
        """구분용 빈 줄"""
        self.row += 1

    def finish(self, note: str = "") -> None:
        if self.row > self.hrow:
            self.ws.auto_filter.ref = f"A{self.hrow}:{get_column_letter(self.ncol)}{self.row}"
        if note:
            r = self.row + 2
            self.ws.cell(row=r, column=1, value=note).font = Font(name=FONT, size=9, color="5D6879")


def _kind(d: dict) -> str:
    """구분: 백본 / MM / WLC IN / WLC OUT …"""
    if d["role"] == "WLC" and d.get("cluster"):
        return f"WLC {d['cluster']}"
    return ROLE_NAME.get(d["role"], d["role"])


def _level_for(value: float | None, warn: float, crit: float) -> str:
    if value is None:
        return "unknown"
    return "crit" if value >= crit else "warn" if value >= warn else "ok"


def _stored_resource_level(device: dict) -> str:
    levels = [c["level"] for c in device["checks"] if c["key"] in ("cpu", "memory")]
    if levels and all(level == "excluded" for level in levels):
        return "excluded"
    return worst(levels) if levels else "unknown"


def _backbone_slots(device: dict) -> tuple[dict, dict, list[str]]:
    if not device["connected"]:
        return {}, {}, []
    metrics = device.get("metrics", {})
    cpu = (metrics.get("cpu_detail") or {}).get("slots", [])
    mem = (metrics.get("mem_detail") or {}).get("slots", [])
    # 일부 파서가 장비 합산값에 붙인 임시 슬롯 1은 미수집 슬롯의 측정값이 아니다.
    if partial_memory(device) and any(c.get("key") == "memory" and c.get("aggregate_only")
                                      for c in device["checks"]):
        mem = []
    by_cpu = {str(x["slot"]): x for x in cpu}
    by_mem = {str(x["slot"]): x for x in mem}
    processors = set(by_cpu) | set(device.get("missing_cpu_slots", []))
    missing_memory = set(device.get("missing_mem_slots", []))
    memories = set(by_mem) | missing_memory
    groups = {}
    for slot in processors | memories:
        groups.setdefault(slot.partition("/")[0], set()).add(slot)
    cslots, mslots, keys = {}, {}, set()
    for physical, slots in groups.items():
        # A physical memory reading belongs to every CPU of this slot.
        # Preserve the compact slot label for a single CPU 0.
        rows = (slots - {physical}) | (slots & processors) or {physical}
        # A reported physical value cannot stand in for an explicitly missing
        # sub-slot reading. Keep the physical value separately in that case.
        if physical in by_mem and (slots - {physical}) & missing_memory:
            rows.add(physical)
        for slot in rows:
            label = physical if len(rows) == 1 and slot == physical + "/0" else slot
            keys.add(label)
            if slot in by_cpu:
                cslots[label] = by_cpu[slot]
            reading = by_mem.get(slot, None if slot in missing_memory else by_mem.get(physical))
            if reading is not None:
                mslots[label] = reading
    return cslots, mslots, sorted(keys, key=lambda k: (len(k), k))


# ------------------------------------------------------------------ 점검 결과(사내 점검표 양식)

BLACK = Side(style="thin", color="000000")
BOX = Border(left=BLACK, right=BLACK, top=BLACK, bottom=BLACK)
YELLOW = "FFF2CC"
FORM_WIDTHS = [6, 11, 24, 15, 12, 13, 15, 11, 11, 13, 14, 14, 12, 18, 30]   # A~O


def _site_order(devs: list[dict]) -> list[str]:
    order: list[str] = []
    for d in devs:
        s = d.get("site") or ""
        if s not in order:
            order.append(s)
    return order


def _issue_text(devs: list[dict]) -> str:
    """특이사항: 장비별로 '장비명: 항목(주의)' 한 줄씩(자세한 내용은 '점검 항목' 시트)."""
    lines = []
    for d in devs:
        if not d["connected"]:
            lines.append(f"{d['name']}: 접속 실패")
            continue
        bad = [f"{ch['label']}({LEVEL_LABEL[ch['level']]})" for ch in d["checks"] if ch["level"] in ("warn", "crit")]
        if bad:
            lines.append(f"{d['name']}: {', '.join(bad[:3])}{' 외' if len(bad) > 3 else ''}")
    return "\n".join(lines[:10]) + (f"\n외 {len(lines) - 10}대" if len(lines) > 10 else "")


def _used_pct(used, total) -> float | None:
    if not total or used is None:
        return None
    v = used / total * 100
    return round(v, 1) if v < 10 else round(v)


class Form:
    """'무선 백본스위치 / 모빌리티 마스터 / 무선 컨트롤러' 구역을 차례로 그리는 시트(모든 칸 가운데 정렬, 검은 테두리)."""

    def __init__(self, ws: Worksheet) -> None:
        self.ws = ws
        ws.sheet_view.showGridLines = True
        for i, w in enumerate(FORM_WIDTHS, start=1):
            ws.column_dimensions[get_column_letter(i)].width = w
        self.row = 0

    def cell(self, r: int, c: int, v: Any = None, bold: bool = False, fmt: str | None = None, fill: str | None = None,
             wrap: bool = False, left: bool = False):
        x = _literal(self.ws.cell(row=r, column=c), v)
        x.font = Font(name=FONT, size=10, bold=bold)
        x.alignment = Alignment(horizontal="left" if left else "center", vertical="center", wrap_text=wrap)
        x.border = BOX
        if fmt:
            x.number_format = fmt
        if fill:
            x.fill = PatternFill("solid", fgColor=fill)
        return x

    def merge(self, r1: int, c1: int, r2: int, c2: int) -> None:
        for r in range(r1, r2 + 1):
            for c in range(c1, c2 + 1):
                self.ws.cell(row=r, column=c).border = BOX
        if r1 != r2 or c1 != c2:
            self.ws.merge_cells(start_row=r1, start_column=c1, end_row=r2, end_column=c2)

    def note(self, top: int, c1: int, c2: int, text: str) -> None:
        """특이사항 칸(구역 데이터 행 전체를 합침). 줄이 많으면 행 높이를 늘려 다 보이게."""
        self.cell(top, c1, text, wrap=True, left=True)
        self.merge(top, c1, self.row, c2)
        rows = self.row - top + 1
        need = max(1, text.count("\n") + 1) * 15
        if need > rows * 15:
            h = need / rows
            for r in range(top, self.row + 1):
                self.ws.row_dimensions[r].height = h

    def title(self, text: str) -> None:
        self.row += 1
        self.cell(self.row, 1, text, bold=True, fill=YELLOW)
        self.merge(self.row, 1, self.row, 15)

    def heads(self, groups: list[tuple[str, int, int]], cols: list[str], note_col: int) -> None:
        r = self.row + 1
        for text, c1, c2 in groups:
            self.cell(r, c1, text, bold=True)
            self.merge(r, c1, r, c2)
        for i, h in enumerate(cols, start=1):
            self.cell(r + 1, i, h, bold=True)
        self.cell(r, note_col, "특이사항", bold=True)
        self.merge(r, note_col, r + 1, 15)
        self.row = r + 1


def build_form(ws: Worksheet, run: dict, devs: list[dict]) -> None:
    f = Form(ws)
    scope = " · " + inspection_label(run) if run.get("trigger") == "device-recheck" else ""
    # 사업장이 비어 있는 장비(MM·WLC 등)는 백본의 주 사업장(MM·WLC가 있는 곳 = 첫 백본 사업장)으로 표시
    main_site = next((d.get("site") for d in devs if d["role"] == "BB" and d.get("site")), "")
    devs = [d if d.get("site") else {**d, "site": main_site} for d in devs]
    def access(d):
        return (d.get("protocol") or "ssh").upper()

    def connection(d):
        if d.get("connected"):
            return "접속 성공"
        if any(c.get("source") in ("credential", "exception_required") for c in d["checks"]):
            return "계정 미입력"
        return "접속 미확인"
    num = "#,##0"
    pct = lambda v: "-" if v is None else f"{v:g}%"

    # ---------------- 무선 백본스위치
    bbs = [d for d in devs if d["role"] == "BB"]
    if bbs:
        f.title("무선 백본스위치" + scope)
        f.heads([("장비 점검 List", 1, 5), ("관리 접속 결과", 6, 7), ("CPU 사용률", 8, 11), ("MEM 사용률", 12, 14)],
                ["NO", "사업장", "장비명", "IP", "접속 방식", "성공/대상", "접속 결과", "Slot", "5 sec (%)", "1 min (%)", "5 min (%)",
                 "Total", "Free", "사용률(%)"], 15)
        top, no = f.row + 1, 0
        for site in _site_order(bbs):
            group = [d for d in bbs if (d.get("site") or "") == site]
            s_top = f.row + 1
            for d in group:
                no += 1
                cs, ms, keys = _backbone_slots(d)
                d_top = f.row + 1
                for k in keys or ["-"]:
                    f.row += 1
                    c, mm = cs.get(k, {}), ms.get(k, {})
                    fr = mm.get("free_ratio")
                    vals = [k, pct(c.get("5s")), pct(c.get("1m")), pct(c.get("5m")),
                            mm.get("total_kb", "-"), mm.get("free_kb", "-"), "-" if fr is None else round(100 - fr)]
                    for i, v in enumerate(vals, start=8):
                        f.cell(f.row, i, v, fmt=num if i in (12, 13) and isinstance(v, int) else None)
                for col, v in ((1, no), (3, d["name"]), (4, d["host"]), (5, access(d)), (7, connection(d))):
                    f.cell(d_top, col, v)
                    f.merge(d_top, col, f.row, col)
            f.cell(s_top, 2, site or "-")
            f.merge(s_top, 2, f.row, 2)
            f.cell(s_top, 6, f"{sum(d['connected'] for d in group)}/{len(group)}")
            f.merge(s_top, 6, f.row, 6)
        f.note(top, 15, 15, _issue_text(bbs))
        f.row += 1

    # ---------------- 모빌리티 마스터 / 무선 컨트롤러
    for role, title_ in (("MM", "모빌리티 마스터"), ("WLC", "무선 컨트롤러")):
        group = [d for d in devs if d["role"] == role]
        if not group:
            continue
        f.title(title_ + scope)
        f.heads([("장비 점검 List", 1, 5), ("관리 접속 결과", 6, 7), ("CPU 사용률", 8, 10), ("MEMORY 사용률", 11, 13)],
                ["NO", "사업장", "장비명", "IP", "접속 방식", "성공/대상", "접속 결과", "user (%)", "system (%)", "총 사용률(%)",
                 "total", "used", "사용률(%)"], 14)
        top = f.row + 1
        no = 0
        for site in _site_order(group):
            sg = [d for d in group if (d.get("site") or "") == site]
            s_top = f.row + 1
            # 장비 수: WLC는 클러스터(IN/OUT)별, MM은 사업장 전체
            parts = [[d for d in sg if d.get("cluster", "") == c] for c in dict.fromkeys(d.get("cluster", "") for d in sg)] \
                if role == "WLC" else [sg]
            for part in parts:
                p_top = f.row + 1
                for d in part:
                    no += 1
                    f.row += 1
                    m = d.get("metrics", {})
                    cpu, mem = m.get("cpu_detail") or {}, m.get("mem_detail") or {}
                    u, sy = cpu.get("user"), cpu.get("system")
                    tot = round(u + sy, 1) if u is not None and sy is not None else None
                    vals = [no, None, d["name"], d["host"], access(d), None, connection(d),
                            "-" if u is None else u, "-" if sy is None else sy, "-" if tot is None else tot,
                            mem.get("total_kb", "-"), mem.get("used_kb", "-"),
                            "-" if _used_pct(mem.get("used_kb"), mem.get("total_kb")) is None
                            else _used_pct(mem.get("used_kb"), mem.get("total_kb"))]
                    for i, v in enumerate(vals, start=1):
                        f.cell(f.row, i, v, fmt="0.0" if i == 10 and isinstance(v, float) else
                               num if i in (11, 12) and isinstance(v, int) else None)
                f.cell(p_top, 6, f"{sum(d['connected'] for d in part)}/{len(part)}")
                f.merge(p_top, 6, f.row, 6)
            f.cell(s_top, 2, site or "-")
            f.merge(s_top, 2, f.row, 2)
        f.note(top, 14, 15, _issue_text(group))
        f.row += 1
    ws.freeze_panes = None


def _vrrp_sheet_rows(sheet: Sheet, device: dict) -> None:
    def stamp(ts):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))

    m = device.get("metrics", {})
    check = next((c for c in device["checks"] if c["key"] == "vrrp"), {})
    current = m.get("vrrp", {})
    baseline = check.get("baseline_roles", {})
    changes = check.get("role_changes", {})
    windows = device.get("vrrp_windows", {})
    matched = []
    unreadable = check.get("unreadable_groups", [])
    for key in dict.fromkeys([*current, *baseline, *unreadable]):
        role = current.get(key)
        old = baseline.get(key, changes.get(key))
        window = windows.get(key, {})
        # The previous version stored timing only for a single changed group.
        if not window and len(changes) == 1 and key in changes:
            window = {"start": check.get("last_ok"), "end": check.get("since"),
                      "log": next(iter(check.get("logs", [])), None)}
        if key in unreadable:
            verdict, level = "상태 확인 불가", "unknown"
        elif not role:
            verdict, level = "기준 그룹 미수집", "crit"
        elif role in ("Initialize", "Inactive"):
            verdict, level = "비활성", "crit"
        elif old is not None and old != role:
            verdict, level = "역할 변경", "warn"
        elif old is not None:
            verdict, level = "기준과 동일", "ok"
        elif "baseline_roles" in check:
            verdict, level = "비교 기준 없음", "info"
        else:
            verdict, level = "그룹별 비교 기록 없음", "info"
        direction = f"{old} → {role}" if old and role and old != role else None
        log = window.get("log") or {}
        if log:
            matched.append(log)
        start, end = window.get("start"), window.get("end")
        interval = f"{stamp(start)} ~ {stamp(end)}" if start and end and start <= end else None
        missed = stamp(window["missed"]) if window.get("missed") else None
        sheet.add([device["name"], key, role, verdict, log.get("time"), direction,
                   log.get("text"), interval, missed], level=level, level_col=4, wrap={7})
    for log in m.get("vrrp_logs", []):
        if log not in matched:
            sheet.add([device["name"], log.get("group"), None, "장비 로그", log.get("time"),
                       f"{log.get('old')} → {log.get('new')}", log.get("text"), None, None],
                      wrap={7}, row_fill="F6E8CC")


def build_workbook(run: dict, site: str, thresholds: dict, raw: Callable[[str, str], dict | None]) -> bytes:
    run = observation_view(run)
    site = report_site(run)
    started = time.strftime("%Y-%m-%d %H:%M", time.localtime(run["started"]))
    s = run["summary"]
    from .config import MAIN_SITE
    # 서초(기본 사업장) 먼저, 그다음 서울·태평·개발망 등 사업장별
    devs = sorted(run["devices"].values(), key=lambda d: (ROLE_ORDER.get(d["role"], 9), (d.get("site") or MAIN_SITE) != MAIN_SITE,
                                                         d.get("site") or "", d.get("cluster", ""), d["name"]))
    # The thresholds argument remains for existing callers. Only recorded values describe this run.
    th = s.get("thresholds")
    has_limits = isinstance(th, dict) and all(k in th for k in ("cpu_warn", "cpu_crit", "mem_warn", "mem_crit"))
    sub = f"{site}  |  점검 시각 {started}  |  회차 #{run['id']}  |  {inspection_label(run)}"

    wb = Workbook()

    # ------------------------------------------------------------------ 점검 결과(사내 양식)
    order = {"BB": 0, "MM": 1, "WLC": 2}
    form_devs = sorted(run["devices"].values(), key=lambda d: (order.get(d["role"], 9), d.get("cluster", "")))   # 같은 역할 안에서는 설정 순서
    build_form(wb.active, run, form_devs)
    wb.active.title = "점검 결과"

    # ------------------------------------------------------------------ 요약
    ws = wb.create_sheet("요약")
    sh = Sheet(ws, f"{site} 무선망 점검 보고서", [
        ("구분", 10), ("장비", 16), ("IP", 15), ("상태", 10), ("CPU", 13), ("메모리 사용", 12),
        ("가동시간", 13), ("이상 항목 수", 11), ("확인할 내용", 70), ("사업장", 10)], sub)
    c = s.get("counts", {})
    ws["H1"] = "종합"
    ws["H1"].font = Font(name=FONT, size=10, color="5D6879")
    ws["I1"] = (f"{LEVEL_LABEL[s['overall']]}  (장애 {c.get('crit', 0)} · 주의 {c.get('warn', 0)} · "
                f"확인 불가 {c.get('unknown', 0)} · 정상 {c.get('ok', 0)})")
    ws["I1"].font = Font(name=FONT, size=11, bold=True, color=TEXT.get(s["overall"], INK))
    overview = cluster_overview(run)
    if overview["label"]:
        ws.merge_cells("A3:J3")
        cell = _literal(ws["A3"], overview["label"])
        cell.font = Font(name=FONT, size=10, bold=True, color=TEXT["unknown"] if overview["missing"] else INK)
        cell.alignment = Alignment(vertical="center", wrap_text=True)
        ws.row_dimensions[3].height = min(400, 18 * (1 + len(overview["label"]) // 75))
    members = {row.get("id"): row for row in report_members(run, overview)}
    for d in devs:
        m = d.get("metrics", {})
        bad = [ch for ch in d["checks"] if ch["level"] in ("warn", "crit", "unknown")]
        bad.sort(key=lambda ch: {"crit": 0, "warn": 1, "unknown": 2}[ch["level"]])
        notes = [f"[{LEVEL_LABEL[ch['level']]}] {ch['label']}: {ch['summary']}" for ch in bad]
        notes.extend(unobserved_notes(d).values())
        notes = notes[:4]
        member = members.get(d.get("id"))
        if member and d["role"] == "WLC":
            mm = member["mm_status"] if member.get("mm_coverage") in ("excluded", "unregistered") else f"MM 보고 {member['mm_status']}"
            notes.append("단독 운영" if member["standalone"] else
                         f"{mm} · 클러스터 {member['state']} · Active {member['active']}")
        note = "\n".join([*notes, check_breakdown(d["checks"]) or "점검 항목 없음"])
        sh.add([_kind(d), d["name"], d["host"], LEVEL_LABEL[d["status"]],
                "일부 수집" if partial_cpu(d) else _pct(m.get("cpu")),
                "일부 수집" if partial_memory(d) else _pct(m.get("mem")), fmt_uptime(m.get("uptime")) if m.get("uptime") is not None else "-",
                d.get("issues", 0), note, d.get("site") or ""],
               fmts={5: PCT, 6: PCT, 8: "0"}, level=d["status"], level_col=4, wrap={9})
    if has_limits:
        sh.finish(f"점검 당시 임계값 · CPU 주의 {th['cpu_warn']:g}% / 장애 {th['cpu_crit']:g}%, "
                  f"메모리 주의 {th['mem_warn']:g}% / 장애 {th['mem_crit']:g}%.")
    else:
        sh.finish("이 회차는 점검 당시 임계값이 저장되지 않았습니다. CPU·메모리 상세에는 저장된 장비별 판정을 표시합니다.")

    # ------------------------------------------------------------------ 백본 CPU·메모리
    ws = wb.create_sheet("백본 CPU·메모리")
    sh = Sheet(ws, "백본 CPU·메모리 (Comware: show cpu summary / show memory summary · ArubaOS-Switch: show cpu / show system)", [
        ("장비", 16), ("IP", 15), ("슬롯", 8), ("Last 5 sec", 11), ("Last 1 min", 11), ("Last 5 min", 11),
        ("Memory Total (KB)", 14), ("Used (KB)", 12), ("Free (KB)", 12), ("FreeRatio", 11), ("상태", 10), ("사업장", 10)], sub)
    for d in [x for x in devs if x["role"] == "BB"]:
        cslots, mslots, keys = _backbone_slots(d)
        if not keys or (not cslots and not mslots and not partial_memory(d)):
            level = _stored_resource_level(d) if d["connected"] else d["status"]
            status_label = "장비 기준 · " + LEVEL_LABEL[level] if d["connected"] else LEVEL_LABEL[level]
            sh.add([d["name"], d["host"], "-", None, None, None, None, None, None, None, status_label, d.get("site") or ""],
                   level=level, level_col=11)
            continue
        for k in keys:
            cc, mm = cslots.get(k, {}), mslots.get(k, {})
            free_ratio = mm.get("free_ratio")
            used_pct = None if free_ratio is None else 100 - free_ratio
            if has_limits:
                row_lv = worst([_level_for(cc.get("1m"), th["cpu_warn"], th["cpu_crit"]),
                                _level_for(used_pct, th["mem_warn"], th["mem_crit"])])
                status_label = LEVEL_LABEL[row_lv]
            else:
                row_lv = _stored_resource_level(d)
                status_label = f"장비 기준 · {LEVEL_LABEL[row_lv]}"
            sh.add([d["name"], d["host"], k or "-", _pct(cc.get("5s")), _pct(cc.get("1m")), _pct(cc.get("5m")),
                    _mb(mm.get("total_kb")), _mb(mm.get("used_kb")), _mb(mm.get("free_kb")), _pct(free_ratio),
                    status_label, d.get("site") or ""],
                   fmts={4: PCT, 5: PCT, 6: PCT, 7: NUM, 8: NUM, 9: NUM, 10: PCT}, level=row_lv, level_col=11)
    judgement_note = ("상태는 슬롯별 1분 CPU와 메모리 사용률을 점검 당시 임계값과 비교한 값입니다. "
                      if has_limits else "장비 기준은 이 회차에 저장된 장비 단위 CPU·메모리 판정입니다. ")
    sh.finish(judgement_note +
              "같은 슬롯에 CPU가 여러 개면 슬롯/CPU로 표시하며 슬롯 단위 메모리 값은 각 CPU 행에 함께 표시합니다. "
              "MB = 장비가 보고한 KB ÷ 1024. ArubaOS-Switch(3810M 등)는 장비가 메모리를 바이트로 보여 줘 KB로 환산했고 "
              "FreeRatio는 Free ÷ Total로 계산한 값, Last 5 min은 show cpu의 'from 300 sec ago' 값입니다.")

    # ------------------------------------------------------------------ MM / WLC CPU·메모리 (시트를 나눔)
    for role, title in (("MM", "MM CPU·메모리"), ("WLC", "WLC CPU·메모리")):
        ws = wb.create_sheet(title)
        sh = Sheet(ws, f"{title} (show cpu / show memory)", [
            ("구분", 10), ("장비", 16), ("IP", 15), ("모델", 13), ("CPU user", 11), ("CPU system", 11), ("CPU idle", 11),
            ("Memory Total (KB)", 14), ("Used (KB)", 12), ("Free (KB)", 12), ("상태", 10)], sub)
        prev = None
        rows_ = [x for x in devs if x["role"] == role]
        for d in rows_:
            if prev is not None and _kind(d) != prev:
                sh.gap()                                  # WLC IN / OUT 사이 빈 줄
            prev = _kind(d)
            m = d.get("metrics", {})
            cpu = m.get("cpu_detail") or {}
            mem = m.get("mem_detail") or {}
            lv = d["status"] if not d["connected"] else _stored_resource_level(d)
            sh.add([_kind(d), d["name"], d["host"], m.get("model") or "-", _pct(cpu.get("user")), _pct(cpu.get("system")), _pct(cpu.get("idle")),
                    _mb(mem.get("total_kb")), _mb(mem.get("used_kb")), _mb(mem.get("free_kb")),
                    LEVEL_LABEL[lv]],
                   fmts={5: PCT, 6: PCT, 7: PCT, 8: NUM, 9: NUM, 10: NUM}, level=lv, level_col=11)
        if not rows_:
            sh.add([f"{role} 장비가 없습니다.", None, None, None, None, None, None, None, None, None, None])
        sh.finish("값은 장비 출력 그대로입니다(메모리 KB). 상태는 CPU(100% - idle)와 메모리 사용률을 판단 기준과 비교한 값입니다.")

    # ------------------------------------------------------------------ WLC RADIUS
    ws = wb.create_sheet("WLC RADIUS")
    sh = Sheet(ws, "WLC RADIUS 인증 서버 (show aaa authentication-server radius statistics)", [
        ("구분", 10), ("WLC", 16), ("Server", 20), ("Acc", 10), ("Rej", 10), ("Tmout", 10), ("AvgRspTm (ms)", 12),
        ("Tot Rq", 11), ("Tot Rsp", 11), ("Rd Err", 9), ("Acc+Rej", 11), ("판정", 12), ("판정 근거", 50),
        ("판정 기준", 22), ("판정 Acc", 12), ("판정 Rej", 12), ("판정 Tmout", 14), ("판정 응답 합계", 16)], sub)
    any_r, prev = False, None
    for d in [x for x in devs if x["role"] == "WLC"]:
        rad = (d.get("metrics") or {}).get("radius") or {}
        if rad and prev is not None and _kind(d) != prev:
            sh.gap()
        for name, v in rad.items():
            any_r, prev = True, _kind(d)
            lv = v.get("level") or "unknown"
            acc, rej = v.get("accepts"), v.get("rejects")
            total = acc + rej if acc is not None and rej is not None else None
            judged = v.get("judged") or {}
            basis = ("확인 후 증가분" if v.get("after_ack") else "장비 누적값") if judged else "과거 판정 기준 미저장"
            if judged and judged.get("accepts") is None and judged.get("rejects") is None:
                basis += " · Tot Rsp"
            sh.add([_kind(d), d["name"], name, v.get("accepts"), v.get("rejects"), v.get("timeouts"), v.get("avg_ms"),
                    v.get("requests"), v.get("responses"), v.get("rd_err"),
                    total, LEVEL_LABEL.get(lv, lv), v.get("why") or "", basis, judged.get("accepts"),
                    judged.get("rejects"), judged.get("timeouts"), judged.get("answers")],
                   fmts={4: NUM, 5: NUM, 6: NUM, 7: NUM, 8: NUM, 9: NUM, 10: NUM, 11: NUM}, level=lv, level_col=12, wrap={13, 14})
    if not any_r:
        sh.add(["RADIUS 통계를 가져오지 못했습니다.", None, None, None, None, None, None, None, None, None, None, None, None])
    sh.finish("D~K열은 장비 누적값입니다. N~R열은 판정에 사용한 기준과 값입니다. 판정 Tmout이 판정 응답 합계보다 크면 주의입니다.")

    # ------------------------------------------------------------------ 백본 로그
    ws = wb.create_sheet("백본 로그")
    sh = Sheet(ws, "백본 로그 (show logbuffer reverse, 최근순 최대 100건)", [
        ("장비", 16), ("시간", 24), ("등급", 8), ("모듈", 26), ("내용", 90)], sub)
    any_log = False
    for d in [x for x in devs if x["role"] == "BB"]:
        for lg in d.get("metrics", {}).get("log", []):
            any_log = True
            sev = lg.get("severity")
            serious = sev is not None and sev <= 3
            sh.add([d["name"], lg.get("time"), lg.get("severity_name") or "-", lg.get("module"), lg.get("message")],
                   wrap={5}, row_fill="FBE7E5" if serious else None)
    if not any_log:
        sh.add(["로그를 가져오지 못했거나 로그가 없습니다.", None, None, None, None])
    sh.finish("붉은 행: 등급 0~3(긴급·경보·치명·오류). 등급은 Comware 로그 심각도 숫자(0 긴급 ~ 7 디버그) 기준.")

    # ------------------------------------------------------------------ 백본 VRRP
    ws = wb.create_sheet("백본 VRRP")
    sh = Sheet(ws, "백본 VRRP · 그룹별 기준 비교와 변경 근거", [
        ("장비", 16), ("그룹 (인터페이스/VRID)", 23), ("현재 역할", 14), ("기준과 비교", 24), ("변경 시각(장비 로그)", 26),
        ("변경", 24), ("장비 로그", 60), ("변경 확인 구간(점검 기준)", 46), ("직전 미수집 회차", 23)], sub)
    for d in devs:
        if d["role"] == "BB":
            _vrrp_sheet_rows(sh, d)
    if sh.row == sh.hrow:
        sh.add(["VRRP 정보가 없습니다(장비에 VRRP가 없거나 명령을 가져오지 못함)."])
    sh.finish("변경 확인 구간은 마지막 기준 역할 관측부터 변경 발견까지입니다. 장비 로그가 있을 때만 정확한 변경 시각을 표시합니다.")

    # ------------------------------------------------------------------ 점검 항목
    ws = wb.create_sheet("점검 항목")
    sh = Sheet(ws, "점검 항목별 결과", [("장비", 16), ("구분", 8), ("항목", 16), ("결과", 10), ("내용", 60),
                                        ("근거", 60), ("명령", 30)], sub)
    for d in devs:
        for ch in d["checks"]:
            sh.add([d["name"], _kind(d), ch["label"], LEVEL_LABEL[ch["level"]], ch["summary"],
                    "\n".join(ch.get("evidence", [])), ch.get("command") or ch.get("source", "")],
                   level=ch["level"], level_col=4, wrap={5, 6})
    sh.finish()

    # ------------------------------------------------------------------ 원본 출력
    ws = wb.create_sheet("원본 출력")
    sh = Sheet(ws, "장비 원본 출력 (확인용)", [("장비", 16), ("항목", 16), ("실행 명령", 30), ("결과", 10), ("출력", 110), ("분할 순서", 12)], sub)
    for d in devs:
        for cmd in d.get("commands", []):
            r = raw(d["id"], cmd["cmd_id"]) or {}
            out = r.get("output", "") or (cmd.get("error") or "")
            chunks = list(_raw_chunks(out)) or [""]
            for index, part in enumerate(chunks, 1):
                order = f"{index}/{len(chunks)}" if len(chunks) > 1 else ""
                sh.add([d["name"], cmd["label"], cmd["command"], "성공" if cmd["ok"] else "실패", part, order], wrap={5})
                ws.cell(row=sh.row, column=5).font = Font(name="Consolas", size=9)
    sh.finish()

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def report_filename(run: dict) -> str:
    stamp = time.strftime("무선망점검_%Y%m%d_%H%M%S", time.localtime(run["started"]))
    return f"{stamp}_r{int(run['id'])}.xlsx"


_GENERATED = re.compile(r"무선망점검_[0-9]{8}_[0-9]{6}_r[0-9]+(?:_[a-f0-9]{12})?\.xlsx")


def _receipt(path: Path) -> Path:
    return path.parent / ".netcheck-reports" / (path.name + ".sha256")


def _managed(path: Path) -> bool:
    """Only the original file at its recorded name and with its original bytes is ours."""
    marker = _receipt(path)
    if not _GENERATED.fullmatch(path.name) or marker.parent.is_symlink() or marker.is_symlink():
        return False
    try:
        info = path.lstat()
        receipt = marker.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not stat.S_ISREG(receipt.st_mode) or receipt.st_size > 256):
            return False
        fingerprint = marker.read_text(encoding="utf-8")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(131072), b""):
                digest.update(block)
        return fingerprint == f"{info.st_dev}:{info.st_ino}:{path.name}:{digest.hexdigest()}"
    except (OSError, UnicodeError):
        return False


def _track_and_prune(path: Path, content: bytes, keep_days: int) -> None:
    marker = _receipt(path)
    if marker.parent.is_symlink():
        return
    marker.parent.mkdir(exist_ok=True)
    info = path.lstat()
    fingerprint = f"{info.st_dev}:{info.st_ino}:{path.name}:{hashlib.sha256(content).hexdigest()}"
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=marker.parent, delete=False) as receipt:
            tmp = Path(receipt.name)
            receipt.write(fingerprint.encode("utf-8"))
        os.replace(tmp, marker)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    cutoff = time.time() - keep_days * 86400
    # Old, renamed or edited copies without a matching receipt are never reclaimed.
    for record in marker.parent.glob("*.xlsx.sha256"):
        old = path.parent / record.stem
        if old == path or not _GENERATED.fullmatch(old.name):
            continue
        try:
            if old.lstat().st_mtime < cutoff and _managed(old):
                log.info("보관 기간이 지난 자동 생성 보고서 정리 예정 %s", old.name)
                old.unlink()
                record.unlink(missing_ok=True)
        except FileNotFoundError:
            continue
        except OSError as exc:
            log.warning("엑셀 보관 정리 실패 %s (%s)", old.name, type(exc).__name__)


def save_report(run: dict, site: str, thresholds: dict, raw: Callable[[str, str], dict | None],
                folder: Path, keep_days: int) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / report_filename(run)
    content = build_workbook(run, site, thresholds, raw)
    # Re-exporting the same run must not replace a manual or edited workbook.
    if (path.is_symlink() or path.exists()) and not _managed(path):
        path = path.with_name(f"{path.stem}_{secrets.token_hex(6)}.xlsx")
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=folder, prefix=path.stem + "_", suffix=".tmp", delete=False) as f:
            tmp = Path(f.name)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(5):
            try:
                tmp.replace(path)
                break
            except PermissionError as exc:
                # Windows can briefly deny simultaneous destination replacement.
                # An open Excel file/real permission error still fails promptly.
                if getattr(exc, "winerror", None) not in (5, 32, 33) or attempt == 4:
                    raise
                time.sleep(0.05 * (2 ** attempt))
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
    try:
        _track_and_prune(path, content, keep_days)
    except OSError as exc:
        # A failed receipt never makes untracked workbooks eligible for cleanup.
        log.warning("엑셀 보관 기록 갱신 실패 %s (%s)", path.name, type(exc).__name__)
    return path
