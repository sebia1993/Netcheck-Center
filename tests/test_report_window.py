"""새 명령 파서, 엑셀 보고서, 완료 알림 문구, 프로그램 창 종료 판단."""
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from openpyxl import load_workbook

from nc import parsers as P
from nc.appwindow import WindowWatch
from nc.config import ConfigStore
from nc.credentials import Credential, CredentialStore
from nc.demo import DEMO_CONFIG, DemoWorld
from nc.engine import Engine
from nc.excel import build_workbook, save_report
from nc.notify import build_script, completion_message
from nc.store import Store

FX = Path(__file__).parent / "fixtures"
r = lambda f: (FX / f).read_text(encoding="utf-8")


class NewCommandParsers(unittest.TestCase):
    def test_cpu_summary(self):
        p = P.parse_cpu_comware(r("comware_cpu_summary.txt"))
        self.assertEqual([(s["5s"], s["1m"], s["5m"]) for s in p["slots"]], [(6, 7, 6), (12, 11, 9)])
        self.assertEqual((p["5s"], p["1m"], p["5m"]), (12, 11, 9))

    def test_memory_summary_free(self):
        p = P.parse_mem_comware(r("comware_mem_summary.txt"))
        self.assertEqual([(s["slot"], s["free_kb"], s["free_ratio"]) for s in p["slots"]],
                         [("1", 6514828, 81.2), ("2", 2514828, 31.4)])
        self.assertEqual(p["used_pct"], 68.6)

    def test_controller_user_system_used(self):
        c = P.parse_cpu_aruba(r("aos8_show_cpu.txt"))
        self.assertEqual((c["user"], c["system"], c["idle"]), (7.2, 9.1, 83.7))
        m = P.parse_mem_aruba(r("aos8_memory.txt"))
        self.assertEqual((m["used_kb"], m["used_pct"]), (1872100, 47.4))

    def test_logbuffer(self):
        logs = P.parse_logbuffer(r("comware_logbuffer_reverse.txt"))
        self.assertEqual(len(logs), 4)
        self.assertEqual(logs[1]["severity"], 3)
        self.assertIn("Ten-GigabitEthernet1/0/2", logs[1]["message"])


class ExcelReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        (d / "c.json").write_text(json.dumps(DEMO_CONFIG))
        cr = CredentialStore(persistent=False)
        for p in ("backbone", "aruba"):
            cr.set(p, Credential("d", "d"), False)
        store = Store(d / "db")
        cls.addClassCleanup(store.close)
        cls.engine = Engine(ConfigStore(d / "c.json"), store, cr, DemoWorld(speed=0), demo=True)
        cls.addClassCleanup(cls.engine.stop)
        cls.engine.reports_dir = d / "보고서"
        from nc.demo import INCIDENT_AT
        for _ in range(INCIDENT_AT + 1):  # 백본 3호기 장애 시나리오 회차까지
            cls.engine.run_blocking("auto")
        cls.run_ = cls.engine.store.get_run()
        cls.dir = d

    def wb(self):
        e, run = self.engine, self.run_
        data = build_workbook(run, "데모", e.cfg.get()["thresholds"], lambda dev, cmd: e.store.get_raw(run["id"], dev, cmd))
        return load_workbook(io.BytesIO(data))

    def test_sheets_and_values(self):
        wb = self.wb()
        self.assertEqual(wb.sheetnames, ["점검 결과", "요약", "백본 CPU·메모리", "MM CPU·메모리", "WLC CPU·메모리", "WLC RADIUS", "백본 로그", "백본 VRRP", "점검 항목", "원본 출력"])
        bb = wb["백본 CPU·메모리"]
        head = [c.value for c in bb[4]]
        self.assertEqual(head[:10], ["장비", "IP", "슬롯", "Last 5 sec", "Last 1 min", "Last 5 min",
                                     "Memory Total (KB)", "Used (KB)", "Free (KB)", "FreeRatio"])
        rows = [list(r) for r in bb.iter_rows(min_row=5, max_row=12, values_only=True)]
        self.assertEqual([x[0] for x in rows], [f"백본 {i}호기" for i in (1, 1, 2, 2, 3, 3, 4, 4)])  # 백본 4대 × 슬롯 2
        cpu = self.run_["devices"]["bb3"]["metrics"]["cpu_detail"]["slots"][0]
        bb3 = next(x for x in rows if x[0] == "백본 3호기")
        self.assertEqual(bb3[4], f"{cpu['1m']:g}%")                           # 값 자체에 %
        self.assertTrue(str(bb.cell(row=5, column=5).value).endswith("%"))
        self.assertEqual(bb.cell(row=5, column=5).alignment.horizontal, "left")
        self.assertEqual(bb.cell(row=5, column=7).number_format, "General")         # KB는 숫자 그대로
        mm = wb["MM CPU·메모리"]
        self.assertEqual({r[1] for r in mm.iter_rows(min_row=5, values_only=True) if r[1]}, {"MM-01", "MM-02"})
        ct = wb["WLC CPU·메모리"]
        self.assertFalse(any((r[1] or "").startswith("MM") for r in ct.iter_rows(min_row=5, values_only=True)))
        self.assertEqual([c.value for c in ct[4]][3:7], ["모델", "CPU user", "CPU system", "CPU idle"])
        w = self.run_["devices"]["wlc1"]["metrics"]
        row = next(r for r in ct.iter_rows(min_row=5, values_only=True) if r[1] == "WLC-IN-01")
        self.assertEqual((row[0], row[3]), ("WLC IN", "Aruba7240XM"))
        self.assertEqual(row[4], f"{w['cpu_detail']['user']:g}%")
        self.assertAlmostEqual(row[8], w["mem_detail"]["used_kb"])
        out = next(r for r in ct.iter_rows(min_row=5, values_only=True) if r[1] == "WLC-OUT-01")
        self.assertEqual((out[0], out[3]), ("WLC OUT", "Aruba7210"))
        logs = list(wb["백본 로그"].iter_rows(min_row=5, values_only=True))
        self.assertTrue(any(x[2] == "오류" and "Ten-GigabitEthernet1/0/2" in (x[4] or "") for x in logs))
        summary = {r[1]: r[3] for r in wb["요약"].iter_rows(min_row=5, values_only=True) if r[1]}
        self.assertEqual(summary["백본 3호기"], "장애")
        self.assertEqual(len([n for n in summary if n.startswith("WLC-")]), 8)

    def test_form_sheet(self):
        """점검 결과: 사내 점검표 양식(무선 백본스위치 / 모빌리티 마스터 / 무선 컨트롤러)"""
        ws = self.wb()["점검 결과"]
        vals = [[c.value for c in r] for r in ws.iter_rows()]
        flat = [v for r in vals for v in r if v is not None]
        for t in ("무선 백본스위치", "모빌리티 마스터", "무선 컨트롤러", "관리 접속 결과", "특이사항", "SSH", "접속 성공"):
            self.assertIn(t, flat)
        self.assertNotIn("Ping 체크 점검", flat)
        self.assertNotIn("MM (SSH)", flat)
        head = next(r for r in vals if r[0] == "NO" and r[7] == "Slot")
        self.assertEqual(head[:14], ["NO", "사업장", "장비명", "IP", "접속 방식", "성공/대상", "접속 결과", "Slot", "5 sec (%)",
                                     "1 min (%)", "5 min (%)", "Total", "Free", "사용률(%)"])
        r = vals.index(head) + 1
        self.assertEqual(vals[r][2], "백본 1호기")
        self.assertTrue(str(vals[r][8]).endswith("%"))
        free = self.run_["devices"]["bb1"]["metrics"]["mem_detail"]["slots"][0]
        self.assertEqual(vals[r][12], free["free_kb"])
        self.assertEqual(vals[r][13], round(100 - free["free_ratio"]))
        wlc = next(x for x in vals if x[2] == "WLC-IN-01")
        cpu = self.run_["devices"]["wlc1"]["metrics"]["cpu_detail"]
        self.assertAlmostEqual(wlc[9], round(cpu["user"] + cpu["system"], 1))
        self.assertIn("4/4", flat)
        self.assertIn("2/2", flat)

    def test_two_clusters_separate(self):
        s = self.run_["summary"]
        self.assertEqual([(c["name"], c["members"], c["model"]) for c in s["clusters"]],
                         [("IN", 4, "Aruba7240XM"), ("OUT", 4, "Aruba7210"), ("개발 IN", 2, "Aruba7240XM"), ("개발 OUT", 2, "Aruba7220")])
        self.assertEqual(s["total_active"], sum(c["total_active"] for c in s["clusters"] if c["total_active"] is not None))
        out = [d for d in self.run_["devices"].values() if d.get("cluster") == "OUT"]
        # OUT은 OUT끼리만 비교: 수용량이 작아도 'Client 낮음' 주의가 나오지 않음
        self.assertFalse(any(c["key"] == "clients" and c["level"] == "warn" for d in out for c in d["checks"]))
        self.assertTrue(all(any(c["key"] == "cluster" and c["level"] == "ok" for c in d["checks"]) for d in out))

    def test_auto_saved_after_each_check(self):
        files = list((self.dir / "보고서").glob("무선망점검_*.xlsx"))
        self.assertTrue(files, "점검 후 엑셀이 자동 저장되지 않았습니다")
        load_workbook(files[0])

    def test_completion_message(self):
        title, lines = completion_message(self.run_)
        self.assertEqual(title, "점검 완료: 장애 발생")
        self.assertIn("장애 1", lines[0])
        self.assertIn("백본 3호기", lines[1])
        script = build_script(title, lines + ["it's <ok> & done"])
        self.assertIn("ToastNotificationManager", script)
        self.assertNotIn("<ok>", script)


class WindowWatchLogic(unittest.TestCase):
    def test_bye_then_exit(self):
        closed = []
        w = WindowWatch(None, lambda: closed.append(1))
        w.heartbeat()
        w.last_seen -= 10  # 마지막 신호 뒤에 창을 닫음
        w.bye()
        w.bye_at -= 5
        self.assertTrue(w._closed())

    def test_refresh_is_not_close(self):
        w = WindowWatch(None, lambda: None)
        w.heartbeat()
        w.bye()
        w.bye_at -= 5
        w.heartbeat()  # 새로고침: 바로 다시 신호
        self.assertFalse(w._closed())

    def test_browser_process_exit(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()
        w = WindowWatch(p, lambda: None)
        w.heartbeat()
        self.assertFalse(w._closed())
        w.last_seen -= 31
        self.assertTrue(w._closed())

    def test_minimized_window_keeps_running(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
        try:
            w = WindowWatch(p, lambda: None)
            w.heartbeat()
            w.last_seen -= 600  # 최소화로 신호가 늦어도 창(프로세스)이 살아 있으면 유지
            self.assertFalse(w._closed())
        finally:
            p.kill()
            p.wait(timeout=5)

    def test_minimize_restore_bye_with_window_still_there(self):
        """최소화·복원 중 Edge가 화면을 멈추거나 종료 신호를 보내도, Windows에 창이 있으면 끄지 않음."""
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
        try:
            w = WindowWatch(p, lambda: None, window_probe=lambda: True)
            w.heartbeat()
            w.bye()
            w.bye_at -= 10
            w.last_seen -= 20
            self.assertFalse(w._closed())
            self.assertIsNone(w.bye_at)
        finally:
            p.kill()
            p.wait(timeout=5)

    def test_edge_handoff_window_alive(self):
        """우리가 띄운 Edge 프로세스가 끝났어도(다른 Edge 프로세스로 넘어감) 창이 있으면 유지, 창이 없으면 종료."""
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()
        state = {"win": True}
        w = WindowWatch(p, lambda: None, window_probe=lambda: state["win"])
        w.heartbeat()
        w.last_seen -= 600
        self.assertFalse(w._closed())
        state["win"] = False
        self.assertTrue(w._closed())


if __name__ == "__main__":
    unittest.main()
