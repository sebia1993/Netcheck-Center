import io
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from openpyxl import load_workbook

from nc.collector import CmdResult, DeviceCollection
from nc.config import DEFAULTS
from nc.evaluate import evaluate_run
from nc.excel import build_workbook
from nc.report import render
from nc.store import Store


class HistoricalReport(unittest.TestCase):
    def test_physical_memory_does_not_fill_missing_subslot_readings(self):
        from tests.test_target_observations import Polls, cpu, memory
        p = Polls("BB")
        raw = cpu(7, first=8).replace("2    0", "1    1")
        p.observe(cpu=raw, memory=memory(95).replace("\n1 ", "\n1/0 ").replace("\n2 ", "\n1/1 "))
        p.observe(cpu=raw, memory=memory(None))
        wb = load_workbook(io.BytesIO(build_workbook(dict(p.previous, id=1), "테스트", {}, lambda *_: None)))
        self.addCleanup(wb.close)
        detail = wb["백본 CPU·메모리"]
        self.assertEqual([detail[c].value for c in ("C5","J5","C6","J6","K6","C7","J7","K7")],
                         ["1", "80%", "1/0", None, "확인 불가", "1/1", None, "확인 불가"])

    def test_two_cpus_share_slot_memory_without_overwriting_the_alarm(self):
        from tests.test_target_observations import Polls, cpu, memory
        header, hot, cool = cpu(7, first=95).replace("2    0", "1    1").splitlines()
        for rows in [(hot, cool), (cool, hot)]:
            p = Polls("BB")
            p.observe(cpu="\n".join((header, *rows)), memory=memory(None))
            for missing in (False, True):
                if missing:
                    p.observe(cpu="\n".join((header, hot)), memory=memory(None))
                data = build_workbook(dict(p.previous, id=1), "테스트", {}, lambda *_: None)
                wb = load_workbook(io.BytesIO(data))
                self.addCleanup(wb.close)
                form, detail = wb["점검 결과"], wb["백본 CPU·메모리"]
                self.assertEqual(wb["요약"]["D5"].value, "장애")
                self.assertEqual([form[c].value for c in ("H4","J4","N4","H5","J5","N5")],
                                 ["1/0", "95%", 20, "1/1", "-" if missing else "7%", 20])
                self.assertEqual([detail[c].value for c in ("C5","E5","K5","C6","E6","K6")],
                                 ["1/0", "95%", "장애", "1/1", None if missing else "7%",
                                  "확인 불가" if missing else "정상"])
                self.assertIsNone(detail["C7"].value)

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Store(Path(folder.name) / "history.db")
        self.addCleanup(self.store._db.close)
        cfg = deepcopy(DEFAULTS)
        cfg["site_name"] = "서초센터"
        cfg["devices"] = [dict(id="bb", role="BB", name="BB", host="192.0.2.1", enabled=True)]
        cfg["thresholds"].update(cpu_warn=50, cpu_crit=70)
        sample = Path(__file__).with_name("fixtures") / "comware_cpu_summary.txt"
        text = sample.read_text(encoding="utf-8").replace("11%", "85%")
        results = {"cpu": CmdResult("cpu", "CPU", "show cpu summary", text, True)}
        memory = sample.with_name("comware_mem_summary.txt").read_text(encoding="utf-8")
        results["memory"] = CmdResult("memory", "Memory", "show memory summary", memory, True)
        collection = {"bb": DeviceCollection("bb", True, results=results)}
        evaluation, _ = evaluate_run(cfg, collection, {}, {}, {}, now=1000)
        run_id = self.store.save_run(1000, 1001, "manual", evaluation, collection, {})
        self.run = self.store.get_run(run_id)
        self.new_thresholds = dict(cfg["thresholds"], cpu_warn=90, cpu_crit=95)

    def report(self):
        data = build_workbook(self.run, "테스트", self.new_thresholds, lambda *_: None)
        return load_workbook(io.BytesIO(data))

    def test_report_titles_use_only_the_inspection_snapshot(self):
        self.assertEqual(self.run["summary"]["site_name"], "서초센터")
        for expected in ("서초센터", "당시 사업장명 미기록"):
            with self.subTest(title=expected):
                html = render(self.run, "부산센터")
                self.assertIn("<title>" + expected, html)
                self.assertIn("<h1>" + expected, html)
                self.assertNotIn("부산센터", html)
                wb = self.report()
                self.addCleanup(wb.close)
                for cell in ("A1", "A2"):
                    self.assertTrue(wb["요약"][cell].value.startswith(expected))
            self.run["summary"].pop("site_name", None)

    def test_reexport_uses_thresholds_from_the_stored_run(self):
        wb = self.report()
        self.assertEqual(wb["요약"]["D5"].value, "장애")
        self.assertEqual(wb["백본 CPU·메모리"]["K5"].value, "정상")
        self.assertEqual(wb["백본 CPU·메모리"]["K6"].value, "장애")
        self.assertIn("70%", wb["요약"]["A7"].value)

    def test_legacy_report_identifies_device_level_judgement(self):
        self.run["summary"].pop("thresholds", None)
        wb = self.report()
        self.assertIn("당시 임계값", wb["요약"]["A7"].value)
        self.assertNotIn("95%", wb["요약"]["A7"].value)
        self.assertEqual(wb["백본 CPU·메모리"]["K6"].value, "장비 기준 · 장애")

    def test_legacy_backbone_with_no_slots_uses_the_saved_resource_checks(self):
        self.run["summary"].pop("thresholds", None)
        device = self.run["devices"]["bb"]
        device["metrics"] = {}
        for check in device["checks"]:
            if check["key"] in ("cpu", "memory"):
                check["level"] = "unknown"
        device["status"] = "crit"  # A separate port alarm determines the device status.
        wb = self.report()
        self.assertEqual(wb["백본 CPU·메모리"]["K5"].value, "장비 기준 · 확인 불가")

    def test_summary_identifies_an_alarm_that_could_not_be_rechecked(self):
        device = self.run["devices"]["bb"]
        device["checks"] = [dict(key="crc", label="링크 CRC", level="info", summary="명령 실패")]
        device["unobserved_issues"] = {"crc": dict(label="링크 CRC", level="warn")}
        device["status"] = "unknown"
        wb = self.report()
        note = wb["요약"]["I5"].value
        self.assertIn("링크 CRC", note)
        self.assertIn("현재 확인 불가", note)
        self.assertIn("링크 CRC · 마지막 측정 주의 · 현재 확인 불가", render(self.run, "테스트"))

    def test_missing_uptime_note_is_historical_not_a_new_alarm(self):
        device = self.run["devices"]["bb"]
        self.run["summary"].update(overall="unknown", counts={"unknown":1})
        device.update(status="unknown", issues=0, metrics={}, checks=[
            dict(key="uptime", label="가동시간", level="unknown", summary="시각 역행 · 복구 미확인")
        ], unobserved_issues={"uptime":dict(label="가동시간", level="warn")})
        before = deepcopy(self.run)
        html = render(self.run, "테스트")
        wb = self.report()
        self.addCleanup(wb.close)
        note = "가동시간 · 마지막 측정 주의 · 현재 확인 불가"
        self.assertEqual(html.split("항목별 결과")[-1].count(note), 1)
        self.assertIn("시각 역행 · 복구 미확인", html)
        self.assertIn("<b>0</b>주의", html)
        self.assertEqual(wb["요약"]["I5"].value.count(note), 1)
        self.assertEqual(wb["요약"]["H5"].value, 0)
        self.assertEqual(self.run, before)

    def test_report_skips_resolved_excluded_and_already_shown_alarms(self):
        device = self.run["devices"]["bb"]
        for level, extra in [("ok", {}), ("excluded", {"not_applicable":True}),
                             ("warn", {}), ("crit", {}), ("unknown", {"recovery_pending":["1"]})]:
            with self.subTest(level=level):
                device.update(checks=[dict(key="uptime", label="가동시간", level=level, summary="측정 결과", **extra)],
                              unobserved_issues={"uptime":dict(label="가동시간", level="warn")})
                wb = self.report()
                self.addCleanup(wb.close)
                self.assertNotIn("마지막 측정 주의", render(self.run, "테스트"))
                self.assertNotIn("마지막 측정 주의", wb["요약"]["I5"].value)

    def test_html_escapes_missing_items_and_excel_keeps_four_notes(self):
        device = self.run["devices"]["bb"]
        device.update(checks=[], unobserved_issues={
            f"old{i}":dict(label=f"<기록{i}>", level="crit") for i in range(5)
        })
        html = render(self.run, "테스트")
        self.assertNotIn("<기록0>", html)
        self.assertIn("&lt;기록0&gt;", html)
        self.assertEqual(html.count("마지막 측정 장애"), 5)
        wb = self.report()
        self.addCleanup(wb.close)
        self.assertEqual(wb["요약"]["I5"].value.count("마지막 측정 장애"), 4)

    def test_excluded_checks_do_not_count_as_normal_in_either_report(self):
        device = self.run["devices"]["bb"]
        device.update(status="ok", issues=0, checks=[
            *[dict(key=f"sample{i}", label=f"항목 {i}", level="ok", summary="정상") for i in range(10)],
            dict(key="log", label="로그", level="info", summary="최근 로그 4건"),
            dict(key="ospf", label="OSPF", level="excluded", summary="이번 점검 미선택"),
            dict(key="crc", label="CRC", level="excluded", summary="미사용 설정"),
        ])
        self.run["summary"].update(overall="ok", counts={"ok": 1})
        wb = self.report()
        self.addCleanup(wb.close)
        expected = "정상 10 · 참고 1 · 제외 2"
        self.assertEqual(wb["요약"]["I5"].value, expected)
        self.assertEqual(wb["점검 항목"]["D15"].value, "참고")
        self.assertEqual(wb["점검 항목"]["D16"].value, "점검 제외")
        html = render(self.run, "테스트")
        self.assertIn(expected, html.split("항목별 결과")[0])
        self.assertIn(">참고</td>", html)
        self.assertIn("이번 점검 미선택", html)

    def test_excluded_resources_and_alarms_remain_distinct(self):
        device = self.run["devices"]["bb"]
        device.update(metrics={}, checks=[
            dict(key="cpu", label="CPU", level="excluded", summary="미사용"),
            dict(key="memory", label="메모리", level="excluded", summary="미사용"),
            dict(key="interface", label="포트", level="crit", summary="포트 다운"),
        ])
        wb = self.report()
        self.addCleanup(wb.close)
        self.assertIn("포트 다운", wb["요약"]["I5"].value)
        self.assertIn("제외 2", wb["요약"]["I5"].value)
        self.assertIn("점검 제외", wb["백본 CPU·메모리"]["K5"].value)

    def test_excluded_checks_have_readable_labels(self):
        cfg = deepcopy(DEFAULTS)
        cfg["devices"] = [dict(id="bb", role="BB", name="BB", host="192.0.2.1", enabled=True, platform="comware")]
        dc = DeviceCollection("bb", True, excluded={"ospf": "미선택", "crc": "미사용", "ifnet": "미확인"})
        evaluation, _ = evaluate_run(cfg, {"bb": dc}, {}, {}, {}, now=1000)
        labels = {ch["key"]: ch["label"] for ch in evaluation["devices"]["bb"]["checks"] if ch.get("excluded")}
        self.assertEqual(labels, {"ospf": "OSPF", "crc": "CRC", "ifnet": "IFNET 변동"})
