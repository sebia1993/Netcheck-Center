"""Device history is anchored to a saved inspection, independent of the wall clock."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from nc.secure import Cipher
from nc.server import App
from nc.store import Store


def reading(cpu=0, mem=40, excluded=()):
    return dict(status="ok", metrics=dict(cpu=cpu, mem=mem),
                checks=[dict(key=key, level="excluded") for key in excluded])


class SelectedTrends(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Store(Path(folder.name) / "results.db", Cipher(b"1" * 32, False))
        self.addCleanup(self.store._db.close)
        self.app = App(SimpleNamespace(store=self.store), Path("."))

    def save(self, hour, **devices):
        result = dict(summary=dict(overall="ok"), devices=devices)
        return self.store.save_run(hour * 3600, hour * 3600 + 10,
                                   "manual" if len(devices) > 1 else "device-recheck",
                                   result, {}, None)

    def query(self, run, **options):
        code, data = self.app.handle_get("/api/trends", dict(run=str(run), **options))
        self.assertEqual(code, 200)
        return data

    def test_historical_bounds_and_missing_measurements(self):
        self.save(1, a=reading())
        week = self.save(3010 - 168, a=reading())
        day = self.save(3010 - 24, a=reading())
        self.save(3008, b=reading())
        measured = self.save(3009, a=reading(34))
        self.save(3011, a=reading())  # clock skew before selected inspection
        selected = self.save(3010, a=reading(None), b=reading())
        self.save(3010, a=reading(26))  # later ID at the same timestamp
        detail = self.query(selected, hours="24", device="a")
        self.assertEqual(list(detail), ["a"])
        self.assertEqual([p["run"] for p in detail["a"]], [day, measured, selected])
        self.assertEqual([p["cpu"] for p in detail["a"]], [0, 34, None])
        self.assertNotIn("excluded", detail["a"][-1])
        self.assertEqual(self.query(selected, hours="168")["a"][0]["run"], week)
        self.assertEqual(self.query(selected, hours="999999")["a"][0]["run"], week)

    def test_only_missing_metrics_with_recorded_exclusions_are_tagged(self):
        self.save(1, a=reading(0, None, ["cpu", "memory"]))
        selected = self.save(2, a=reading(None, None, ["cpu", "memory"]))
        before, now = self.query(selected, device="a")["a"]
        self.assertEqual(before["excluded"], ["mem"])
        self.assertEqual(now["excluded"], ["cpu", "mem"])
        self.assertEqual(before["cpu"], 0)

    def test_recent_limits_per_device_without_reading_result_payloads(self):
        first = self.save(1, a=reading(), b=reading(), removed=reading())
        for i in range(2, 30):
            self.save(i * 100, a=reading())
        self.save(4000, a=reading(), b=reading())
        selected = self.save(3000, a=reading(None), b=reading())
        self.save(3000, a=reading(26), b=reading())
        with patch.object(self.store, "_dt", side_effect=AssertionError):
            history = self.query(selected, last="9999")
        self.assertEqual(set(history), {"a", "b"})
        self.assertEqual(len(history["a"]), 24)
        self.assertEqual([p["run"] for p in history["b"]], [first, selected])
        self.assertIsNone(history["a"][-1]["cpu"])
        self.assertEqual(len(self.query(selected, last="2")["a"]), 2)

    def test_invalid_history_never_falls_back_to_latest(self):
        self.save(1, a=reading())
        code, _ = self.app.handle_get("/api/trends", {"run": "99", "last": "24"})
        self.assertEqual(code, 404)
        for query in (dict(run="0"), dict(run=str(2**63)), dict(run="1", last="-1"),
                      dict(run="1", hours="nan"), dict(last="24")):
            with self.subTest(query=query), self.assertRaises(ValueError):
                self.app.handle_get("/api/trends", query)

    def test_history_identity_returns_only_the_requested_saved_name_and_host(self):
        old = self.save(1, a=dict(reading(), name="전 장비", host="192.0.2.11", secret="no"))
        new = self.save(2, a=reading())
        self.assertEqual(self.query(old, device="a", identity="1"), {"name":"전 장비", "host":"192.0.2.11"})
        self.assertEqual(self.query(new, device="a", identity="1"), {})
        code, _ = self.app.handle_get("/api/trends", {"run":str(old), "device":"absent", "identity":"1"})
        self.assertEqual(code, 404)

    def test_missing_memory_slot_is_partial_on_charts_and_reports(self):
        from io import BytesIO
        from openpyxl import load_workbook
        from nc.report import render
        from nc.excel import build_workbook
        from tests.test_target_observations import Polls, memory
        p = Polls("BB")
        for i, n in enumerate([90, None, 91, 35, None, None], 1):
            d, _ = p.observe(memory=memory(n, first=0))
            selected = self.save(i, a=d)
            if i == 2:
                run = dict(p.previous, id=selected)
                self.assertIn("일부 수집", render(run, "test"))
                wb = load_workbook(BytesIO(build_workbook(run, "test", {}, lambda *_: None)))
                self.addCleanup(wb.close)
                self.assertEqual(wb["요약"]["F5"].value, "일부 수집")
                self.assertEqual(wb["백본 CPU·메모리"]["C6"].value, "2")
        self.assertEqual(d["status"], "ok")
        for points in (self.store.trends_all(0), self.query(selected, last="24"), self.query(selected, device="a")):
            self.assertEqual([r["mem"] for r in points["a"]], [90, None, 91, 35, None, None])
            self.assertEqual([r.get("mem_partial") for r in points["a"]], [None, 0, None, None, 0, 0])

    def test_aggregate_memory_cannot_stand_in_for_missing_slot_one_in_excel(self):
        from io import BytesIO
        from openpyxl import load_workbook
        from nc.excel import build_workbook
        from tests.test_target_observations import Polls, cpu, memory

        def report(polls):
            data = build_workbook(dict(polls.previous, id=1), "test", {}, lambda *_: None)
            wb = load_workbook(BytesIO(data))
            self.addCleanup(wb.close)
            return wb

        single = Polls("BB")
        single.observe(memory="Total 1000 Used 200")
        aggregate = report(single)
        self.assertEqual(aggregate["요약"]["F5"].value, "20%")
        self.assertEqual(aggregate["점검 결과"]["N4"].value, 20)
        self.assertEqual(aggregate["백본 CPU·메모리"]["H5"].value, 200)

        for outputs in (dict(cpu=cpu(20)), {}):
            with self.subTest(cpu=bool(outputs)):
                p = Polls("BB")
                p.observe(memory=memory(15, first=85), **outputs)
                measured = report(p)
                self.assertEqual(measured["점검 결과"]["N4"].value, 85)
                self.assertEqual(measured["백본 CPU·메모리"]["K5"].value, "장애")

                p.observe(memory="Total 1000 Used 200", **outputs)
                wb = report(p)
                self.assertEqual(wb["요약"]["F5"].value, "일부 수집")
                form, detail = wb["점검 결과"], wb["백본 CPU·메모리"]
                for slot in (1, 2):
                    self.assertEqual(form[f"H{slot+3}"].value, str(slot))
                    self.assertEqual([form[f"{col}{slot+3}"].value for col in "LMN"], ["-"] * 3)
                    self.assertEqual(detail[f"C{slot+4}"].value, str(slot))
                    self.assertEqual([detail[f"{col}{slot+4}"].value for col in "GHIJ"], [None] * 4)
                    self.assertEqual(detail[f"K{slot+4}"].value, "확인 불가")
                self.assertEqual(detail["E5"].value, "7%" if outputs else None)

    def test_partial_cpu_is_a_gap_in_recent_and_detailed_trends_but_retains_zero(self):
        self.save(1, a=reading(95))
        incomplete = reading(0)
        incomplete.update(status="unknown", checks=[dict(key="cpu", level="unknown", recovery_pending=["2/0"])])
        selected = self.save(2, a=incomplete)
        with patch.object(self.store, "_dt", side_effect=AssertionError):
            recent = self.query(selected, last="24")
        detailed = self.query(selected, device="a")
        self.assertEqual(recent, detailed)
        self.assertEqual([p["cpu"] for p in recent["a"]], [95, None])
        self.assertEqual(recent["a"][-1]["cpu_partial"], 0)
        self.assertEqual(recent["a"][-1]["mem"], 40)
        self.assertEqual(self.store.get_run(selected)["devices"]["a"]["metrics"]["cpu"], 0)
        with self.store._db:
            self.store._db.execute("UPDATE device_results SET cpu_partial=NULL WHERE run_id=?", (selected,))
        self.assertEqual(self.query(selected, last="24"), recent)

    def test_partial_maximum_is_not_a_complete_measurement_in_reports(self):
        from io import BytesIO
        from openpyxl import load_workbook
        from nc.report import render
        from nc.excel import build_workbook
        from tests.test_target_observations import Polls, cpu
        polls = Polls("BB")
        polls.observe(cpu=cpu(95))
        polls.observe(cpu=cpu(None))
        run = dict(polls.previous, id=1)
        self.assertIn("일부 수집", render(run, "test"))
        wb = load_workbook(BytesIO(build_workbook(run, "test", {}, lambda *_:None)))
        self.addCleanup(wb.close)
        self.assertEqual(wb["요약"]["E5"].value, "일부 수집")
        self.assertEqual(wb["백본 CPU·메모리"]["E5"].value, "7%")

    def test_missing_healthy_slot_breaks_chart_without_inventing_an_alarm(self):
        from tests.test_target_observations import Polls, cpu
        polls = Polls("BB")
        for hour, value in enumerate((49, None, None, 48), 1):
            device, _ = polls.observe(cpu=cpu(value))
            self.assertEqual(device["status"], "ok")
            selected = self.save(hour, a=device)
        points = self.query(selected, last="24")["a"]
        self.assertEqual([p["cpu"] for p in points], [49, None, None, 48])
        self.assertEqual([p.get("cpu_partial") for p in points], [None, 7, 7, None])
