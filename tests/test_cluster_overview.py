"""Screen / report agreement for incomplete and historical WLC observations."""

from copy import deepcopy
from html import escape
from io import BytesIO
from unittest import TestCase

from openpyxl import load_workbook

from nc.excel import build_workbook
from nc.report import render


def snapshot(in_active=1512, out_active=None):
    # The original aggregate may omit a failed group or reflect old behavior.
    summary = {"overall": "unknown", "total_active": 9999, "clusters": [], "cluster": []}
    devices = {}
    for i, (name, active) in enumerate((("IN", in_active), ("OUT", out_active), ("개발", 321))):
        key, ip = f"w{i}", f"192.0.2.{i + 1}"
        devices[key] = dict(id=key, name=key, host=ip, role="WLC", status="unknown", connected=True,
                            site="개발망" if i == 2 else "서초", cluster=name, metrics={}, checks=[])
        summary["clusters"].append(dict(name=name, members=1, standalone=i == 2, total_active=active))
        summary["cluster"].append(dict(id=key, name=key, ip=ip, cluster=name, active=active, standby=0,
                                       state="DISCONNECTED" if i == 0 else "", mm_status="Down" if i == 0 else "",
                                       role="", conn=""))
    return {"started": 1000, "id": 1, "summary": summary, "devices": devices}


class ClusterOverviewTests(TestCase):
    def reports(self, run):
        original = deepcopy(run)
        html = render(run, "합성 장비")
        book = load_workbook(BytesIO(build_workbook(run, "합성 장비", {}, lambda *_: None)))
        self.addCleanup(book.close)
        self.assertEqual(original, run)
        return html, book["요약"]

    def test_partial_total_is_qualified_and_member_states_are_distinct(self):
        html, sheet = self.reports(snapshot())
        label = "Active Client 1,512명 · 2개 클러스터 중 1개 수집 · OUT 확인 불가"
        self.assertIn(label, html)
        self.assertEqual(sheet["A3"].value, label)
        self.assertNotIn("9,999", html)
        self.assertNotIn("9,999", sheet["I1"].value)
        notes = {row[1]: row[8] for row in sheet.iter_rows(min_row=5, values_only=True)}
        self.assertIn("MM 보고 Down", notes["w0"])
        self.assertIn("클러스터 DISCONNECTED", notes["w0"])
        self.assertIn("MM 보고 확인 불가", notes["w1"])
        self.assertIn("클러스터 확인 불가", notes["w1"])
        self.assertIn("단독 운영", notes["w2"])
        self.assertIn("<td>Down</td><td>DISCONNECTED</td>", html)
        self.assertIn("<td>확인 불가</td><td>확인 불가</td>", html)

    def test_zero_missing_and_complete_coverage_match_in_both_exports(self):
        for left, right, expected in (
            (0, 0, "0명 · 2개 클러스터 모두 수집"),
            (0, None, "0명 · 2개 클러스터 중 1개 수집 · OUT 확인 불가"),
            (None, None, "확인 불가 · 2개 클러스터 중 0개 수집 · IN, OUT 확인 불가"),
            (1000, 555, "1,555명 · 2개 클러스터 모두 수집"),
        ):
            with self.subTest(left=left, right=right):
                html, sheet = self.reports(snapshot(left, right))
                label = "Active Client " + expected
                self.assertIn(label, html)
                self.assertEqual(sheet["A3"].value, label)

    def test_legacy_reported_zero_cannot_hide_members_in_either_export(self):
        run = snapshot(305, 20)
        run["summary"]["clusters"][0]["total_active"] = 0
        html, sheet = self.reports(run)
        for summary in (html, sheet["A3"].value):
            self.assertIn("Active Client 20명", summary)
            self.assertIn("IN 합계 불일치", summary)
            self.assertIn("장비 보고 0명", summary)
            self.assertIn("행 합계 305명", summary)
        # A report may cover peers outside the locally configured inventory.
        run["summary"]["clusters"][0]["total_active"] = 325
        html, sheet = self.reports(run)
        self.assertIn("Active Client 345명", html)
        self.assertNotIn("합계 불일치", sheet["A3"].value)

    def test_old_guessed_connection_is_not_shown_as_observed(self):
        run = snapshot()
        run["summary"]["cluster"][1].update(conn="Type-A", mm_coverage="unavailable")
        run["devices"]["w1"]["checks"] = [dict(key="cluster", label="클러스터 연결",
                                               level="ok", summary="CONNECTED · Type-A")]
        html, sheet = self.reports(run)
        self.assertNotIn("CONNECTED · Type-A", html)
        self.assertIn("연결 상태 기록 없음", html)
        notes = {row[1]: row[8] for row in sheet.iter_rows(min_row=5, values_only=True)}
        self.assertIn("연결 상태 기록 없음", notes["w1"])
        self.assertIn("MM 보고 확인 불가", notes["w1"])
        self.assertNotIn("MM 보고 MM 보고", notes["w1"])

    def test_legacy_member_missing_totals_and_standalone_are_not_estimated(self):
        from nc.cluster_overview import cluster_overview

        run = snapshot()
        run["summary"].pop("clusters")
        view = cluster_overview(run)
        self.assertEqual(view["eligible"], 2)
        self.assertEqual(view["missing"], ["IN", "OUT"])
        self.assertIsNone(view["total"])
        self.assertEqual(view["standalone"], ["개발"])
        run["summary"].pop("cluster")
        self.assertEqual(cluster_overview(run), view)
        run["devices"] = {"w2": run["devices"]["w2"]}
        html, sheet = self.reports(run)
        self.assertNotIn("Active Client", html)
        self.assertIsNone(sheet["A3"].value)
        run["devices"] = {}
        self.assertEqual(cluster_overview(run)["label"], "Active Client 확인 불가")

    def test_incomplete_member_output_cannot_be_a_complete_group_total(self):
        from nc.cluster_overview import cluster_overview

        run = snapshot(125, 10)
        run["summary"]["clusters"][0]["members"] = 2
        view = cluster_overview(run)
        self.assertEqual(view["totals"], {"IN": None, "OUT": 10})
        self.assertEqual(view["missing"], ["IN"])
        self.assertEqual(view["total"], 10)
        run["summary"]["clusters"][0]["members"] = 1
        run["summary"]["cluster"][0]["active"] = None
        self.assertEqual(cluster_overview(run), view)

    def test_reported_total_and_ambiguous_roles_in_both_exports(self):
        run = snapshot(5000, 219)
        group = run["summary"]["clusters"][0]
        group["distribution_gap"] = {"observed": 1, "expected": 2, "missing": ["198.51.100.99"],
                                     "unregistered": ["198.51.100.99"]}
        group["leaders"] = ["WLC-1", "198.51.100.99"]
        group.update(previous_source="WLC-1", membership_source="WLC-2")
        html, sheet = self.reports(run)
        for label in (html, sheet["A3"].value):
            self.assertIn("Active Client 5,219명 · 총인원 수집 2/2 · IN 분배 수집 1/2대", label)
            self.assertIn("198.51.100.99 미수집 (미등록 멤버)", label)
            self.assertIn("Leader 2대 보고 · 역할 확인 필요 · WLC-1, 198.51.100.99", label)
            self.assertIn("멤버 조회 장비 변경 · WLC-1 → WLC-2", label)

    def test_legacy_leader_conflict_uses_saved_member_rows_without_rewriting_status(self):
        run = snapshot(100, 50)
        rows = run["summary"]["cluster"]
        rows[0].update(role="Leader", active=50)
        rows.append({**rows[0], "id": "other", "name": "Other", "ip": "192.0.2.99"})
        run["summary"]["clusters"][0]["leader"] = "w0"
        html, sheet = self.reports(run)
        for label in (html, sheet["A3"].value):
            self.assertIn("Leader 2대 보고 · 역할 확인 필요 · w0, Other", label)

    def test_untrusted_group_label_is_literal_in_both_reports(self):
        run = snapshot()
        name = '=A1 & "<OUT>"'
        run["summary"]["clusters"][1]["name"] = name
        run["summary"]["cluster"][1]["cluster"] = run["devices"]["w1"]["cluster"] = name
        html, sheet = self.reports(run)
        self.assertIn(escape(name), html)
        self.assertNotIn(name, html)
        self.assertIn(name, sheet["A3"].value)
        self.assertEqual(sheet["A3"].data_type, "s")
