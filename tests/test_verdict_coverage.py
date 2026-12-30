import unittest

from nc.admin_overview import verdict_overview
from nc.notify import completion_message


class VerdictTests(unittest.TestCase):
    def setUp(self):
        self.device = dict(name="BB-1", status="ok", checks=[], admin_coverage={"ifnet": "unparsed"})
        self.run = dict(summary=dict(overall="ok", counts={"ok": 1}), devices={"bb": self.device})

    def test_one_normal_device_with_missing_ifnet(self):
        verdict = verdict_overview(self.run)
        self.assertEqual(verdict["title"], "장비 1대 정상")
        notice = "포트 변동(IFNET) 확인 불가 1대"
        self.assertEqual(verdict["notices"], [dict(label=notice, ids=["bb"])])
        title, lines = completion_message(self.run)
        self.assertIn(verdict["title"], title)
        self.assertIn("장비 확인 불가 0", lines[0])
        self.assertEqual(lines[1], notice)

    def test_missing_mm_and_legacy_connection_are_distinct(self):
        self.run["summary"]["cluster"] = [dict(id="wlc", state_unreported=True)]
        self.run["devices"] = {"wlc": dict(name="WLC", status="ok", checks=[
            dict(key="mm_status", level="unknown", unassessed=True),
            dict(key="cluster", level="info", unassessed=True)])}
        title, lines = completion_message(self.run)
        self.assertIn("장비 1대 정상", title)
        self.assertIn("MM 보고 확인 불가 1대", lines[1])
        self.assertIn("WLC 연결 상태 미제공 1대", lines[1])

    def test_alarm_still_wins(self):
        self.run["summary"].update(overall="crit", counts={"crit": 1})
        self.device.update(status="crit", checks=[dict(key="cpu", label="CPU", level="crit", summary="95%")])
        title, lines = completion_message(self.run)
        self.assertIn("장애 발생", title)
        self.assertIn("IFNET", lines[0])
        self.assertIn("95%", lines[1])

    def test_excluded_is_not_a_failure(self):
        self.device.update(checks=[dict(key="ifnet", level="excluded")], admin_coverage={"ifnet": "excluded"})
        self.assertFalse(verdict_overview(self.run)["notices"])
        title, lines = completion_message(self.run)
        self.assertIn("점검한 항목 정상", title)
        self.assertEqual(lines[1], "점검 제외 1개")
