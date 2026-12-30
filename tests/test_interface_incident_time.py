"""Only scoped, directional log entries may timestamp an interface transition."""
import time
import unittest
from unittest.mock import patch

from nc import parsers as P
from nc.collector import CmdResult, DeviceCollection
from tests import test_vrrp_partial_history


class InterfaceIncidentTime(unittest.TestCase):
    def setUp(self):
        self.case = test_vrrp_partial_history.VrrpPartialHistory()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.start = self.case.start

    def log(self, offset, state, port="1/0/2"):
        local = time.localtime(self.start + offset)
        month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[local.tm_mon - 1]
        stamp = month + time.strftime(" %d %H:%M:%S:000 %Y", local)
        return (f"%{stamp} BB IFNET/3/PHY_UPDOWN: Physical state on the interface "
                f"Ten-GigabitEthernet{port} changed to {state}.")

    def observe(self, step, state, *logs, second=None):
        data = DeviceCollection("bb", connected=True)
        ports = f"XGE1/0/2 {state} 10G(a) F(a) T 1 TO-WLC"
        if second:
            ports += f"\nXGE1/0/3 {second} 10G(a) F(a) T 1 OTHER"
        for key, output in (("interface", ports), ("log", "\n".join(logs))):
            data.results[key] = CmdResult(key, key, key, output, True)
        with patch("nc.engine.collect_device", return_value=data):
            rid = self.case.engine.run_blocking(now=self.start + step * 60)
        self.assertIsNotNone(rid, self.case.engine.last_error)
        checks = self.case.db.get_run(rid)["devices"]["bb"]["checks"]
        return next(c for c in checks if c["key"] == "interface")

    def test_stale_logs_cannot_timestamp_new_failure_or_recovery(self):
        stale = (self.log(-3600, "up"), self.log(-3800, "down"))
        self.observe(0, "UP", *stale)
        failure = self.observe(1, "DOWN", *stale)
        self.observe(2, "UP", *stale)
        self.assertEqual((failure["last_ok"], failure["since"]), (self.start, self.start + 60))
        self.assertFalse(any(x.get("ts") for x in failure.get("logs", [])))
        self.assertEqual([(e["kind"], e["occ_ts"]) for e in self.case.db.list_events()],
                         [("recovered", None), ("new", None)])

    def test_wrong_direction_port_and_window_are_not_evidence(self):
        self.observe(0, "UP")
        self.observe(1, "DOWN", self.log(61, "down"), self.log(50, "up"),
                     self.log(33, "down", "1/0/21"), self.log(0, "down"))
        self.observe(2, "UP", self.log(121, "up"), self.log(106, "down"),
                     self.log(78, "up", "1/0/22"), self.log(59, "up"))
        self.assertEqual([e["occ_ts"] for e in self.case.db.list_events()], [None, None])

    def test_confirmed_times_survive_repeated_down_and_reopen(self):
        self.observe(0, "UP")
        self.observe(1, "DOWN", self.log(40, "down"), self.log(36, "up"))
        self.case.restart()
        repeated = self.observe(2, "DOWN", self.log(90, "down"), self.log(40, "down"))
        self.assertEqual([x["ts"] for x in repeated["logs"] if x.get("ts")], [self.start + 40])
        self.observe(3, "UP", self.log(162, "up"))
        self.assertEqual([e["occ_ts"] for e in self.case.db.list_events()],
                         [self.start + 162, self.start + 40])

    def test_new_port_cannot_inherit_previous_ports_incident_window(self):
        self.observe(0, "UP", second="UP")
        self.observe(1, "DOWN", self.log(40, "down"), second="UP")
        another = self.observe(2, "UP", self.log(90, "down", "1/0/3"),
                               self.log(30, "down", "1/0/3"), second="DOWN")
        self.assertEqual(another["since"], self.start + 120)
        self.assertNotIn(self.start + 30, [entry.get("ts") for entry in another.get("logs", [])])

    def test_aoss_direction_and_single_target_required(self):
        entry = {"time": "10/23/26 11:02:41", "text": "ports: port 3 is now off-line"}
        end = P.log_time_ts(entry["time"])
        evidence = ["3: DOWN"]
        self.assertEqual(P.interface_event_time(evidence, entry, end - 60, end), end)
        self.assertIsNone(P.interface_event_time(evidence, entry, None, end))
        self.assertIsNone(P.interface_event_time(evidence + ["4: DOWN"], entry, end - 60, end))
        entry["text"] = "ports: port 3 is now on-line"
        self.assertIsNone(P.interface_event_time(evidence, entry, end - 60, end))
        self.assertEqual(P.interface_event_time(evidence, entry, end - 60, end, recovered=True), end)
