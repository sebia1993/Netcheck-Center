"""WLC membership, connection evidence and recovery across consecutive runs."""
from unittest import TestCase

from nc.collector import CmdResult, DeviceCollection
from nc.config import validate
from nc.engine import Engine
from nc.evaluate import evaluate_run


class WlcObservation(TestCase):
    def setUp(self):
        self.cfg = validate({"devices": [
            dict(id="w", name="WLC-A", role="WLC", host="192.0.2.11", site="서초", cluster="IN")
        ]})
        self.previous = None
        self.baselines = {}
        self.ts = 1792642500

    def observe(self, state, conn="Type-A"):
        """None omits the STATUS column, while an empty string leaves its cell blank."""
        header = "IP Address       Connection-Type"
        rule = "----------       ---------------"
        row = "192.0.2.11       " + conn
        if state is not None:
            row = row.ljust(len(header) + 2) + state
            header += "  STATUS"
            rule += "  ------"

        def result(key, output):
            return CmdResult(key, key, "show lc-cluster " + key, output, True)

        group = {
            "membership": result("membership", f"{header}\n{rule}\n{row}\n"),
            "load": result("load", "IP Address       Active Clients    Standby Clients\n"
                                   "192.0.2.11       100               110\nTotal: Active Clients 100\n"),
            "source": "WLC-A",
        }
        run, updates = evaluate_run(self.cfg, {"w": DeviceCollection("w", True)},
                                    {"IN": group}, self.baselines, {}, now=self.ts)
        self.baselines.update(updates)
        run["started"] = self.ts
        events = Engine._check_changes(self.previous, run, self.ts)
        self.previous = run
        self.ts += 3600
        device = run["devices"]["w"]
        summary = run["summary"]
        self.assertEqual(summary["overall"], device["status"])
        self.assertEqual(summary["cluster"][0]["status"], device["status"])
        self.assertEqual(summary["counts"][device["status"]], 1)
        self.assertEqual(summary["clusters"][0]["connected"], int(state == "CONNECTED"))
        return device, [event for event in events if event[2] == "recovered"]

    def test_recovery_only_once_when_connection_is_observed(self):
        runs = [self.observe(state) for state in ("DISCONNECTED", None, None, "CONNECTED", "CONNECTED")]
        self.assertEqual([len(events) for _, events in runs], [0, 0, 0, 1, 0])
        self.assertEqual([device["status"] for device, _ in runs], ["crit", "unknown", "unknown", "ok", "ok"])

    def test_legacy_membership_does_not_imply_connected(self):
        device, _ = self.observe(None)
        self.assertEqual(device["status"], "ok")
        check = next(c for c in device["checks"] if c["key"] == "cluster")
        self.assertNotIn("CONNECTED", check["summary"])
        self.assertIn("미제공", check["summary"])
        _, events = self.observe("CONNECTED")
        self.assertFalse(events)

    def test_disconnected_after_missing_status_continues_same_incident(self):
        first, _ = self.observe("DISCONNECTED")
        self.observe(None)
        self.observe("")
        again, events = self.observe("DISCONNECTED")
        self.assertEqual(again["status"], "crit")
        self.assertFalse(events)
        start = [next(c["since"] for c in device["checks"] if c["key"] == "cluster")
                 for device in (first, again)]
        self.assertEqual(start[0], start[1])

    def test_blank_status_in_modern_table_is_unknown(self):
        device, _ = self.observe("")
        self.assertEqual(device["status"], "unknown")

    def test_legacy_connection_type_change_still_warns(self):
        self.observe(None)
        device, events = self.observe(None, "Type-B")
        self.assertEqual(device["status"], "warn")
        self.assertFalse(events)
        warnings = [c["summary"] for c in device["checks"] if c["level"] == "warn"]
        self.assertTrue(any("Type-A" in text and "Type-B" in text for text in warnings), warnings)


class DistributionObservation(TestCase):
    def test_partial_distribution_never_closes_or_restarts_an_incident(self):
        devices = [dict(id=f"w{i}", name=f"WLC-{i}", role="WLC", host=f"192.0.2.1{i}", cluster="IN")
                   for i in (1, 2, 3)]
        cfg = validate({"devices": devices})
        data = {d["id"]: DeviceCollection(d["id"], True) for d in devices}
        previous = None
        timeline, changes = [], []
        for i, values in enumerate(((5, 100, 100), (5,), (5, 100), (5, 100, 100), (72, 100, 100))):
            output = "\n".join(f"192.0.2.1{j}  {n}  20" for j, n in enumerate(values, 1))
            if i == 2:
                output += "\nTotal: Active Clients 205"
            group = {"load": CmdResult("load", "분배", "load", output, True)}
            ts = 1792642500 + i * 3600
            run, _ = evaluate_run(cfg, data, {"IN": group}, {}, {}, now=ts)
            run["started"] = ts
            events = Engine._check_changes(previous, run, ts)
            changes.extend(e[2] for e in events if e[0] == "w1" and "Client 분배" in e[3])
            device = run["devices"]["w1"]
            timeline.append(next(c for c in device["checks"] if c["key"] == "clients"))
            if i in (1, 2):
                self.assertEqual(device["metrics"]["active"], 5)
                # A controller-reported total is real, even without a usable peer median.
                self.assertEqual(run["summary"]["total_active"], None if i == 1 else 205)
                self.assertIn(f"비교 대상 {i-1}/2", timeline[-1]["summary"])
                self.assertIn("복구 미확인", timeline[-1]["summary"])
            previous = run
        self.assertEqual([c["level"] for c in timeline], ["warn", "unknown", "unknown", "warn", "ok"])
        self.assertEqual(timeline[0]["since"], timeline[3]["since"])
        self.assertEqual(changes, ["new", "recovered"])

    def test_impossible_total_cannot_recover_or_restart_a_distribution_warning(self):
        from nc.cluster_overview import cluster_overview

        devices = [dict(id=f"w{i}", name=f"WLC-{i}", role="WLC", host=f"192.0.2.1{i}", cluster="IN")
                   for i in range(1, 5)]
        cfg = validate({"devices": devices})
        data = {d["id"]: DeviceCollection(d["id"], True) for d in devices}
        previous = None
        timeline, changes = [], []
        for i, reported in enumerate((305, 0, 304, 305, 0)):
            values = (5, 100, 100, 100) if i < 4 else (0, 0, 0, 0)
            output = "\n".join(f"192.0.2.1{j}  {n}  30" for j, n in enumerate(values, 1))
            output += f"\nTotal: Active Clients {reported}"
            group = {"load": CmdResult("load", "분배", "load", output, True)}
            ts = 1792642500 + i * 3600
            run, _ = evaluate_run(cfg, data, {"IN": group}, {}, {}, now=ts)
            run["started"] = ts
            events = Engine._check_changes(previous, run, ts)
            changes.extend(e[2] for e in events if e[0] == "w1" and "Client 분배" in e[3])
            device = run["devices"]["w1"]
            timeline.append(next(c for c in device["checks"] if c["key"] == "clients"))
            view = cluster_overview(run)
            if i in (1, 2):
                self.assertEqual(device["metrics"]["active"], 5)
                self.assertIsNone(run["summary"]["total_active"])
                self.assertIsNone(view["total"])
                self.assertIn("합계 불일치", view["label"])
                self.assertIn(f"장비 보고 {reported}명", view["label"])
                self.assertIn("행 합계 305명", view["label"])
                self.assertIn("복구 미확인", timeline[-1]["summary"])
            else:
                self.assertEqual(view["total"], reported)
            previous = run
        self.assertEqual([c["level"] for c in timeline], ["warn", "unknown", "unknown", "warn", "ok"])
        self.assertEqual(timeline[0]["since"], timeline[3]["since"])
        self.assertEqual(changes, ["new", "recovered"])
