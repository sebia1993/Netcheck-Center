"""An observed peer cannot confirm recovery of a missing slot, port, or server."""
import json
from unittest import TestCase
from unittest.mock import patch

from nc.collector import CmdResult, DeviceCollection
from nc.config import validate
from nc.engine import Engine
from nc.evaluate import evaluate_run


def cpu(second, first=7):
    text = ("Slot CPU        Last 5 sec        Last 1 min        Last 5 min\n"
            f"1    0          6%                {first}%                6%")
    if second is not None:
        text += f"\n2    0          12%               {second}%               9%"
    return text


def memory(second, first=20):
    values = [first] if second is None else [first, second]
    return "Slot Total Used Free FreeRatio\n" + "\n".join(
        f"{i} 100000 {v * 1000} {(100-v) * 1000} {100-v}%" for i, v in enumerate(values, 1))


def counter(key, second, first=0):
    values = [first] if second is None else [first, second]
    if key == "radius":
        return ("Server      Acc  Rej  Tmout\n------      ---  ---  -----\n"
                + "\n".join(f"rad-{name}       1    0    {value}" for name, value in zip(("a", "b"), values)))
    if key == "port":
        return "\n".join(f"GE0/0/{i}  {value}  0" for i, value in enumerate(values))
    return "\n".join(f"Ten-GigabitEthernet1/0/{i}\n   {value} CRC, 0 frame"
                     for i, value in enumerate(values, 1))


class Polls:
    def __init__(self, role):
        device = dict(id="d", role=role, name="Fixture", host="192.0.2.1")
        if role == "WLC":
            device["slot"] = "dev-in1"  # Standalone controller, no cluster observations required.
        else:
            device["platform"] = "comware"
        self.cfg = validate({"devices": [device]})
        self.baselines = {}
        self.previous = None
        self.ts = 1_792_642_500
        self.recoveries = []
        self.recovered_labels = []

    def observe(self, *, excluded=(), **outputs):
        self.ts += 3600
        dc = DeviceCollection("d", True,
                              results={k: CmdResult(k, k, "synthetic", text, True) for k, text in outputs.items()},
                              excluded={k: "이번 점검 미선택" for k in excluded})
        run, updates = evaluate_run(self.cfg, {"d": dc}, {}, self.baselines, {}, now=self.ts)
        self.baselines.update(updates)
        run["started"] = self.ts
        changes = Engine._check_changes(self.previous, run, self.ts)
        recovered = [event[3] for event in changes if event[2] == "recovered"]
        self.recoveries.append(len(recovered))
        self.recovered_labels.extend(recovered)
        # Only fields that survive a saved recording can carry the incident forward.
        self.previous = json.loads(json.dumps(run))
        device = run["devices"]["d"]
        return device, {c["key"]: c for c in device["checks"]}


class TargetObservations(TestCase):
    def test_separate_alarm_windows_and_ambiguous_old_snapshots(self):
        for key in ("crc", "port", "radius"):
            with self.subTest(key=key):
                p = Polls("BB" if key == "crc" else "WLC")
                p.observe(**{key: counter(key, 0)})
                start = p.ts
                p.observe(**{key: counter(key, 0, 40)})
                device, _ = p.observe(**{key: counter(key, 45, 40)})
                alarms = device["target_alarms"][key].values()
                self.assertEqual(sorted((a["last_ok"], a["since"]) for a in alarms),
                                 [(start, start+3600), (start+3600, start+7200)])
                p.previous["devices"]["d"].pop("target_alarms")
                device, _ = p.observe(**{key: counter(key, 45, 40)})
                for a in device["target_alarms"][key].values():
                    self.assertIsNone(a["last_ok"])
                    self.assertIsNone(a["since"])

    def test_reusing_an_id_at_another_ip_cannot_recover_the_old_slot(self):
        p = Polls("BB")
        p.observe(memory=memory(95))
        p.cfg["devices"][0]["host"] = "192.0.2.90"
        device, _ = p.observe(memory=memory(20))
        self.assertEqual(p.recoveries, [0, 0])
        self.assertFalse(device.get("target_alarms"))

    def test_acknowledging_one_column_preserves_the_unseen_counter(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from tests.test_vrrp_stability import make

        p = Polls("WLC")
        p.cfg["admin_clear"]["port"] = ""
        root = Path(self.enterContext(TemporaryDirectory()))
        engine, _ = make(root, lambda cfg: cfg.update(p.cfg))
        self.addCleanup(engine.store._db.close)
        self.addCleanup(engine.stop)
        for columns in ("5 9", "7 9", "3 10", "- 10"):
            p.observe(port="GE0/0/0 " + columns)
        engine.store.save_baselines(p.baselines)
        engine.store.save_run(p.ts, p.ts, "manual", p.previous, {}, None)
        reply = engine.admin_clear("d", "port")
        self.assertTrue(reply["ok"])
        self.assertFalse(reply["device_command"])
        p.baselines = engine.store.baselines()
        _, checks = p.observe(port="GE0/0/0 5 10")
        self.assertEqual(checks["port"]["level"], "warn")
        self.assertEqual(checks["port"]["items"][0]["delta"], 2)
        self.assertEqual(sum(p.recoveries), 0)

    def test_port_with_a_missing_counter_does_not_prove_recovery(self):
        polls = Polls("WLC")
        runs = [polls.observe(port=f"GE0/0/0 0 {n}") for n in (0, 21, "-", "-", 21, 0, 0)]
        self.assertEqual(polls.recoveries, [0, 0, 0, 0, 0, 1, 0])
        self.assertEqual([d["status"] for d, _ in runs],
                         ["ok", "warn", "unknown", "unknown", "warn", "ok", "ok"])
        self.assertIn("GE0/0/0 복구 미확인", runs[2][1]["port"]["summary"])
        self.assertEqual(runs[1][1]["port"]["since"], runs[4][1]["port"]["since"])

    def test_single_device_recheck_displays_pending_without_mutating_fleet_events(self):
        from tests.test_engine_execution_modes import EngineExecutionModeTests

        fixture = EngineExecutionModeTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        engine = fixture.engine
        engine.demo_quiet = True
        self.addCleanup(engine.stop)
        db = engine.store

        def collect(driver, device, *args, **kwargs):
            text = cpu(value if device["id"] == "a" else 5)
            return DeviceCollection(device["id"], True, results={
                "cpu": CmdResult("cpu", "CPU", "synthetic", text, True)})

        self.enterContext(patch("nc.engine.collect_device", side_effect=collect))
        value = 95
        fleet, _ = fixture.run_count("manual")
        initial_events = db.list_events()
        for value, state in [(None, "unknown"), (12, "ok")]:
            with patch.object(engine, "_arm_watchdog") as watchdog:
                self.assertTrue(engine.start_device_recheck("a", authorized=lambda: True))
                self.assertTrue(watchdog.call_args.args[1].wait(10))
            record, = db.list_runs(1)
            self.assertEqual(record["trigger"], "device-recheck")
            partial = db.get_run(record["id"])
            self.assertEqual(partial["summary"]["overall"], state)
            if value is None:
                self.assertIn("복구 미확인", partial["devices"]["a"]["checks"][0]["summary"])
            self.assertEqual(db.latest_fleet_run_id(), fleet)
            self.assertEqual(db.list_events(), initial_events)
        recovered, _ = fixture.run_count("manual")
        fixture.run_count("manual")
        self.assertEqual([e["run_id"] for e in db.list_events() if e["kind"] == "recovered"], [recovered])

    def test_memory_alarm_requires_the_same_slot_after_a_gap(self):
        p = Polls("BB")
        runs = [p.observe(memory=memory(n)) for n in (90, None, 91, 35, 35)]
        self.assertEqual(p.recoveries, [0, 0, 0, 1, 0])
        self.assertEqual([d["status"] for d, _ in runs], ["crit", "unknown", "crit", "ok", "ok"])
        self.assertEqual(runs[1][0]["missing_mem_slots"], ["2"])
        self.assertIn("슬롯 2 복구 미확인", runs[1][1]["memory"]["summary"])
        self.assertEqual(runs[0][1]["memory"]["since"], runs[2][1]["memory"]["since"])
        self.assertIn("슬롯 2", p.recovered_labels[0])

    def test_aggregate_does_not_identify_slot_one(self):
        p = Polls("BB")
        p.observe(memory=memory(10, first=85))
        d, checks = p.observe(memory="Total 1000 Used 200")
        self.assertEqual(d["status"], "unknown")
        self.assertIn("슬롯 1 복구 미확인", checks["memory"]["summary"])
        self.assertEqual(p.recoveries, [0, 0])
        single = Polls("BB")
        single.observe(memory="Total 1000 Used 900")
        single.observe(memory="Total 1000 Used 200")
        self.assertEqual(single.recoveries, [0, 1])

    def test_missing_memory_does_not_hide_another_critical_slot(self):
        p = Polls("BB")
        p.observe(memory=memory(65))
        p.observe(excluded=["memory"])
        d, checks = p.observe(memory=memory(None, first=70))
        self.assertEqual(d["status"], "crit")
        self.assertIn("슬롯 2 복구 미확인", checks["memory"]["summary"])
        self.assertFalse(any(p.recoveries))
        p.observe(memory=memory(10, first=20))
        self.assertEqual(p.recoveries[-1], 2)

    def test_cpu_recovery_requires_the_same_slot_after_a_gap(self):
        polls = Polls("BB")
        runs = [polls.observe(cpu=cpu(value)) for value in (95, None, 94, 15, 15)]
        self.assertEqual(polls.recoveries, [0, 0, 0, 1, 0])
        self.assertEqual([d["status"] for d, _ in runs], ["crit", "unknown", "crit", "ok", "ok"])
        device, checks = runs[1]
        self.assertEqual(device["metrics"]["cpu"], 7)
        self.assertEqual(checks["cpu"]["level"], "unknown")
        self.assertIn("복구 미확인", checks["cpu"]["summary"])
        self.assertRegex(checks["cpu"]["summary"], r"슬롯\s*2\b|2/0")
        self.assertEqual(runs[0][1]["cpu"]["since"], runs[2][1]["cpu"]["since"])
        self.assertEqual(polls.previous["summary"]["overall"], "ok")

    def test_missing_alert_target_stays_unresolved_until_observed_normal(self):
        for key, target in (("crc", "Ten-GigabitEthernet1/0/2"), ("port", "GE0/0/1"), ("radius", "rad-b")):
            with self.subTest(key=key):
                polls = Polls("BB" if key == "crc" else "WLC")
                runs = [polls.observe(**{key: counter(key, n)}) for n in (0, 42, None, None, 0, 0)]
                self.assertEqual(polls.recoveries, [0, 0, 0, 0, 1, 0])
                self.assertEqual([d["status"] for d, _ in runs], ["ok", "warn", "unknown", "unknown", "ok", "ok"])
                for device, checks in runs[2:4]:
                    self.assertEqual(checks[key]["level"], "unknown")
                    self.assertIn("복구 미확인", checks[key]["summary"])
                    self.assertIn(target, checks[key]["summary"])
                    self.assertEqual(device["issues"], 0)

    def test_missing_server_does_not_mask_a_second_warning_or_its_recovery(self):
        polls = Polls("WLC")
        polls.observe(radius=counter("radius", 42))
        device, checks = polls.observe(radius=counter("radius", None, first=50))
        self.assertEqual((device["status"], checks["radius"]["level"]), ("warn", "warn"))
        self.assertEqual([row["target"] for row in checks["radius"]["items"]], ["rad-a"])
        self.assertIn("rad-b", checks["radius"]["summary"])
        self.assertIn("복구 미확인", checks["radius"]["summary"])
        # Normalising A alone still cannot establish B's recovery.
        device, checks = polls.observe(radius=counter("radius", None))
        self.assertEqual((device["status"], checks["radius"]["level"]), ("unknown", "unknown"))
        self.assertIn("rad-b", checks["radius"]["summary"])
        polls.observe(radius=counter("radius", 0))
        polls.observe(radius=counter("radius", 0))
        self.assertEqual(polls.recoveries, [0, 0, 1, 1, 0])
        self.assertIn("rad-a", polls.recovered_labels[0])
        self.assertNotIn("rad-b", polls.recovered_labels[0])
        self.assertIn("rad-b", polls.recovered_labels[1])

    def test_missing_cpu_slot_leaves_unrelated_crc_warning_visible(self):
        polls = Polls("BB")
        polls.observe(cpu=cpu(95), crc=counter("crc", 0))
        device, checks = polls.observe(cpu=cpu(None), crc=counter("crc", 44))
        self.assertEqual((checks["cpu"]["level"], checks["crc"]["level"]), ("unknown", "warn"))
        self.assertEqual((device["status"], device["issues"]), ("warn", 1))
        self.assertEqual(polls.previous["summary"]["counts"]["warn"], 1)
        self.assertEqual(polls.recoveries, [0, 0])

    def test_explicit_exclusion_keeps_only_history_and_resumes_the_same_target(self):
        polls = Polls("BB")
        polls.observe(crc=counter("crc", 42))
        device, checks = polls.observe(excluded=("crc",))
        self.assertEqual((device["status"], checks["crc"]["level"]), ("ok", "excluded"))
        self.assertIn("crc", device["excluded_history"])
        self.assertFalse(device.get("unobserved_issues"))
        device, checks = polls.observe(crc=counter("crc", None))
        self.assertEqual((device["status"], checks["crc"]["level"]), ("unknown", "unknown"))
        self.assertIn("Ten-GigabitEthernet1/0/2", checks["crc"]["summary"])
        polls.observe(crc=counter("crc", 0))
        polls.observe(crc=counter("crc", 0))
        self.assertEqual(polls.recoveries, [0, 0, 0, 1, 0])


class CounterColumns(TestCase):
    def test_observed_zero_is_a_new_per_column_reference(self):
        p = Polls("WLC")
        runs = [p.observe(port=f"Port     Link Up  Link Down\nGE0/0/0  {n}        {n}")[1]["port"]
                for n in (5, 0, 4, 5, 6)]
        self.assertEqual([r["table"]["rows"][0][-1] for r in runs], [0, 0, 8, 10, 12])
        self.assertEqual(p.recoveries, [0]*5)
        detail = runs[3]["items"][0]["detail"]
        for label in ("Up +5", "Down +5", "직전 전체 점검 대비 +2회"):
            self.assertIn(label, detail)
        self.assertEqual(p.baselines["d"]["port_ack"]["GE0/0/0"], [0, 0])

    def test_decrease_without_zero_is_not_recovery_or_an_exact_delta(self):
        p = Polls("WLC")
        runs = [p.observe(port="GE0/0/0  " + row) for row in
                ("5 9", "7 9", "3 9", "3 9", "5 10", "0 -", "1 10")]
        self.assertEqual([d["status"] for d, _ in runs], ["ok","warn","unknown","unknown","warn","unknown","warn"])
        self.assertIn("감소", runs[2][1]["port"]["summary"])
        self.assertIn("복구 미확인", runs[3][1]["port"]["summary"])
        self.assertEqual(runs[4][1]["port"]["table"]["rows"][0][-1], "최소 +3")
        self.assertEqual(p.baselines["d"]["port_ack"]["GE0/0/0"], [0, 9])
        self.assertEqual(runs[-1][1]["port"]["items"][0]["delta"], 2)
        self.assertFalse(any(p.recoveries))

    def test_headerless_single_value_cannot_close_or_start_a_two_column_incident(self):
        polls = Polls("WLC")
        runs = [polls.observe(port="GE0/0/0  " + row) for row in
                ("5 9", "         9  25 days", "5 9", "6 9", "5", "6 9", "5 9")]
        self.assertEqual([d["status"] for d, _ in runs],
                         ["ok", "unknown", "ok", "warn", "unknown", "warn", "unknown"])
        for device, checks in (runs[1], runs[4]):
            self.assertEqual(device["metrics"]["port_events"]["GE0/0/0"], [None, None])
            self.assertFalse(checks["port"]["items"])
        self.assertEqual(runs[3][1]["port"]["since"], runs[5][1]["port"]["since"])
        self.assertEqual(polls.recoveries, [0]*7)
        self.assertIn("복구 미확인", runs[-1][1]["port"]["summary"])
        self.assertEqual(polls.baselines["d"]["port_ack"]["GE0/0/0"], [5, 9])

    def test_aligned_header_preserves_blank_cells_and_valid_increases(self):
        polls = Polls("WLC")
        header = "Port     Link Up  Link Down  Last Change\nGE0/0/0  "
        runs = [polls.observe(port=header + row) for row in
                ("5        9          1 day", "         9          1 day", "6                   1 day",
                 "                    1 day", "", "         10         1 day", "5        9")]
        for i, expected in enumerate(([5, 9], [None, 9], [6, None], [None, None], [None, None], [None, 10], [5, 9])):
            self.assertEqual(runs[i][0]["metrics"]["port_events"]["GE0/0/0"], expected)
        self.assertEqual([d["status"] for d, _ in runs],
                         ["ok", "unknown", "warn", "unknown", "unknown", "warn", "unknown"])
        self.assertEqual(polls.recoveries, [0]*7)
        self.assertIn("복구 미확인", runs[-1][1]["port"]["summary"])
        self.assertEqual(polls.baselines["d"]["port_ack"]["GE0/0/0"], [5, 9])

    def test_single_counter_device_still_detects_increases(self):
        polls = Polls("WLC")
        runs = [polls.observe(port=f"GE0/0/0  {n}  25 days") for n in (9, 10, 9)]
        self.assertEqual([d["status"] for d, _ in runs], ["ok", "warn", "unknown"])
        self.assertEqual(runs[1][1]["port"]["items"][0]["delta"], 1)
        self.assertEqual(polls.recoveries, [0, 0, 0])
        self.assertIn("복구 미확인", runs[-1][1]["port"]["summary"])
        self.assertEqual(polls.baselines["d"]["port_ack"]["GE0/0/0"], [9])
        polls.observe(port="GE0/0/0  0  25 days")
        self.assertEqual(polls.recoveries[-1], 1)

    def test_missing_up_does_not_shift_down_or_offer_clear(self):
        polls = Polls("WLC")
        header = "Port     Link Up  Link Down  Last Change\nGE0/0/0  "
        runs = [polls.observe(port=header + row) for row in
                ("5 9", "- 9", "5 9", "- 10", "- 9", "5 9")]
        self.assertEqual([d["status"] for d, _ in runs], ["ok", "unknown", "ok", "warn", "unknown", "unknown"])
        self.assertEqual(polls.recoveries, [0]*6)
        self.assertIn("복구 미확인", runs[-1][1]["port"]["summary"])
        device, checks = runs[1]
        self.assertEqual(device["metrics"]["port_events"]["GE0/0/0"], [None, 9])
        self.assertEqual(device["admin_coverage"]["port"], "unparsed")
        self.assertFalse(checks["port"]["items"])
        self.assertIn("Link Up", checks["port"]["summary"])
        self.assertEqual(runs[3][1]["port"]["items"][0]["delta"], 1)
        self.assertEqual(polls.baselines["d"]["port_ack"]["GE0/0/0"], [5, 9])

    def test_first_observation_per_column_and_reset(self):
        polls = Polls("WLC")
        for row in ("- 1,002", "7 1,002", "7 1,002"):
            _, checks = polls.observe(port="GE0/0/0 " + row)
            self.assertFalse(checks["port"]["items"])
        baseline = polls.baselines["d"]
        self.assertEqual(baseline["port_ack"]["GE0/0/0"], [7, 1002])
        Engine._reset_admin_category(baseline, {"port_events": {"GE0/0/0": [0]}}, "port")
        self.assertEqual(baseline["port_ack"]["GE0/0/0"], [0, 0])

    def test_crc_grouping_and_invalid_tokens(self):
        polls = Polls("BB")
        runs = [polls.observe(crc=counter("crc", n)) for n in ("998", "1,005", "1,00", "-1", "1.2", "0")]
        self.assertEqual([d["status"] for d, _ in runs], ["warn", "warn", "unknown", "unknown", "unknown", "ok"])
        self.assertEqual(polls.recoveries, [0, 0, 0, 0, 0, 1])
        self.assertEqual(runs[1][1]["crc"]["items"][0]["value"], 1005)
        self.assertIn("직전 전체 점검 대비 +7개", runs[1][1]["crc"]["items"][0]["detail"])
        self.assertIn("기준 대비 +1,005개", runs[1][1]["crc"]["items"][0]["detail"])
        self.assertEqual(runs[2][0]["admin_coverage"]["crc"], "unparsed")
