"""Regression coverage for disappeared objects and failed cluster observations."""
import unittest

from nc import aoss as A
from nc.collector import CmdResult, DeviceCollection
from nc.evaluate import eval_backbone, evaluate_run


def result(key, text, ok=True, optional=False):
    return CmdResult(key, key, f"show {key}", text, ok, "timeout" if not ok else "", optional=optional)


def backbone(key, text, base=None, platform="", ok=True):
    checks, metrics = [], {}
    dc = DeviceCollection("bb", True, results={key: result(key, text, ok)})
    nb = eval_backbone(dc, base or {}, checks, metrics, platform)
    return {c["key"]: c for c in checks}, nb, metrics


class MissingBackboneObjects(unittest.TestCase):
    def test_all_lag_rows_removed_is_critical(self):
        for platform, name, text in (("", "BAGG10", "AGG Interface Selected Unselected\n"),
                                     ("aos-s", "Trk1", "LACP Port Trunk Group Status\n")):
            with self.subTest(platform=platform):
                checks, nb, _ = backbone("lagg", text, {"lagg": {name: 2}}, platform)
                self.assertEqual(checks.get("lagg", {}).get("level"), "crit")
                self.assertIn(name, " ".join(checks["lagg"]["evidence"]))
                self.assertEqual(nb["lagg"], {name: 2})

    def test_vrrp_group_missing_from_partial_and_empty_table(self):
        base = {"vrrp": {"Vlan10/10": "Master", "Vlan20/20": "Backup"}}
        for text in ("Vlan10 10 Master 120", "Interface VRID State Running Pri\n"):
            with self.subTest(text=text):
                checks, nb, _ = backbone("vrrp", text, base)
                self.assertEqual(checks.get("vrrp", {}).get("level"), "crit")
                self.assertIn("Vlan20/20", " ".join(checks["vrrp"]["evidence"]))
                self.assertEqual(nb, base)

    def test_hardware_row_disappears_including_last_row(self):
        for key, basekey, text in (("power", "power_states", "Slot 1:\n1 Normal AC"),
                                   ("power", "power_states", "PowerID State Mode\n"),
                                   ("fan", "fan_states", "Slot 1:\nFan 1 State: Normal")):
            with self.subTest(key=key, text=text):
                checks, nb, _ = backbone(key, text, {basekey: {"1/1": "Normal", "1/2": "Normal"}})
                self.assertEqual(checks.get(key, {}).get("level"), "crit")
                self.assertIn("1/2", " ".join(checks[key]["evidence"]))
                self.assertEqual(nb[basekey]["1/2"], "Normal")

    def test_power_normal_to_off_or_notsupply_is_critical(self):
        for state in ("Off", "NotSupply", "Not Supply", "Absent"):
            with self.subTest(state=state):
                checks, _, _ = backbone("power", f"Slot 1:\n1 {state} AC", {"power_states": {"1/1": "Normal"}})
                self.assertEqual(checks["power"]["level"], "crit")

    def test_unrecognized_hardware_output_is_unknown_not_silent(self):
        for key in ("device", "power", "fan"):
            with self.subTest(key=key):
                checks, nb, _ = backbone(key, "New vendor output, cannot identify any hardware")
                self.assertEqual(checks.get(key, {}).get("level"), "unknown")
                self.assertEqual(nb, {})

    def test_wholly_unrecognized_output_with_baseline_is_unknown(self):
        cases = (("device", {"slots": ["1"]}),
                 ("power", {"power_states": {"1/1": "Normal"}}),
                 ("fan", {"fan_states": {"1/1": "Normal"}}),
                 ("lagg", {"lagg": {"BAGG10": 2}}),
                 ("ospf", {"ospf": ["192.0.2.1"]}),
                 ("vrrp", {"vrrp": {"Vlan10/10": "Master"}}))
        for key, base in cases:
            with self.subTest(key=key):
                checks, nb, _ = backbone(key, "Unsupported new output format", base)
                self.assertEqual(checks[key]["level"], "unknown")
                self.assertEqual(nb, base)

    def test_recognizable_empty_slot_table_reports_missing_slots(self):
        checks, nb, _ = backbone("device", "Slot Type State Subslot Soft Ver Patch Ver", {"slots": ["1", "2"]})
        self.assertEqual(checks["device"]["level"], "crit")
        self.assertEqual(nb, {"slots": ["1", "2"]})

    def test_recognizable_unused_protocol_table_is_non_alarming(self):
        for key, text in (("lagg", "AGG Interface Selected Unselected"),
                          ("ospf", "Router ID Address Pri Dead-Time State Interface"),
                          ("vrrp", "Interface VRID State Running Pri")):
            with self.subTest(key=key):
                checks, nb, _ = backbone(key, text)
                self.assertEqual(checks.get(key, {}).get("level"), "info")
                self.assertEqual(nb, {})

    def test_known_headers_with_unparseable_candidate_rows_are_unknown(self):
        cases = (
            ("lagg", "AGG Interface Selected Unselected\nBAGG10 Dynamic unknown unknown", {"lagg": {"BAGG10": 2}}, ""),
            ("ospf", "Router ID Address Pri Dead-Time State Interface\n192.0.2.2 192.0.2.3 1 39 UNRECOGNIZED Vlan100",
             {"ospf": ["192.0.2.2"]}, ""),
            ("vrrp", "Interface VRID State Running Pri\nVlan10 10 UNRECOGNIZED 120", {"vrrp": {"Vlan10/10": "Master"}}, ""),
            ("lagg", "LACP Port Trunk Group Status\nA1 Active Trk1", {"lagg": {"Trk1": 2}}, "aos-s"),
            ("ospf", "Router ID Pri IP Address NbIfState State\n192.0.2.2 1 192.0.2.3 DR UNRECOGNIZED 0 1",
             {"ospf": ["192.0.2.2"]}, "aos-s"),
            ("vrrp", "VRRP Virtual Router Statistics Information\nVLAN ID : 10\nVirtual Router ID : 1",
             {"vrrp": {"Vlan10/1": "Master"}}, "aos-s"),
        )
        for key, text, saved, platform in cases:
            for base in ({}, saved):
                with self.subTest(key=key, platform=platform, baseline=bool(base)):
                    checks, nb, _ = backbone(key, text, base, platform)
                    self.assertEqual(checks[key]["level"], "unknown")
                    self.assertEqual(nb, base)

    def test_unused_power_bay_stays_healthy(self):
        checks, _, _ = backbone("power", "Slot 1:\n1 Normal AC\n2 Off AC", {"power_states": {"1/1": "Normal", "1/2": "Off"}})
        self.assertEqual(checks["power"]["level"], "ok")

    def test_unrecognized_protocol_tables_are_unknown_without_baseline(self):
        for key in ("lagg", "ospf", "vrrp"):
            with self.subTest(key=key):
                checks, nb, _ = backbone(key, "New vendor output, cannot interpret rows")
                self.assertEqual(checks.get(key, {}).get("level"), "unknown")
                self.assertEqual(nb, {})

    def test_explicitly_unused_features_remain_non_alarming(self):
        for key, text in (("lagg", "No aggregation groups configured"),
                          ("ospf", "OSPF is not enabled"),
                          ("vrrp", "Total number of virtual routers : 0")):
            with self.subTest(key=key):
                checks, nb, _ = backbone(key, text)
                self.assertEqual(checks.get(key, {}).get("level"), "info")
                self.assertEqual(nb, {})

    def test_failed_commands_cannot_report_object_loss_or_change_baseline(self):
        cases = (("device", {"slots": ["1"]}),
                 ("power", {"power_states": {"1/1": "Normal"}}),
                 ("fan", {"fan_states": {"1/1": "Normal"}}),
                 ("lagg", {"lagg": {"BAGG10": 2}}),
                 ("ospf", {"ospf": ["192.0.2.1"]}),
                 ("vrrp", {"vrrp": {"Vlan10/10": "Master"}}))
        for key, base in cases:
            with self.subTest(key=key):
                checks, nb, _ = backbone(key, "", base, ok=False)
                self.assertEqual(checks[key]["level"], "unknown")
                self.assertEqual(nb, base)

    def test_missing_command_results_do_not_invent_checks(self):
        checks = []
        self.assertEqual(eval_backbone(DeviceCollection("bb", True), {}, checks, {}), {})
        self.assertEqual(checks, [])


class OspfAdjacencies(unittest.TestCase):
    BOTH = "Area: 0.0.0.0\n10.255.0.2 10.0.0.2 1 39 Full/DR Vlan100\n10.255.0.2 10.0.1.2 1 39 Full/DR Vlan101\n"
    ONE = "Area: 0.0.0.0\n10.255.0.2 10.0.0.2 1 39 Full/DR Vlan100\n"

    def test_parallel_adjacency_loss_is_critical_after_initial_baseline(self):
        first, base, _ = backbone("ospf", self.BOTH)
        self.assertEqual(first["ospf"]["level"], "ok")
        checks, nb, _ = backbone("ospf", self.ONE, base)
        self.assertEqual(checks["ospf"]["level"], "crit")
        self.assertIn("Vlan101", " ".join(checks["ospf"]["evidence"]))
        recovered, _, _ = backbone("ospf", self.BOTH, nb)
        self.assertEqual(recovered["ospf"]["level"], "ok")

    def test_legacy_router_only_baseline_migrates_without_alarm(self):
        legacy = {"ospf": ["10.255.0.2", "10.255.0.3"]}
        checks, migrated, _ = backbone("ospf", self.BOTH, legacy)
        self.assertEqual(checks["ospf"]["level"], "crit")  # Router .3 remains missing.
        self.assertIn("10.255.0.3", " ".join(checks["ospf"]["evidence"]))
        checks, migrated, _ = backbone("ospf", self.BOTH, {"ospf": ["10.255.0.2"]})
        self.assertEqual(checks["ospf"]["level"], "ok")
        checks, _, _ = backbone("ospf", self.ONE, migrated)
        self.assertEqual(checks["ospf"]["level"], "crit")

    def test_aoss_parallel_adjacency_loss_is_critical(self):
        both = "192.0.2.2 1 10.0.0.2 DR FULL 0 1\n192.0.2.2 1 10.0.1.2 DR FULL 0 1\n"
        _, base, _ = backbone("ospf", both, platform="aos-s")
        checks, _, _ = backbone("ospf", both.splitlines()[0], base, "aos-s")
        self.assertEqual(checks["ospf"]["level"], "crit")

    def test_aoss_power_off_is_not_discarded(self):
        for state in ("Off", "NotSupply", "Not Supply"):
            with self.subTest(state=state):
                text = f"1 JL085A CN1 {state} AC 120V/240V 0 250"
                self.assertEqual(len(A.parse_power(text)), 1)
                checks, _, _ = backbone("power", text, {"power_states": {"/1": "Normal"}}, "aos-s")
                self.assertEqual(checks["power"]["level"], "crit")


class ClusterObservations(unittest.TestCase):
    MEMBER = "IP Address       Connection-Type\n----------       ---------------\n192.0.2.11       Type-A\n"
    LOAD = "IP Address       Active Clients    Standby Clients\n192.0.2.11       100               110\nTotal: Active Clients 100\n"

    def evaluate(self, cluster, site="서초"):
        cfg = {"devices": [{"id": "w", "name": "WLC", "role": "WLC", "host": "192.0.2.11", "enabled": True,
                            "cluster": "IN", "site": site}],
               "schedule": {"interval_minutes": 60}, "thresholds": {"client_min_total": 50, "client_ratio_pct": 50}}
        run, nb = evaluate_run(cfg, {"w": DeviceCollection("w", True)}, cluster, {}, {}, now=100000)
        return run["devices"]["w"], nb

    def test_mandatory_cluster_command_failures_are_unknown(self):
        for key in ("membership", "load"):
            with self.subTest(key=key):
                cl = {"membership": result("membership", self.MEMBER), "load": result("load", self.LOAD), "source": "WLC"}
                cl[key] = result(key, "", ok=False)
                res, nb = self.evaluate({"IN": cl})
                checks = {c["key"]: c for c in res["checks"]}
                checkkey = "cluster" if key == "membership" else "clients"
                self.assertEqual(checks.get(checkkey, {}).get("level"), "unknown")
                self.assertEqual(res["status"], "unknown")
                self.assertEqual(checks[checkkey]["source"], "WLC")

    def test_cluster_parse_failure_and_missing_collection_are_unknown(self):
        for clusters in (None, {}, {"IN": {}},
                         {"IN": {"membership": result("membership", "unrecognized table"), "load": result("load", "new format")}}):
            with self.subTest(clusters=clusters):
                res, nb = self.evaluate(clusters)
                checks = {c["key"]: c for c in res["checks"]}
                self.assertEqual(checks.get("cluster", {}).get("level"), "unknown")
                self.assertEqual(checks.get("clients", {}).get("level"), "unknown")
                self.assertEqual(nb, {})

    def test_wlc_missing_from_nonempty_load_table_is_warning(self):
        res, _ = self.evaluate({"IN": {"membership": result("membership", self.MEMBER),
                                      "load": result("load", self.LOAD.replace("192.0.2.11", "192.0.2.12"))}})
        checks = {c["key"]: c for c in res["checks"]}
        self.assertEqual(checks.get("clients", {}).get("level"), "warn")

    def test_development_standalone_excludes_cluster_even_if_data_exists(self):
        for clusters in (None, {"IN": {"membership": result("membership", self.MEMBER), "load": result("load", self.LOAD)}}):
            with self.subTest(clusters=clusters):
                res, _ = self.evaluate(clusters, site="개발망")
                self.assertFalse({c["key"] for c in res["checks"]} & {"cluster", "clients", "mm_status"})
                self.assertEqual(res["status"], "ok")

    def test_healthy_cluster_stays_healthy(self):
        res, nb = self.evaluate({"IN": {"membership": result("membership", self.MEMBER), "load": result("load", self.LOAD)}})
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["metrics"]["active"], 100)
        self.assertEqual(nb["__cluster__"]["conn_type"], {"192.0.2.11": "Type-A"})


if __name__ == "__main__":
    unittest.main()
