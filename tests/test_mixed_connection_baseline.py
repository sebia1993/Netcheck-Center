"""Synthetic transport/summary baseline for the device-account workflow."""
import unittest
from collections import Counter
from unittest.mock import patch

from nc.collector import CmdResult, ConnectFailure, collect_device
from nc.config import validate
from nc.credentials import Credential
from nc.evaluate import evaluate_run


class MockSession:
    def __init__(self, closed, device_id):
        self.closed = closed
        self.device_id = device_id

    def close(self):
        self.closed.append(self.device_id)


class MixedConnections(unittest.TestCase):
    def test_common_auth_rejections_and_timeout_are_distinct_without_changing_totals(self):
        roster = [
            {"id": f"fixture-{i}", "host": f"192.0.2.{i}",
             "role": "BB" if i <= 8 else "MM" if i <= 10 else "WLC",
             "cluster": "fixture" if i > 10 else ""}
            for i in range(1, 23)
        ]
        cfg = validate({"devices": roster})
        devices = cfg["devices"]
        by_host = {d["host"]: d["id"] for d in devices}
        failures = {"192.0.2.2": "auth", "192.0.2.20": "auth", "192.0.2.4": "timeout"}
        attempts = Counter()
        closes = []

        class MockDriver:
            def open(self, device, cred, ssh):
                attempts[device["host"]] += 1
                self_test.assertIs(cred, shared)
                state = failures.get(device["host"])
                if state:
                    raise ConnectFailure(state, "fixture " + state)
                return MockSession(closes, device["id"])

        self_test = self
        shared = Credential("fixture-user", "fixture-pass")
        with patch("nc.collector.time.sleep"):
            collected = {d["id"]: collect_device(MockDriver(), d, [], shared, cfg["ssh"])
                         for d in devices}
        wlc_hosts = [d["host"] for d in devices if d["role"] == "WLC"]
        members = ("IP Address         Connection-Type    Status\n"
                   "----------------  -----------------  --------------------\n"
                   + "\n".join(f"{host:<18} L2                 CONNECTED (Member)" for host in wlc_hosts))
        load = "\n".join(f"{host} 10 1" for host in wlc_hosts)
        clusters = {"fixture": {
            "membership": CmdResult("membership", "fixture", "fixture", members, True),
            "load": CmdResult("load", "fixture", "fixture", load, True),
        }}
        result, _ = evaluate_run(cfg, collected, clusters, {}, {}, now=1_800_000_000)
        self.assertEqual(result["summary"]["total_devices"], 22)
        self.assertEqual(result["summary"]["counts"], {"ok":19, "unknown":3, "warn":0, "crit":0})
        for host, expected in failures.items():
            checks = result["devices"][by_host[host]]["checks"]
            self.assertEqual([c["source"] for c in checks if c["key"] == "ssh"], [expected])
        self.assertEqual([attempts[h] for h, failure in failures.items() if failure == "auth"], [1, 1])
        self.assertCountEqual(closes, [d["id"] for d in devices if d["host"] not in failures])
