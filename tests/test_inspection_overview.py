"""Display projections use only the selected run, including pre-coverage recordings."""
import copy
import unittest
from unittest.mock import Mock

from nc.server import App


class RunOverview(unittest.TestCase):
    def overview(self, devices):
        run = {"id": 7, "devices": devices, "summary": {}}
        original = copy.deepcopy(run)
        app = Mock()
        app.engine.store.get_run.return_value = run
        code, body = App.handle_get(app, "/api/run", {"id": "7", "overview": "1"})
        self.assertEqual(code, 200)
        self.assertEqual(run, original)
        self.assertEqual(App.handle_get(app, "/api/run", {"id": "7"}), (200, original))
        return body["admin_overview"]

    def test_legacy_sparse_and_excluded_items_are_not_successes(self):
        actual = self.overview({
            "empty": {"role": "BB", "platform": "aos-s", "connected": True},
            "lost": {"role": "WLC", "connected": False},
            "skip": {"role": "WLC", "checks": [{"key": key, "level": "excluded"}
                                               for key in ("port", "radius")]},
            "mm": {"role": "MM", "connected": False},
            "complete": {"role": "BB", "platform": "aos-s", "connected": True,
                         "metrics": {"crc": {"1": 0}}},
        })
        self.assertEqual(actual["complete"], 1)
        self.assertEqual(actual["not_applicable"], 1)
        self.assertEqual(actual["excluded"], 1)
        self.assertEqual(actual["gaps"], {"empty": {"crc": "unknown"},
                                          "lost": {"port": "unreachable", "radius": "unreachable"}})

    def test_legacy_partial_results_keep_failures_despite_other_alerts(self):
        overview = self.overview({
            "bb": {"role": "BB", "platform": "comware", "connected": True,
                   "commands": [{"cmd_id": "crc", "ok": False}],
                   "metrics": {"ifnet": {"failed": True, "pending_ports": 1}}},
            "wlc": {"role": "WLC", "connected": True,
                    "metrics": {"port_events": {}, "radius": {"a": {"level": "warn"}, "b": {"level": "unknown"}}}},
            "new": {"role": "WLC", "admin_coverage": {"port": "ok", "radius": "excluded"}},
        })
        self.assertEqual(overview["complete"], 1)
        self.assertEqual(overview["excluded"], 0)
        self.assertEqual(overview["gaps"], {"bb": {"crc": "command_failed", "ifnet": "command_failed"},
                                            "wlc": {"port": "unparsed", "radius": "unparsed"}})
