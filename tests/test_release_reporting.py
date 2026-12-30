"""Offline regression checks. Run from the Netcheck Center repository root."""

import inspect
import io
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from openpyxl import Workbook, load_workbook
from nc.collector import CmdResult
from nc.config import ConfigError, ConfigStore, DEFAULTS, validate
from nc.credentials import Credential, CredentialStore
from nc.engine import Engine
from nc.evaluate import eval_radius
from nc.excel import build_workbook, save_report
from nc.server import App
from nc.store import Store


PORT_1 = "GigabitEthernet1/0/1"
PORT_2 = "GigabitEthernet1/0/2"
COUNTERS = {PORT_1: 100, PORT_2: 110}
START = {PORT_1: 1, PORT_2: 1}
FIXED_COMMAND = f"reset counters interface {PORT_1}"
LIMITS = DEFAULTS["thresholds"]
SAMPLE = """RADIUS Server Statistics
                         LAB-A   LAB-B
                         ------  ------
Acc-Requests             800     6000
Acc-Accepts              700     3100
Acc-Rejects              90      1900
Acc-Challenges           10      0
Timeouts                 0       5001
AvgRspTm                 40      410"""


def sample_run():
    device = dict(
        id="bb",
        name="Lab",
        host="192.0.2.10",
        role="BB",
        connected=True,
        status="ok",
        metrics={},
        checks=[],
    )
    return dict(
        id=3, started=time.time(), devices={"bb": device}, summary={"overall": "ok", "counts": {"ok": 1}}
    )


class Reporting(unittest.TestCase):
    def test_retention_preserves_user_workbook_with_same_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manual = folder / "무선망점검_분기결재본.xlsx"
            book = Workbook()
            book.active["A1"] = "Manually prepared workbook"
            book.save(manual)
            book.close()
            previous = manual.read_bytes()
            old = time.time() - 31 * 86400
            os.utime(manual, (old, old))
            saved = save_report(sample_run(), "Lab", LIMITS, lambda *_: None, folder, 30)
            self.assertTrue(saved.is_file())
            self.assertTrue(manual.is_file(), "Retention removed an unrelated user workbook")
            self.assertEqual(manual.read_bytes(), previous)

    def test_equal_sign_divider_is_exported_as_literal_text(self):
        run = sample_run()
        run["devices"]["bb"]["commands"] = [
            dict(cmd_id="sample", label="Sample", command="display example", ok=True)
        ]
        output = "=" * 40 + "\nSystem OK"
        data = build_workbook(run, "Lab", LIMITS, lambda *_: {"output": output})
        book = load_workbook(io.BytesIO(data))
        self.addCleanup(book.close)
        cell = book["원본 출력"]["E5"]
        self.assertEqual(cell.data_type, "s", "A device output separator was stored as a formula")
        self.assertEqual(cell.value, output)

    def test_radius_totals_use_same_basis_after_software_ack(self):
        result = CmdResult(
            "radius", "RADIUS", "show aaa authentication-server radius statistics", SAMPLE, True
        )
        before = {}
        self.assertEqual(eval_radius(result, LIMITS, {}, {}, before)["level"], "warn")
        baseline = {"radius_ack": {"LAB-B": before["radius"]["LAB-B"]}}
        metrics = {}
        check = eval_radius(result, LIMITS, baseline, {}, metrics)
        self.assertEqual(check["level"], "ok")
        run = sample_run()
        run["devices"]["bb"].update(role="WLC", metrics=metrics, checks=[check])
        data = build_workbook(run, "Lab", LIMITS, lambda *_: None)
        book = load_workbook(io.BytesIO(data))
        self.addCleanup(book.close)
        rows = book["WLC RADIUS"].iter_rows(values_only=True)
        row = next(r for r in rows if r[2] == "LAB-B")
        self.assertEqual(row[10], row[3] + row[4], "Acc+Rej mixes cumulative and delta values")


class AdminAcknowledgements(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)
        self.store = Store(self.path / "checks.sqlite3")
        self.addCleanup(self.store._db.close)
        self.driver = Mock()
        self.session = self.driver.open.return_value
        self.session.run.return_value = ""
        self.creds = CredentialStore(persistent=False)
        self.creds.set("shared", Credential("offline-test", "unused"), False)

    def configure(self, command):
        cfg = validate(
            {
                "devices": [dict(id="bb", role="BB", name="Lab", host="192.0.2.10")],
                "admin_clear": {"crc_comware": command},
            }
        )
        check = dict(key="crc", items=[{"target": port} for port in COUNTERS])
        dev = dict(
            cfg["devices"][0],
            status="warn",
            connected=True,
            checks=[check],
            metrics={"crc": dict(COUNTERS)},
        )
        evaluation = dict(summary={"overall": "warn"}, devices={"bb": dev})
        now = time.time()
        self.rid = self.store.save_run(now - 1, now, "manual", evaluation, {}, None)
        self.store.save_baselines({"bb": {"crc_ack": dict(START)}})
        config_store = ConfigStore(self.path / "config.json")
        config_store.save(cfg)
        engine = Engine(config_store, self.store, self.creds, self.driver)
        engine.start_check = Mock(side_effect=AssertionError("No recheck expected"))
        self.app = App(engine, self.path)

    def submit(self, port):
        path = "/api/admin/clear" if port else "/api/admin/clear_all"
        body = dict(run_id=self.rid, recheck=False)
        if port:
            body.update(device="bb", key="crc", target=port)
        # Earlier versions have no preview endpoint.
        if "preview" in inspect.signature(self.app.engine.admin_clear).parameters:
            status, preview = self.app.handle_post(path, dict(body, preview=True))
            if status != 200:
                return status, preview
            body["review"] = preview["review"]
        return self.app.handle_post(path, body)

    def test_single_clear_cannot_reset_another_port(self):
        try:
            self.configure(FIXED_COMMAND)
        except ConfigError:
            return  # Rejecting a fixed target at configuration time is safe.
        status, response = self.submit(PORT_2)
        commands = [c.args[0] for c in self.session.run.call_args_list]
        self.assertNotIn(FIXED_COMMAND, commands, "Port 2 was selected but port 1 was sent")
        ack = self.store.baselines()["bb"]["crc_ack"]
        self.assertEqual(ack[PORT_1], START[PORT_1])
        if status == 200 and response.get("ok"):
            self.assertEqual(commands, [f"reset counters interface {PORT_2}"])
            self.assertEqual(ack[PORT_2], 0)
        else:
            self.assertEqual(ack[PORT_2], START[PORT_2])

    def test_bulk_clear_does_not_ack_unaffected_ports(self):
        try:
            self.configure(FIXED_COMMAND)
        except ConfigError:
            return
        self.submit(None)
        commands = [c.args[0] for c in self.session.run.call_args_list]
        if not commands or commands == [FIXED_COMMAND]:
            self.assertEqual(
                self.store.baselines()["bb"]["crc_ack"][PORT_2],
                START[PORT_2],
                "Port 2 was acknowledged without a matching reset",
            )

    def test_two_successful_concurrent_acks_are_both_persisted(self):
        self.configure("")
        original = self.store.baselines
        barrier = threading.Barrier(2)

        def synchronized_read():
            snapshot = original()
            try:
                barrier.wait(timeout=2)
            except threading.BrokenBarrierError:
                pass  # A serialized implementation may delay the second read.
            return snapshot

        with patch.object(self.store, "baselines", synchronized_read):
            with ThreadPoolExecutor(max_workers=2) as pool:
                replies = list(pool.map(self.submit, COUNTERS))
        self.driver.open.assert_not_called()
        self.assertEqual([(code, item.get("ok")) for code, item in replies], [(200, True), (200, True)])
        self.assertEqual(len(self.store.list_events()), 2)
        self.assertEqual(
            original()["bb"]["crc_ack"],
            COUNTERS,
            "Both actions succeeded but one acknowledgement was lost",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
