"""Compare actual local HTTP detail/raw/exports across synthetic registration."""
from http.client import HTTPConnection
from io import BytesIO
import json
from pathlib import Path
from threading import Thread
from urllib.parse import urlencode
import unittest

from openpyxl import load_workbook

from nc.collector import CmdResult, DeviceCollection
from nc.evaluate import evaluate_run
from nc.server import App, serve
from nc.switch_identity import SwitchIdentity
from tests import test_device_account_commit


class RegistrationHistoryReport(unittest.TestCase):
    def test_old_report_and_new_command_agree_across_source_exports(self):
        case = test_device_account_commit.AccountCommit()
        case.setUp()
        self.addCleanup(case.doCleanups)
        engine = case.engine
        app = App(engine, Path("."))
        lookups = []

        def inspect(endpoint, account, _):
            lookups.append((endpoint.host, endpoint.port, account.username))
            return SwitchIdentity("comware", "fixture-host", "HPE FF 5940", None, "7.1", "verified")

        app.switch_inspector = inspect
        server = serve(app, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"

        def req(path, *, query=None, body=None):
            with_query = path + ("?" + urlencode(query) if query else "")
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
            try:
                conn.request("POST" if body else "GET", with_query, json.dumps(body) if body else None,
                             {"Origin": origin, "Content-Type": "application/json", "X-NC-Token": app.token})
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                return response.read()
            finally:
                conn.close()

        def report(path, run):
            return req(path, query={"id":run, "t":app.token})

        def workbook_rows(raw):
            wb = load_workbook(BytesIO(raw), read_only=True)
            try:
                return {name:list(wb[name].values) for name in wb.sheetnames}
            finally:
                wb.close()

        old_html = report("/report", case.run)
        old_xlsx = workbook_rows(report("/report.xlsx", case.run))
        old_data = req("/api/run", query={"id":case.run})
        endpoint = {"host":"192.0.2.78", "port":22, "window":"a"*32}
        preview = json.loads(req("/api/switch-registration", body={**endpoint, "action":"preview", "port":None}))
        self.assertEqual(preview["status"], "review")
        self.assertEqual((preview["detected_hostname"], preview["detected_model_label"], preview["port"]),
                         ("fixture-host", "HPE FF 5940", 22))
        self.assertEqual(req("/api/run", query={"id":case.run}), old_data)
        device_id = json.loads(req("/api/switch-registration",
                                   body={"action":"confirm", "receipt":preview["receipt"], **endpoint}))["device_id"]
        self.assertEqual(lookups, [("192.0.2.78", 22, "fixture")])
        cfg = engine.cfg.get()
        saved = next(d for d in cfg["devices"] if d["id"] == device_id)
        self.assertEqual((saved["name"], saved["platform"], saved["port"]), ("fixture-host","comware",22))
        self.assertEqual([row["id"] for row in engine.store.list_runs(10)], [case.run])

        # Feed a completed synthetic collection into the same evaluator and
        # SQLite recorder that the scheduler uses; no real device command.
        command = "display cpu-usage summary"
        output = "10% in last 5 seconds\n20% in last 1 minute\n30% in last 5 minutes"
        collection = {device_id:DeviceCollection(device_id, True,
                      results={"cpu":CmdResult("cpu","CPU",command,output,True)})}
        evaluation, _ = evaluate_run(cfg, collection, {}, {}, {}, now=2000)
        new_run = engine.store.save_run(2000, 2001, "manual", evaluation, collection, {})
        detail = json.loads(req("/api/run", query={"id":new_run}))["devices"][device_id]
        check = next(row for row in detail["checks"] if row["key"] == "cpu")
        self.assertEqual(check["command"], command)
        self.assertIn("20%", check["summary"])
        raw = json.loads(req("/api/raw", query={"run":new_run,"device":device_id,"cmd":"cpu"}))
        self.assertEqual((raw["command"], raw["output"]), (command, output))
        html = report("/report", new_run)
        self.assertIn(command.encode(), html)
        self.assertIn(b"20%", html)
        book = workbook_rows(report("/report.xlsx", new_run))
        item = next(r for r in book["점검 항목"] if r[0] == "fixture-host" and r[6] == command)
        self.assertIn("20%", item[4])
        original = next(r for r in book["원본 출력"] if r[0] == "fixture-host" and r[2] == command)
        self.assertEqual(original[4], output)

        self.assertEqual(req("/api/run", query={"id":case.run}), old_data)
        self.assertEqual(report("/report", case.run), old_html)
        self.assertEqual(workbook_rows(report("/report.xlsx", case.run)), old_xlsx)
