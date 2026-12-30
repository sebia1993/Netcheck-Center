"""T15: joined synthetic account routing, redaction and artifact proof."""
from io import BytesIO, StringIO
import logging
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest
from unittest.mock import patch

from openpyxl import load_workbook

from nc.config import ConfigStore
from nc.credentials import Credential
from nc.excel import build_workbook
from nc.report import render
from nc.secure import RedactLogFilter
from tests import test_device_account_commit
from tests.test_e2e_ssh import comware


class CredentialArtifactJourney(unittest.TestCase):
    def test_two_current_accounts_are_redacted_through_artifact_flow(self):
        case = test_device_account_commit.AccountCommit()
        case.setUp()
        self.addCleanup(case.doCleanups)
        engine = case.engine
        alternate = Credential("x", "9")
        shared = Credential("synthetic-shared-user", "synthetic-shared-secret")
        engine.creds.set("shared", shared, False)
        # Re-observe the refusal under the new shared generation before review.
        case.run = engine.run_blocking()
        self.assertEqual(case.apply(case.prepare(), account=alternate), "applied")
        opened = {}
        response = comware({})
        sink = StringIO()
        handler = logging.StreamHandler(sink)
        handler.addFilter(RedactLogFilter())
        logger = logging.Logger("synthetic-artifact")
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)

        class Session:
            def __init__(self, account):
                self.account = account
            def echo(self):
                return f"username={self.account.username} password={self.account.password}"
            def run_batch(self, _commands, _timeout):
                raise RuntimeError(self.echo())
            def run(self, command, timeout):
                out = response(command)
                if command == "show logbuffer reverse":
                    out += "\n" + self.echo()
                return out
            def close(self):
                pass

        def connect(device, account, _ssh):
            opened[device["id"]] = account.username
            return Session(account)

        with patch.object(case.driver, "open", side_effect=connect), patch("nc.collector.log",logger), patch("nc.collector.NO_BATCH",set()):
            run_id = engine.run_blocking()
        run = engine.store.get_run(run_id)
        self.assertEqual(opened, {"reject":"x", "slow":shared.username})
        for device_id in opened:
            self.assertEqual(run["devices"][device_id]["metrics"]["cpu"], 11)
            self.assertEqual(run["devices"][device_id]["metrics"]["mem"], 68.6)
            self.assertEqual(engine.store.get_raw(run_id,device_id,"cpu")["output"],
                             response("show cpu summary"))

        cfg = engine.cfg.get()
        raw = lambda dev, cmd:engine.store.get_raw(run_id,dev,cmd)
        html = render(run, "Synthetic")
        book = load_workbook(BytesIO(build_workbook(run,"Synthetic",cfg["thresholds"],raw)),read_only=True)
        self.addCleanup(book.close)
        cells = "\n".join(str(c) for sheet in book for row in sheet.values for c in row if c is not None)
        logs = [raw(d,"log")["output"] for d in opened]
        for data in (*logs, cells):
            self.assertIn("username=**** password=****",data)
        self.assertEqual(sink.getvalue().count("username=**** password ****"), 2)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            sealed = []
            def capture(text):
                sealed.append(text)
                return "synthetic-sealed-copy"
            # Inspect exact input to the Windows protection boundary without
            # invoking a native vault or touching any user's settings.
            with patch("nc.config.state_dir", return_value=root), patch("nc.secure.protect_text",side_effect=capture):
                target = ConfigStore(root/"isolated.json",backup=True)
                target.save(cfg)
                self.assertEqual(target.backup_path().read_text(),"synthetic-sealed-copy")
            self.assertEqual(len(sealed),1)
            settings_copy = sealed[0]
            self.assertIn("192.0.2.1", settings_copy)

        for data in (*logs, cells, html, sink.getvalue(), settings_copy):
            for forbidden in (shared.username,shared.password,"username=x","password=9"):
                self.assertNotIn(forbidden,data)
