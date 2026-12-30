"""Keep report retention tests isolated from the user's reports and settings."""
import io
import os
import tempfile
import time
import unittest
from pathlib import Path

from openpyxl import load_workbook

from nc.config import DEFAULTS
from nc.excel import build_workbook, report_filename, save_report
from nc.notify import completion_message


def run_data(number):
    device = dict(id="bb", name="=Lab", host="192.0.2.10", role="BB", connected=True,
                  status="ok", metrics={}, checks=[], commands=[
                      dict(cmd_id="sample", command="display test", label="Test", ok=True)])
    return dict(id=number, started=1234567890, devices={"bb": device},
                summary={"overall": "ok", "counts": {"ok": 1}})


class ArchiveTests(unittest.TestCase):
    def test_retention_and_reexport_preserve_renamed_modified_and_untracked_workbooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)

            def save(number):
                return save_report(run_data(number), "=site", DEFAULTS["thresholds"],
                                   lambda *_: None, folder, 30)

            original, edited, archived = map(save, (1, 2, 3))
            edited.write_bytes(b"edited")
            other = folder / report_filename(run_data(4))
            other.write_bytes(b"unrelated")
            self.assertNotEqual(edited, save(2))
            self.assertNotEqual(other, save(4))
            renamed = archived.rename(folder / report_filename(run_data(99)))
            old = time.time() - 31 * 86400
            for path in [original, edited, other, renamed]:
                os.utime(path, (old, old))
            save(5)
            self.assertFalse(original.exists())
            self.assertEqual(edited.read_bytes(), b"edited")
            self.assertEqual(other.read_bytes(), b"unrelated")
            self.assertTrue(renamed.exists())

    def test_long_unicode_output_can_be_reassembled_exactly_without_formulas(self):
        output = "=" * 6 + "📝" * 30000 + "hi" * 41000 + "\nDone"
        data = build_workbook(run_data(42), "=site", DEFAULTS["thresholds"], lambda *_: dict(output=output))
        book = load_workbook(io.BytesIO(data))
        self.addCleanup(book.close)
        self.assertFalse(any(c.data_type == "f" for sheet in book for row in sheet for c in row))
        chunks = [row[4].value for row in book["원본 출력"].iter_rows(min_row=5)]
        self.assertEqual("".join(chunks), output)
        self.assertTrue(all(len(v.encode("utf-16-le")) <= 64000 for v in chunks))

    def test_unknown_measurement_reason_reaches_notification(self):
        run = run_data(44)
        run["summary"].update(overall="unknown", counts={"unknown": 1})
        run["devices"]["bb"].update(status="unknown", checks=[
            dict(level="unknown", label="CPU", summary="parse failed")])
        self.assertIn("parse failed", completion_message(run)[1][-1])
