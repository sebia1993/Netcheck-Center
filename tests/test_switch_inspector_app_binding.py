"""The App only binds the trusted production inspector for the exact live driver."""
import unittest
from pathlib import Path
from types import SimpleNamespace

from nc.collector import NetmikoDriver
from nc.server import App
from nc.switch_inspector import TrustedSwitchInspector


class InspectorBinding(unittest.TestCase):
    def test_missing_read_only_fixture_driver_does_not_break_app(self):
        self.assertIsNone(App(SimpleNamespace(store=None),Path('.')).switch_inspector)

    def test_only_exact_live_driver_gets_inspector(self):
        class SyntheticDriver(NetmikoDriver):
            pass
        for engine in (SimpleNamespace(driver=NetmikoDriver()),
                       SimpleNamespace(driver=NetmikoDriver(),demo=True),
                       SimpleNamespace(driver=SyntheticDriver(),demo=False),
                       SimpleNamespace(driver=NetmikoDriver(),demo=None),
                       SimpleNamespace(driver=NetmikoDriver(),demo=0)):
            with self.subTest(engine=engine):
                self.assertIsNone(App(engine,Path('.')).switch_inspector)
        self.assertIsInstance(App(SimpleNamespace(driver=NetmikoDriver(),demo=False),Path('.')).switch_inspector,
                              TrustedSwitchInspector)
