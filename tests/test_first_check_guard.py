"""New production profiles may opt in after committing the first fleet check."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from nc.server import App
from tests.test_vrrp_stability import make


class FirstCheckGuard(unittest.TestCase):
    def test_schedule_waits_for_saved_run_on_both_settings_paths(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        engine, _ = make(root, lambda cfg: cfg.update(onboarding=True, schedule={"enabled": False}))
        self.addCleanup(engine.store._db.close)
        self.addCleanup(engine.stop)
        app = App(engine, root)
        app.on_config_saved = Mock()
        cfg = engine.cfg.get()
        before = cfg["schedule"]
        enabled = dict(before, enabled=True)
        patch = {"action": "settings_patch", "before": {"schedule": before},
                 "after": {"schedule": enabled}}
        for body in (patch, dict(cfg, schedule=enabled)):
            code, result = app.handle_post("/api/config", body)
            self.assertEqual(code, 400)
            self.assertIn("첫", result["error"])
            self.assertFalse(engine.cfg.get()["schedule"]["enabled"])
            app.on_config_saved.assert_not_called()
        self.assertIsNotNone(engine.run_blocking("manual"))
        self.assertEqual(app.handle_post("/api/config", patch)[0], 200)
        self.assertTrue(engine.cfg.get()["schedule"]["enabled"])
        app.on_config_saved.assert_called_once()
