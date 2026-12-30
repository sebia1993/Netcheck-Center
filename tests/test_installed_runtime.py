"""Exercise the real installed entry, profile, DB, scheduler and web server.
Only Windows integration points are replaced with in-process test doubles.
"""
import http.client
import json
import logging
import os
from pathlib import Path
from queue import Queue
import sys
from tempfile import TemporaryDirectory
import threading
from unittest import TestCase, mock
from urllib.parse import urlsplit

import app
from nc import credentials, desktop_runtime as runtime, installed_profile as profiles


class InstalledApp(TestCase):
    def setUp(self):
        base = Path(self.enterContext(TemporaryDirectory())).resolve()
        res = Path(app.__file__).parent
        self.program = base / "Programs" / runtime.PRODUCT
        self.program.mkdir(parents=True)
        self.build = {"version": app.VERSION, "commit": "1" * 40}
        self.marker = self.program / "netcheck-installed.json"
        self.marker.write_text(json.dumps(dict(self.build, product=runtime.PRODUCT, app_id=runtime.APP_ID)))
        self.enterContext(mock.patch.dict(os.environ, CI="true", NC_VERSION_OVERRIDE="0.0.0"))
        def stub(name, **kw):
            return self.enterContext(mock.patch(name, **kw))
        stub("app.base_dirs", return_value=(res, self.program))
        stub("app.load_build_info", return_value=self.build)
        stub("nc.installed_profile._local_data", return_value=base)
        stub("nc.installed_profile._source_choice", return_value=None)
        stub("nc.credentials._keyring", return_value=None)
        for attr in ("SERVICE", "_DEVICE_SERVICE"):
            self.enterContext(mock.patch.object(credentials, attr, getattr(credentials, attr)))
        stub("nc.desktop_runtime._register_identity")
        self.maintenance = stub("nc.desktop_runtime.maintenance_active", return_value=False)
        self.guard = stub("nc.desktop_shell.ProfileGuard").return_value
        self.tray = stub("nc.desktop_shell.TrayIcon").return_value
        self.tray.start.return_value = True
        self.message = stub("app.message_box")
        self.urls = Queue()
        stub("nc.desktop_browser.webbrowser.open", side_effect=lambda url: self.urls.put(url) or True)
        stub("nc.wintask.sync", return_value={"ok": True, "registered": False, "message": ""})
        self.legacy = stub("nc.remote.RemoteAccess")
        self.enterContext(mock.patch.object(logging, "basicConfig"))
        self.enterContext(mock.patch.object(logging, "shutdown"))
        self.root = profiles.profile_root()

    def invoke(self, *args):
        with mock.patch.object(sys, "argv", ["NetcheckCenter.exe", *args]):
            return app.main(installed=True)

    def test_maintenance_and_wrong_build_stop_before_profile_access(self):
        self.assertEqual(self.invoke("--internal-prepare-update"), 12)
        self.maintenance.return_value = True
        self.assertEqual(self.invoke(), 3)
        self.assertEqual(self.invoke("--auto-check"), 0)
        self.assertEqual(self.invoke("--internal-prepare-update"), 0)
        self.assertEqual(self.guard.request_stop.call_count, 2)
        self.maintenance.return_value = False
        self.marker.write_text("{}")
        self.assertEqual(self.invoke(), 1)
        self.assertFalse(self.root.exists())
        self.message.assert_called_once()

    def test_duplicate_reopens_without_second_engine_or_import(self):
        self.guard.acquire.return_value = False
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.invoke("--auto-check"), 0)
        self.assertEqual(self.invoke("--import-zip", "ignored"), 3)
        self.guard.request_open.assert_called_once()
        self.assertFalse(self.root.exists())
        self.assertTrue(self.urls.empty())

    def test_first_launch_real_loopback_and_authenticated_shutdown(self):
        result = []
        def run():
            result.append(self.invoke())
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        try:
            url = urlsplit(self.urls.get(timeout=12))
            self.assertEqual(url.hostname, "127.0.0.1")
            self.assertTrue(url.port)
            self.assertFalse((self.program / "data").exists())
            self.assertTrue((self.root / "data/db.key").is_file())
            self.assertTrue((self.root / "config/config.json").is_file())
            self.legacy.assert_not_called()

            def request(path, *, post=False, **headers):
                conn = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
                try:
                    headers["Origin"] = "http://" + url.netloc
                    headers["Content-Type"] = "application/json"
                    conn.request("POST" if post else "GET", path, b"{}" if post else None, headers)
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    return json.loads(response.read())
                finally:
                    conn.close()

            ticket = url.fragment.split("&")[0].removeprefix("ticket=")
            issued = request("/api/local-session", post=True, **{"X-NC-Launch":ticket})
            auth = {"X-NC-Token":issued["token"]}
            data = request("/api/state", **auth)
            self.assertTrue(data["web_mode"] and data["tray_available"])
            self.assertEqual(data["version"], self.build["version"])
            self.assertEqual(data["config"]["devices"], [])
            self.assertFalse(data["config"]["schedule"]["enabled"])
            self.assertTrue(worker.is_alive())
            self.assertTrue(request("/api/quit", post=True, **auth)["ok"])
        finally:
            if self.guard.listen.called:
                self.guard.listen.call_args.args[1]()
            worker.join(8)
        self.assertEqual(result, [0])
        self.guard.close.assert_called_once()
        self.tray.close.assert_called_once()
        self.message.assert_not_called()
        self.maintenance.return_value = True
        self.assertEqual(self.invoke("--internal-prepare-update"), 0)
        profiles.verify_profiles()
