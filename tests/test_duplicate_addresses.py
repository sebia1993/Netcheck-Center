"""Management-address collisions use only temporary settings and synthetic sessions."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from nc.config import ConfigError, ConfigStore, duplicate_device_ids, validate
from tests import test_admin_review as fixtures


def device(identifier, host):
    return {"id": identifier, "name": identifier, "role": "BB", "host": host}


class DuplicateAddresses(TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "config.json"

    def test_address_aliases_and_unconfigured_placeholders(self):
        for left, right in (("192.0.2.10", "192.0.2.10"), ("192.0.2.10", "::ffff:192.0.2.10"),
                            ("2001:db8::1", "2001:0db8:0:0::1"), ("BB.Example.", "bb.example")):
            with self.subTest(address=left), self.assertRaisesRegex(ConfigError, "중복 IP.*1행.*2행"):
                validate({"devices": [device("a", left), dict(device("b", right), enabled=False, role="MM")]})
        self.assertEqual(len(validate({"devices": [dict(device(i, ""), enabled=False)
                                                    for i in ("a", "b")]})["devices"]), 2)

    def test_concurrent_additions_check_live_roster_and_reject_changed_address_atomically(self):
        cfg = ConfigStore(self.path)
        draft = {"devices": []}

        def add(role):
            try:
                cfg.save_settings_patch(draft, {"devices": [dict(device("", "192.0.2.10"), role=role)]})
                return "ok"
            except ConfigError as exc:
                return str(exc)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(add, ["BB", "WLC"]))
        self.assertEqual(results.count("ok"), 1)
        self.assertIn("중복 IP", " ".join(results))
        saved = cfg.get()
        self.assertEqual(len(saved["devices"]), 1)
        saved["devices"].append(device("other", "192.0.2.11"))
        cfg.save(saved)
        edited = cfg.get()
        edited["site_name"] = "uncommitted"
        edited["devices"][1]["host"] = "192.0.2.10"
        with self.assertRaisesRegex(ConfigError, "중복 IP.*1행.*2행"):
            cfg.save(edited)
        self.assertEqual(cfg.get(), ConfigStore(self.path).get())
        self.assertNotEqual(cfg.get()["site_name"], "uncommitted")

    def test_legacy_roster_allows_unrelated_edits_and_incremental_resolution(self):
        self.path.write_text(json.dumps({"devices": [device(i, "192.0.2.10") for i in ("a", "b", "c")]}),
                             encoding="utf-8")
        cfg = ConfigStore(self.path)
        saved = cfg.save(dict(cfg.get(), site_name="renamed"))
        self.assertEqual(duplicate_device_ids(saved["devices"]), {"a", "b", "c"})
        with self.assertRaisesRegex(ConfigError, "중복 IP"):
            cfg.save(dict(saved, devices=saved["devices"] + [device("d", "192.0.2.10")]))
        saved["devices"][2]["host"] = "192.0.2.11"
        saved = cfg.save(saved)
        self.assertEqual(duplicate_device_ids(saved["devices"]), {"a", "b"})
        saved["devices"].pop(1)
        cfg.save(saved)
        restored = ConfigStore(self.path).get()
        self.assertEqual(restored["site_name"], "renamed")
        self.assertFalse(duplicate_device_ids(restored["devices"]))

    def test_stale_approvals_and_new_requests_never_dispatch_to_a_conflicting_address(self):
        fixture = fixtures.AdminReviewTests()
        for bulk in (True, False):
            with self.subTest(bulk=bulk):
                app, store, session = fixture.make_app()
                path, body = fixture.request_for(bulk)
                _, preview = app.handle_post(path, dict(body, preview=True))
                devices = app.engine.cfg.data["devices"]
                devices.append(dict(devices[0], id="alias", enabled=False))
                status, _ = app.handle_post(path, dict(body, review=preview["review"]))
                self.assertEqual(status, 409)
                status, refusal = app.handle_post(path, dict(body, preview=True))
                self.assertGreaterEqual(status, 400)
                self.assertIn("중복 IP", refusal["error"])
                app.engine.driver.open.assert_not_called()
                self.assertEqual(session.commands, [])
                self.assertEqual(store.events, [])

    def test_bulk_excludes_both_colliding_rows_and_keeps_unrelated_backbone(self):
        fixture = fixtures.AdminReviewTests()
        app, store, session = fixture.make_app()
        path, body = fixture.request_for(True)
        devices = app.engine.cfg.data["devices"]
        devices.extend([dict(devices[0], id="alias", name="Alias"),
                        dict(devices[0], id="safe", name="Safe", host="192.0.2.99")])
        for dev in devices[1:]:
            store.run["devices"][dev["id"]] = dict(connected=True, host=dev["host"])
        code, response = app.handle_post(path, dict(body, preview=True))
        self.assertEqual(code, 200, response)
        review = response["review"]
        self.assertEqual([d["id"] for d in review["devices"]], ["safe"])
        self.assertEqual([d["id"] for d in review["exclusions"]], ["bb", "alias"])
        self.assertTrue(all("중복 IP" in d["reason"] for d in review["exclusions"]))
        _, result = app.handle_post(path, dict(body, review=review))
        self.assertEqual(result["cleared"], [{"device": "safe", "keys": ["crc"]}])
        self.assertEqual(session.commands, ["reset counters interface"])
