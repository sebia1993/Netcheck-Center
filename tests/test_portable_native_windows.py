"""Native same-Windows-user DPAPI restore and exclusion, no production data."""
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from nc.config import ConfigStore, ConfigError
from nc.portable_config import PortableSettings
from nc.secure import dpapi_available,unprotect_text

@unittest.skipUnless(sys.platform=="win32","Native Windows DPAPI required")
class NativePortableRestore(unittest.TestCase):
    def test_native_user_protected_restore_after_reopen_and_corruption_refusal(self):
        self.assertTrue(dpapi_available())
        with TemporaryDirectory() as directory:
            root=Path(directory);(root/"source").mkdir();(root/"receiver").mkdir()
            a=ConfigStore(root/"source"/"config.json");b=ConfigStore(root/"receiver"/"config.json")
            original=b.save({**b.get(),"site_name":"local-only-synthetic-marker","devices":[]})
            a.save({**a.get(),"devices":[{"id":"lab-source","name":"Synthetic","role":"BB","host":"192.0.2.101","enabled":True}]})
            outgoing=PortableSettings(a).export()
            encoded=json.dumps(outgoing)
            for needle in ("local-only-synthetic-marker","credential","username","password","registration_hold","account_mark"):
                self.assertNotIn(needle,encoded)
            imported=PortableSettings(b)
            self.assertTrue(imported.apply(outgoing,imported.compare(outgoing)["revision"],[])["changed"])
            sealed=imported.backup_path.read_bytes()
            self.assertTrue(sealed.startswith(b"dpapi1:"))
            self.assertNotIn(b"local-only-synthetic-marker",sealed)
            # Real DPAPI, no mocked protector. The current user can reopen
            # the exact receipt; a corrupted receipt cannot authorize restore.
            clear,_=unprotect_text(sealed.decode())
            self.assertEqual(json.loads(clear)["before"]["config"]["site_name"],"local-only-synthetic-marker")
            fresh=ConfigStore(b.path);review=PortableSettings(fresh)
            self.assertTrue(review.status()["restore_available"])
            before=fresh.path.read_bytes()
            imported.backup_path.write_bytes(sealed[:18]+b"broken")
            self.assertFalse(review.status()["restore_available"])
            with self.assertRaises(ConfigError):review.restore(fresh._review_revision)
            self.assertEqual(fresh.path.read_bytes(),before)
            imported.backup_path.write_bytes(sealed)
            self.assertTrue(review.restore(fresh._review_revision)["changed"])
            self.assertEqual(fresh.get(),original)
            self.assertFalse(review.status()["restore_available"])
