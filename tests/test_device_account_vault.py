"""Test only a fake user vault; never use workstation credential entries."""
import unittest
from unittest.mock import patch

from nc.credentials import Credential, CredentialStore, SERVICE, _DEVICE_SERVICE


class FakeVault:
    def __init__(self):
        self.records = {}
        self.fail_write = False
        self.fail_delete = False
        self.bad_readback = False

    def set_password(self, service, reference, blob):
        self.records[service, reference] = blob
        if self.fail_write:
            raise OSError("synthetic late write failure")

    def get_password(self, service, reference):
        value = self.records.get((service, reference))
        return "invalid" if self.bad_readback and value is not None else value

    def delete_password(self, service, reference):
        if self.fail_delete:
            raise OSError("synthetic cleanup failure")
        self.records.pop((service, reference))


class DeviceAccountVaultTests(unittest.TestCase):
    def setUp(self):
        self.vault = FakeVault()
        self.store = CredentialStore()
        self.marker = "a"*64
        self.credential = Credential("synthetic-user", "synthetic-password")
        self.payloads = {}
        def protect(body):
            blob = f"dpapi1:simulated-sealed-entry-{len(self.payloads)}"
            self.payloads[blob] = body
            return blob
        self.enterContext(patch("nc.credentials._device_user_vault", return_value=self.vault, create=True))
        self.enterContext(patch("nc.credentials.protect_text", side_effect=protect))
        self.enterContext(patch("nc.credentials.unprotect_text", side_effect=lambda b:(self.payloads[b], False)))

    def test_restart_reads_only_explicit_reference_bound_to_same_target(self):
        self.vault.records[SERVICE, "shared"] = "untouched"
        state, ref = self.store.stage_device_vault(self.marker, self.credential)
        self.assertEqual(state, "saved")
        self.assertRegex(ref, "^[a-f0-9]{32}$")
        self.assertNotIn("synthetic-password", repr(self.vault.records))
        restarted = CredentialStore()
        self.assertEqual(restarted.read_device_vault(self.marker, ref), self.credential)
        self.assertIsNone(restarted.read_device_vault("b"*64, ref))
        self.assertIsNone(restarted.read_device_vault(self.marker, "shared"))
        self.assertEqual(self.vault.records[SERVICE, "shared"], "untouched")

    def test_unavailable_or_plaintext_fallback_never_writes(self):
        self.assertEqual(CredentialStore(persistent=False).stage_device_vault(self.marker, self.credential),
                         ("unavailable", None))
        with patch("nc.credentials.protect_text", return_value="plain1:unsafe"):
            self.assertEqual(self.store.stage_device_vault(self.marker, self.credential), ("storage_failed", None))
        self.assertEqual(self.vault.records, {})

    def test_late_write_or_readback_failure_preserves_old_slot_and_quarantines_leftover(self):
        state, old = self.store.stage_device_vault(self.marker, self.credential)
        self.assertEqual(state, "saved")
        before = dict(self.vault.records)
        for option in ("fail_write", "bad_readback"):
            with self.subTest(option=option):
                setattr(self.vault, option, True)
                res = self.store.stage_device_vault(self.marker, Credential("new","new-secret"))
                self.assertEqual(res, ("storage_failed", None))
                self.assertEqual(self.vault.records, before)
                setattr(self.vault, option, False)
        self.vault.fail_write = self.vault.fail_delete = True
        self.assertEqual(self.store.stage_device_vault(self.marker, Credential("new","new-secret")),
                         ("cleanup_failed", None))
        self.assertEqual(self.store.read_device_vault(self.marker, old), self.credential)
        self.assertEqual(len(self.vault.records), 2)
        self.assertEqual(self.store.status(), {})

    def test_read_and_discard_reject_wrong_target_or_copied_slot(self):
        _, ref = self.store.stage_device_vault(self.marker, self.credential)
        copied = "b"*32
        self.vault.records[_DEVICE_SERVICE, copied] = self.vault.records[_DEVICE_SERVICE, ref]
        self.assertIsNone(self.store.read_device_vault(self.marker, copied))
        self.assertFalse(self.store.discard_device_vault(self.marker, copied))
        self.assertFalse(self.store.discard_device_vault("b"*64, ref))
        self.assertEqual(len(self.vault.records), 2)
        self.assertTrue(self.store.discard_device_vault(self.marker, ref))
        self.assertIsNone(self.store.read_device_vault(self.marker, ref))
        self.assertTrue(self.store.discard_device_vault(self.marker, ref))
        self.assertIn((_DEVICE_SERVICE, copied), self.vault.records)

