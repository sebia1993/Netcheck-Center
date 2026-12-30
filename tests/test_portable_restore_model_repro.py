"""Same approval boundary before and after reopening an imported profile."""
from pathlib import Path
from tempfile import TemporaryDirectory
import base64
import sys
from unittest import TestCase,skipUnless
from unittest.mock import patch

from nc.config import ConfigStore,ConfigError
from nc.credentials import Credential,CredentialStore
from nc.model_command_policy import ModelKey,VerifiedModel
from nc.portable_config import PortableSettings
from nc.store import Store
from nc.secure import dpapi_available


def verify_scenario(case,root,change,*,native_vault=False):
    a,b=ConfigStore(root/"source/config.json"),ConfigStore(root/"receiver/config.json")
    a.save({"devices":[{"id":"incoming","role":"BB","host":"192.0.2.10"}]})
    b.save({"devices":[{"id":"local","role":"BB","host":"192.0.2.11","platform":"comware"}]})
    outgoing=PortableSettings(a).export()
    row=b.get()["devices"][0]
    def proof(firmware="7.1",model="5945"):
        return VerifiedModel(row["id"],b.account_target_revision(row),ModelKey("BB","comware",model),firmware)
    if change in ("same","firmware","model"):
        case.assertTrue(b.remember_model(proof()))
    prior=b.path.read_bytes()
    creds=CredentialStore(persistent=False)
    creds.set("shared",Credential("synthetic-user","synthetic-secret"),False)
    old_account=creds.review_shared()
    db=Store(root/"history.sqlite3")
    reference=None
    vault=CredentialStore(persistent=True) if native_vault else None
    try:
        if vault is not None:
            registration=b.account_target_revision(row)
            attachment=db.device_account_attachment(row,registration)
            saved=Credential("synthetic-vault-user","synthetic-vault-secret")
            status,reference=vault.stage_device_vault(attachment.binding,saved)
            case.assertEqual(status,"saved")
            case.assertIsNotNone(reference)
            case.assertTrue(db.replace_device_account_attachment(row,registration,attachment,reference))
            expected_attachment=db.device_account_attachment(row,registration)
            case.assertEqual(expected_attachment.reference,reference)
        db.save_baselines({"local":{"fixture":{"value":123}}})
        history=db.baselines()
        portable=PortableSettings(b)
        result=portable.apply(outgoing,portable.compare(outgoing)["revision"],[])
        case.assertTrue(result["changed"])
        case.assertTrue(portable.status()["restore_available"])
        revision=result["revision"]
        if change=="new":
            case.assertTrue(b.remember_model(proof()))
        elif change=="same":
            case.assertTrue(b.remember_model(proof()))
        elif change=="firmware":
            case.assertTrue(b.remember_model(proof("7.2")))
        elif change=="model":
            case.assertFalse(b.remember_model(proof(model="7506")))
        elif change=="user":
            b.save({**b.get(),"site_name":"synthetic user edit"})
        elif change=="topology":
            import copy
            before=b.get()["topology"]
            draft=copy.deepcopy(before)
            draft["positions"]={"seocho":{"local":[.25,.3]}}
            b.save_topology(draft,before)
        current=b.path.read_bytes()
        restarted=ConfigStore(b.path)
        fresh=PortableSettings(restarted)
        should_restore=change in ("none","same")
        case.assertEqual(portable.status()["restore_available"],should_restore)
        case.assertEqual(fresh.status()["restore_available"],should_restore)
        if not should_restore:
            for target,rev in ((portable,revision),(portable,b._review_revision),(fresh,restarted._review_revision)):
                with case.assertRaises(ConfigError):
                    target.restore(rev)
                case.assertEqual(b.path.read_bytes(),current)
        else:
            case.assertTrue(portable.restore(revision)["changed"])
            case.assertEqual(b.path.read_bytes(),prior)
            case.assertFalse(PortableSettings(ConfigStore(b.path)).status()["restore_available"])
        case.assertEqual(creds.review_shared(),old_account)
        case.assertEqual(db.baselines(),history)
        if vault is not None:
            case.assertEqual(db.device_account_attachment(row,registration),expected_attachment)
            # A fresh same-user CredentialStore must read the precise retained
            # DPAPI-protected native reference, not a process-memory fallback.
            case.assertEqual(CredentialStore(persistent=True).read_device_vault(
                attachment.binding,reference),saved)
    finally:
        try:
            if reference is not None:
                active=db.device_account_attachment(row,registration)
                if active.reference==reference:
                    case.assertTrue(db.restore_shared_device_account(row,registration,active))
                case.assertTrue(vault.discard_device_vault(attachment.binding,reference))
        finally:db._db.close()


class RestoreExactState(TestCase):
    def test_unchanged_reobservation_and_changed_state_live_reopen(self):
        seal=lambda text:"dpapi1:"+base64.b64encode(text.encode()).decode()
        unseal=lambda text:(base64.b64decode(text[7:]).decode(),False)
        with patch("nc.secure.dpapi_available",return_value=True), \
             patch("nc.secure.protect_text",side_effect=seal),patch("nc.secure.unprotect_text",side_effect=unseal):
            for change in ("none","same","new","firmware","model","user","topology"):
                with self.subTest(change=change),TemporaryDirectory() as td:
                    verify_scenario(self,Path(td),change)


@skipUnless(sys.platform=="win32","Native Windows same-user DPAPI required")
class NativeRestoreExactState(TestCase):
    def test_real_dpapi_same_owner_all_model_restore_boundaries(self):
        self.assertTrue(dpapi_available())
        for change in ("none","same","new","firmware","model","user","topology"):
            with self.subTest(change=change),TemporaryDirectory() as td:
                verify_scenario(self,Path(td),change,native_vault=True)
