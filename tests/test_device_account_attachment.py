"""The private vault pointer changes only with an exact saved device revision."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from nc.config import ConfigStore
from nc.store import Store


class VaultAttachment(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(TemporaryDirectory()))
        self.cfg=ConfigStore(root/"settings.json")
        self.cfg.save({"devices":[{"id":"test","host":"192.0.2.1","role":"BB"},
                                  {"id":"neighbor","host":"192.0.2.2","role":"BB"}]})
        self.device, self.neighbor=self.cfg.get()["devices"]
        self.revision=self.cfg.account_target_revision(self.device)
        self.store=Store(root/"observations.sqlite3")
        self.addCleanup(self.store._db.close)

    def active(self):
        return self.store.device_account_attachment(self.device,self.revision)

    def test_exact_attach_replacement_and_detach(self):
        first,second="a"*32,"b"*32
        shared=self.active()
        self.assertEqual((shared.mode,shared.reference),("shared",None))
        self.assertTrue(self.store.replace_device_account_attachment(self.device,self.revision,shared,first))
        saved=self.active()
        self.assertEqual((saved.mode,saved.binding,saved.reference),("vault",shared.binding,first))
        self.assertNotIn(first,repr(saved))
        self.assertFalse(self.store.replace_device_account_attachment(self.device,self.revision,shared,second))
        self.assertTrue(self.store.replace_device_account_attachment(self.device,self.revision,saved,second))
        self.assertEqual(self.active().reference,second)
        self.assertEqual(self.store.device_account_requirement(self.device,self.revision),"vault_required")
        self.assertTrue(self.store.replace_device_account_attachment(self.device,self.revision,self.active(),None))
        self.assertEqual((self.active().mode,self.active().reference),("session",None))
        self.assertEqual(self.store.device_account_requirement(self.neighbor,self.cfg.account_target_revision(self.neighbor)),"shared")

    def test_block_wrong_binding_pending_sqlite_transaction_and_invalid_reference(self):
        state=self.active()
        trials=((dict(self.device,port=2223),self.revision,"e"*32),
                (self.device,"3"*32,"e"*32),(self.device,self.revision,"shared"))
        for device,revision,reference in trials:
            self.assertFalse(self.store.replace_device_account_attachment(device,revision,state,reference))
        self.store._db.execute("BEGIN IMMEDIATE")
        try:
            self.assertFalse(self.store.replace_device_account_attachment(self.device,self.revision,state,"e"*32))
            self.assertTrue(self.store._db.in_transaction)
        finally:
            self.store._db.rollback()
        self.assertEqual(self.active(),state)

    def test_malformed_data_blocks_instead_of_using_another_account(self):
        self.assertTrue(self.store.replace_device_account_attachment(self.device,self.revision,self.active(),"a"*32))
        with self.store._db:
            self.store._db.execute("UPDATE device_account_vault_refs SET target=? WHERE device_id=?",
                                   ("e"*64,self.device["id"]))
        self.assertEqual(self.active().mode,"blocked")
        self.assertEqual(self.store.device_account_requirement(self.device,self.revision),"blocked")
