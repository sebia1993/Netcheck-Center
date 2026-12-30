"""D01--D03/D09--D10: exact typed endpoint, bounded local B preview."""
import unittest

from nc.switch_identity import SwitchIdentity
from nc.switch_registration_review import SwitchRegistrationReview, checked_switch_endpoint


class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.now = 10
        self.version = dict(owner="fixture-owner",config_revision=4,account_revision=8)
        self.first = checked_switch_endpoint("192.0.2.101", None, [])
        self.second = checked_switch_endpoint("192.0.2.102", "2222", [])
        self.identity = SwitchIdentity("aos-s","LAB-SW","Aruba 3810M JL075A","JL075A",None,"verified")
        self.review = SwitchRegistrationReview(clock=lambda:self.now, ttl=30)

    def test_literal_single_address_and_documented_port_only(self):
        self.assertEqual((self.first.host,self.first.port),("192.0.2.101",22))
        self.assertEqual((self.second.host,self.second.port),("192.0.2.102",2222))
        self.assertEqual(checked_switch_endpoint(" 2001:db8::aa ",22,[]).host,"2001:db8::aa")
        for value in ("switch.example", "192.0.2.1/24","192.0.2.1,192.0.2.2","192.0.2.1\n192.0.2.2",
                      "[2001:db8::1]","fe80::1%eth0","::","ff02::1","224.0.0.1","255.255.255.255"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                checked_switch_endpoint(value,None,[])
        for port in (True, 0, 65536, "22/23", 22.0, " 22 ", "００１"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                checked_switch_endpoint(self.first.host,port,[])

    def test_duplicate_canonical_ip_is_refused_for_any_port_without_mutation(self):
        roster = [{"host":"2001:0db8::aa","port":22,"enabled":False}]
        with self.assertRaises(ValueError):
            checked_switch_endpoint("2001:db8::aa",2222,roster)
        with self.assertRaises(ValueError):
            checked_switch_endpoint("192.0.2.1",None,[{"host":"::ffff:192.0.2.1"}])
        self.assertEqual(roster,[{"host":"2001:0db8::aa","port":22,"enabled":False}])

    def test_only_exact_same_preview_can_be_consumed_once(self):
        token = self.review.begin(self.first,**self.version)
        self.assertTrue(self.review.complete(token,self.first,self.identity,**self.version))
        self.assertFalse(self.review.complete(token,self.first,self.identity,**self.version))
        self.assertIsNone(self.review.claim(token,self.first,**dict(self.version,owner="other")))
        self.assertEqual(self.review.claim(token,self.first,**self.version),self.identity)
        self.assertIsNone(self.review.claim(token,self.first,**self.version))

    def test_replaced_cancelled_expired_or_edited_preview_never_publishes(self):
        token = self.review.begin(self.first,**self.version)
        newer = self.review.begin(self.second,**self.version)
        self.assertFalse(self.review.complete(token,self.first,self.identity,**self.version))
        self.assertFalse(self.review.cancel("other"))
        self.assertFalse(self.review.complete(newer,self.second,self.identity,**dict(self.version,config_revision=5)))
        self.assertFalse(self.review.complete(newer,self.second,self.identity,**self.version))
        token = self.review.begin(self.first,**self.version)
        self.assertTrue(self.review.cancel(self.version["owner"]))
        self.assertFalse(self.review.complete(token,self.first,self.identity,**self.version))
        token = self.review.begin(self.first,**self.version)
        self.assertTrue(self.review.complete(token,self.first,self.identity,**self.version))
        self.now += 30
        self.assertIsNone(self.review.claim(token,self.first,**self.version))

    def test_account_revision_port_and_manual_unconfirmed_type_cannot_be_reused(self):
        for change in (dict(config_revision=5),dict(account_revision=9)):
            token = self.review.begin(self.first,**self.version)
            self.assertTrue(self.review.complete(token,self.first,self.identity,**self.version))
            self.assertIsNone(self.review.claim(token,self.first,**dict(self.version,**change)))
            self.assertIsNone(self.review.claim(token,self.first,**self.version))
        token = self.review.begin(self.first,**self.version)
        self.assertTrue(self.review.complete(token,self.first,self.identity,**self.version))
        self.assertIsNone(self.review.claim(token,checked_switch_endpoint(self.first.host,2222,[]),**self.version))
        self.assertIsNone(self.review.claim(token,self.first,**self.version))
        token = self.review.begin(self.first,**self.version)
        self.assertFalse(self.review.complete(token,self.first,SwitchIdentity(),**self.version))
        self.assertIsNone(self.review.claim(token,self.first,**self.version))

    def test_simultaneous_confirm_attempts_claim_only_once(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        token = self.review.begin(self.first,**self.version)
        with self.assertRaises(ValueError):
            self.review.begin(self.second,**dict(self.version,owner="other"))
        self.assertTrue(self.review.complete(token,self.first,self.identity,**self.version))
        barrier = Barrier(4,timeout=2)
        def claim(_):
            barrier.wait()
            return self.review.claim(token,self.first,**self.version)
        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(list(pool.map(claim,range(4))).count(self.identity),1)


class SwitchRegistrationStoreTest(unittest.TestCase):
    def setUp(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from nc.config import ConfigStore
        from nc.switch_identity import SwitchDisplay
        self.path = Path(self.enterContext(TemporaryDirectory())) / "config.json"
        self.store = ConfigStore(self.path)
        self.old = {"name": "Existing", "role": "MM", "host": "192.0.2.10"}
        self.store.save({"devices": [self.old]})
        self.endpoint = checked_switch_endpoint("192.0.2.20", "2222", [])
        self.display = SwitchDisplay(SwitchIdentity("aos-s", "LAB-20", "Aruba 3810M JL075A",
                                                    "JL075A", None, "verified")).edit(label="무선실")
        self.revision = self.store.review_snapshot()[1]

    def test_exact_endpoint_appends_once_and_selected_platform_survives_restart(self):
        from nc.config import ConfigStore
        original = self.store.get()["devices"][0]
        added = self.store.add_reviewed_switch(self.endpoint, self.display, expected_revision=self.revision)
        self.assertEqual((added["host"], added["port"], added["protocol"], added["platform"], added["name"]),
                         ("192.0.2.20", 2222, "ssh", "aos-s", "무선실"))
        self.assertEqual(ConfigStore(self.path).get()["devices"], [original, added])
        with self.assertRaises(ValueError):
            self.store.add_reviewed_switch(self.endpoint, self.display, expected_revision=self.revision)
        with self.assertRaises(ValueError):
            self.store.add_reviewed_switch(self.endpoint, self.display,
                                           expected_revision=self.store.review_snapshot()[1])

    def test_controller_role_observation_persists_and_label_restore_is_cosmetic(self):
        from nc.config import ConfigStore
        from nc.switch_identity import SwitchDisplay
        for i,(role,model) in enumerate((("MM","MM-VA"),("WLC","7240XM")),1):
            endpoint=checked_switch_endpoint(f"192.0.2.{30+i}",22,[])
            observed=SwitchIdentity("aos8",f"LAB-C{i}",model,model,"8.10.0.7","verified",role)
            display=SwitchDisplay(observed).edit(label="Operator label")
            added=self.store.add_reviewed_switch(endpoint,display,expected_revision=self.store.review_snapshot()[1])
            self.assertEqual((added["role"],added["platform"],added["detected_model_label"]),(role,"",model))
            config=self.store.get()
            next(d for d in config["devices"] if d["id"]==added["id"])["restore_detected_hostname"]=True
            self.store.save(config)
            row=next(d for d in ConfigStore(self.path).get()["devices"] if d["id"]==added["id"])
            self.assertEqual(row["name"],f"LAB-C{i}")
            self.assertEqual(row["detected_model_label"],model)

    def test_stale_revision_and_failed_write_leave_existing_roster_unchanged(self):
        from unittest.mock import patch
        updated = self.store.save({"devices": [dict(self.old, name="New name")]})
        old = self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.store.add_reviewed_switch(self.endpoint, self.display, expected_revision=self.revision)
        with patch.object(self.store, "_replace_config", side_effect=OSError("fixture disk failure")):
            with self.assertRaises(OSError):
                self.store.add_reviewed_switch(self.endpoint, self.display,
                                               expected_revision=self.store.review_snapshot()[1])
        self.assertEqual(self.store.get(), updated)
        self.assertEqual(self.path.read_bytes(), old)


class ConfirmSwitchRegistrationTest(unittest.TestCase):
    def setUp(self):
        SwitchRegistrationStoreTest.setUp(self)
        from nc.credentials import Credential, CredentialStore
        from nc.engine import Engine
        self.creds = CredentialStore(persistent=False)
        self.creds.set("shared", Credential("fixture", "not-a-real-password"), False)
        self.engine = Engine(self.store, None, self.creds, None)
        self.version = dict(owner="local-settings-fixture", config_revision=self.revision,
                            account_revision=self.creds.review_shared()[1])
        # Model the result of an already-verified read, without opening a device session.
        self.review = self.engine._switch_review
        self.token = self.review.begin(self.endpoint, **self.version)
        self.assertTrue(self.review.complete(self.token, self.endpoint, self.display.observed, **self.version))

    def confirm(self, **overrides):
        options = dict(owner=self.version["owner"], authorized=lambda: True, label="현장 표시 이름")
        token = overrides.pop("token", self.token)
        return self.engine.confirm_switch_registration(token, self.endpoint, **dict(options, **overrides))

    def test_partial_model_registers_disabled_and_reread_preserves_stop(self):
        from dataclasses import replace
        partial=replace(self.display.observed,status="partial",model_name=None,product_code=None)
        _,body=self.engine.preview_switch_registration(self.endpoint,owner=self.version["owner"],
            authorized=lambda:True,inspect=lambda *_:partial)
        saved=self.confirm(token=body["receipt"])
        self.assertFalse(saved["enabled"])
        self.assertEqual(saved["registration_hold"],"model")
        status,body=self.engine.refresh_registered_switch_display(saved["id"],self.endpoint,
            authorized=lambda:True,inspect=lambda *_:self.display.observed)
        self.assertEqual(status,"updated")
        device=self.store.get()["devices"][-1]
        self.assertFalse(device["enabled"])
        self.assertNotIn("registration_hold",device)

    def test_registration_group_is_saved_with_exact_review(self):
        from nc.config import ConfigStore
        group=self.store.get()["topology"]["groups"][0]["id"]
        added=self.confirm(group_id=group)
        self.assertEqual(self.store.get()["topology"]["membership"][added["id"]],group)
        self.assertEqual(ConfigStore(self.path).get()["topology"]["membership"][added["id"]],group)

    def test_injected_preview_touches_exactly_one_endpoint_and_never_registers(self):
        from unittest.mock import Mock

        probe = Mock(return_value=self.display.observed)
        before=self.store.get()
        status, body=self.engine.preview_switch_registration(self.endpoint,owner=self.version["owner"],
                                                              authorized=lambda:True,inspect=probe)
        self.assertEqual((status,body["detected_hostname"],body["detected_model_label"]),
                         ("review","LAB-20","Aruba 3810M JL075A"))
        self.assertEqual(self.store.get(),before)
        self.assertEqual(probe.call_count,1)
        self.assertIs(probe.call_args.args[0],self.endpoint)
        self.assertNotIn("not-a-real-password",repr(body))
        self.assertIsNone(self.confirm())
        self.assertIsNotNone(self.confirm(token=body["receipt"]))

    def test_preview_never_accepts_late_response_after_account_revision_or_cancel(self):
        for change in ("account","cancel"):
            with self.subTest(change=change):
                before=self.store.get()
                def probe(*_):
                    if change=="account":
                        from nc.credentials import Credential
                        self.creds.set("shared",Credential("another","fixture"),False)
                    else:
                        self.engine._switch_review.cancel(self.version["owner"])
                    return self.display.observed
                status, body=self.engine.preview_switch_registration(self.endpoint,owner=self.version["owner"],
                                                                      authorized=lambda:True,inspect=probe)
                self.assertEqual((status,body),("stale",{}))
                self.assertEqual(self.store.get(),before)
                self.assertFalse(self.engine._admin_busy)

    def test_exact_local_receipt_saves_once_using_observed_platform(self):
        self.assertIsNone(self.confirm(owner="foreign-window"))
        self.assertIsNone(self.confirm(authorized=lambda: 1))
        result = self.confirm()
        self.assertEqual((result["name"], result["platform"]), ("현장 표시 이름", "aos-s"))
        self.assertIsNone(self.confirm())
        self.assertEqual(len(self.store.get()["devices"]), 2)

    def test_shared_account_change_during_review_prevents_commit(self):
        from nc.credentials import Credential
        self.creds.set("shared", Credential("other-fixture", "not-real"), False)
        self.assertIsNone(self.confirm())
        self.assertEqual(len(self.store.get()["devices"]), 1)

    def test_manual_model_persists_without_changing_observed_platform(self):
        from nc.config import ConfigStore
        result = self.confirm(model_label="JL074A 표시용")
        self.assertEqual((result["model_label"], result["platform"]), ("JL074A 표시용", "aos-s"))
        relaunched = ConfigStore(self.path)
        current = relaunched.get()
        added = next(row for row in current["devices"] if row["id"] == result["id"])
        self.assertEqual(added.pop("model_label"), "JL074A 표시용")
        # Older settings forms omit this field; an ordinary save must not discard it.
        carried = relaunched.save(current)
        added = next(row for row in carried["devices"] if row["id"] == result["id"])
        self.assertEqual(added["model_label"], "JL074A 표시용")
        added["model_label"] = None
        restored = next(row for row in relaunched.save(carried)["devices"] if row["id"] == result["id"])
        self.assertNotIn("model_label", restored)
        self.assertEqual(restored["platform"], "aos-s")

    def test_replacing_endpoint_does_not_move_stale_display_label(self):
        result = self.confirm(model_label="이전 스위치")
        cfg = self.store.get()
        entry = next(row for row in cfg["devices"] if row["id"] == result["id"])
        entry["host"] = "192.0.2.200"
        replaced = next(row for row in self.store.save(cfg)["devices"] if row["host"] == "192.0.2.200")
        self.assertNotEqual(result["id"], replaced["id"])
        self.assertNotIn("model_label", replaced)

    def test_local_confirm_keeps_detected_display_value_separate_from_plain_saves(self):
        from nc.config import ConfigStore
        added = self.confirm(model_label="JL074A 표시용")
        self.assertEqual(added["detected_model_label"], "Aruba 3810M JL075A")
        fresh = ConfigStore(self.path)
        snapshot = fresh.get()
        target = next(d for d in snapshot["devices"] if d["id"] == added["id"])
        target["model_label"] = None
        target["detected_model_label"] = "forged display value"
        saved = next(d for d in fresh.save(snapshot)["devices"] if d["id"] == added["id"])
        self.assertNotIn("model_label", saved)
        self.assertEqual(saved["detected_model_label"], "Aruba 3810M JL075A")
        self.assertEqual(saved["platform"], "aos-s")
        self.assertEqual(next(d for d in ConfigStore(self.path).get()["devices"]
                              if d["id"] == added["id"])["detected_model_label"], "Aruba 3810M JL075A")

    def test_restore_detected_hostname_is_scoped_and_preserves_model_override(self):
        from nc.config import ConfigStore
        added = self.confirm(model_label="JL074A 표시용")
        self.assertEqual(added["detected_hostname"], "LAB-20")
        fresh = ConfigStore(self.path)
        snapshot = fresh.get()
        target = next(d for d in snapshot["devices"] if d["id"] == added["id"])
        target.update(detected_hostname="forged-name", restore_detected_hostname=True)
        saved = next(d for d in fresh.save(snapshot)["devices"] if d["id"] == added["id"])
        self.assertEqual((saved["name"], saved["detected_hostname"], saved["model_label"], saved["platform"]),
                         ("LAB-20", "LAB-20", "JL074A 표시용", "aos-s"))
        self.assertNotIn("restore_detected_hostname", saved)
        changed = fresh.get()
        target = next(d for d in changed["devices"] if d["id"] == added["id"])
        target.update(host="192.0.2.200", restore_detected_hostname=True)
        with self.assertRaises(ValueError):
            fresh.save(changed)
        self.assertEqual(fresh.get()["devices"][-1], saved)

    def test_restore_without_detected_hostname_uses_same_switch_ip(self):
        self.store.save({"devices": [{"name": "Alias", "role": "BB",
                                     "host": "192.0.2.68", "model_label": "Label"}]})
        candidate = self.store.get()
        candidate["devices"][0]["restore_detected_hostname"] = True
        device = self.store.save(candidate)["devices"][0]
        self.assertEqual((device["name"], device["model_label"]), ("192.0.2.68", "Label"))
        self.assertNotIn("detected_hostname", device)

    def test_running_check_blocks_confirm_without_consuming_local_receipt(self):
        self.engine.running = True
        self.assertIsNone(self.confirm())
        self.assertEqual(len(self.store.get()["devices"]), 1)
        self.engine.running = False
        self.assertIsNotNone(self.confirm())

    def test_registered_reread_is_one_bound_probe_and_preserves_manual_values(self):
        from dataclasses import replace
        from unittest.mock import Mock

        target=self.confirm()
        original=self.store.get()["devices"][0]
        probe=Mock(return_value=replace(self.display.observed,hostname="LAB-NEW"))
        result=self.engine.refresh_registered_switch_display(target["id"],self.endpoint,
            authorized=lambda:True,inspect=probe)
        self.assertEqual(result,("updated",{"device_id":target["id"],"detected_hostname":"LAB-NEW",
                                          "detected_model_label":"Aruba 3810M JL075A"}))
        probe.assert_called_once()
        self.assertEqual(probe.call_args.args[0],self.endpoint)
        roster=self.store.get()["devices"]
        self.assertEqual(roster[0],original)
        self.assertEqual((roster[-1]["name"],roster[-1]["platform"]),("현장 표시 이름","aos-s"))
        self.assertNotIn("not-a-real-password",repr(result))

    def test_model_evidence_is_not_a_saved_display_label_or_old_account(self):
        from dataclasses import replace
        from unittest.mock import patch
        from nc.credentials import Credential

        measured = replace(self.display.observed, version="KB.16.11.0010")
        with patch("nc.engine.time.monotonic", return_value=100) as clock:
            status, preview = self.engine.preview_switch_registration(self.endpoint, owner=self.version["owner"],
                authorized=lambda:True, inspect=lambda *_:measured)
            self.assertEqual(status,"review")
            target = self.confirm(token=preview["receipt"],model_label="Aruba 3810M JL074A")
            id_ = target["id"]
            self.assertEqual(self.engine.reviewed_command_model(id_).key.model, "JL075A")
            self.assertIsNone(self.engine.reviewed_command_model("different-device"))
            clock.return_value = 1001
            self.assertIsNone(self.engine.reviewed_command_model(id_))
            self.engine.refresh_registered_switch_display(id_, self.endpoint,
                authorized=lambda:True, inspect=lambda *_:measured)
            self.assertIsNotNone(self.engine.reviewed_command_model(id_))
            result, body = self.engine.refresh_registered_switch_display(id_, self.endpoint,
                authorized=lambda:True, inspect=lambda *_:replace(self.display.observed, version=None))
            self.assertEqual(result, "updated")
            self.assertNotIn("firmware", body)
            self.assertIsNone(self.engine.reviewed_command_model(id_))
            self.engine.refresh_registered_switch_display(id_, self.endpoint,
                authorized=lambda:True, inspect=lambda *_:measured)
            self.assertIsNotNone(self.engine.reviewed_command_model(id_))
            self.creds.set("shared",Credential("different","fixture"),False)
            self.assertIsNone(self.engine.reviewed_command_model(id_))

    def test_registered_reread_rejects_stale_and_refuses_other_targets(self):
        from dataclasses import replace
        from unittest.mock import Mock
        from nc.credentials import Credential

        target=self.confirm()
        probe=Mock(return_value=self.display.observed)
        before=self.store.path.read_bytes()
        for id_,endpoint,approved in ((target["id"],checked_switch_endpoint("192.0.2.21",22,()),True),
                                      ("not-registered",self.endpoint,True),(target["id"],self.endpoint,False)):
            status,_=self.engine.refresh_registered_switch_display(id_,endpoint,
                authorized=lambda:approved,inspect=probe)
            self.assertNotEqual(status,"updated")
            self.assertEqual(self.store.path.read_bytes(),before)
        probe.assert_not_called()

        def change_account(*_):
            self.creds.set("shared",Credential("other","fixture-only"),False)
            return replace(self.display.observed,hostname="LATE")

        self.assertEqual(self.engine.refresh_registered_switch_display(target["id"],self.endpoint,
            authorized=lambda:True,inspect=change_account),("stale",{}))
        self.assertEqual(self.store.path.read_bytes(),before)
        self.assertFalse(self.engine._admin_busy)
        approved = [True]
        def revoke(*_):
            approved[0] = False
            return replace(self.display.observed,hostname="REVOKED")
        self.assertEqual(self.engine.refresh_registered_switch_display(target["id"],self.endpoint,
            authorized=lambda:approved[0],inspect=revoke),("stale",{}))
        self.assertEqual(self.store.path.read_bytes(),before)

    def test_registered_reread_refuses_uncertain_or_changed_model_without_storage(self):
        from dataclasses import replace
        from unittest.mock import Mock

        target=self.confirm()
        before=self.store.path.read_bytes()
        for reply,status in (("timeout","timeout"),
                             (replace(self.display.observed,status="partial"),"unverified"),
                             (replace(self.display.observed,model_name="Aruba 3810M JL074A",
                                      product_code="JL074A"),"recheck_required")):
            self.assertEqual(self.engine.refresh_registered_switch_display(target["id"],self.endpoint,
                authorized=lambda:True,inspect=Mock(return_value=reply)),(status,{}))
            self.assertEqual(self.store.path.read_bytes(),before)
