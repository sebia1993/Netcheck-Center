"""Synthetic policy tests; no transport or persisted config mutation."""
from dataclasses import replace
import unittest

from nc.commands import commands_for
from nc.model_command_policy import ModelKey, checked_model_command, with_model_override


class ModelCommandPolicy(unittest.TestCase):
    def test_verified_model_role_os_item_and_exact_query_only(self):
        wlc = ModelKey("WLC", "aos8", "7240XM")
        self.assertEqual(checked_model_command(wlc, "cpu", " SHOW   CPULOAD "), "show cpuload")
        for key, item, text in (
            (ModelKey("MM","aos8","7240XM"), "cpu", "show cpuload"),
            (ModelKey("WLC","aos8",""), "cpu", "show cpuload"),
            (ModelKey("WLC","aos-s","7240XM"), "cpu", "show cpuload"),
            (wlc, "memory", "show cpuload"),
            (wlc, "cpu", "show cpuload extra"),
            (wlc, "cpu", "show cpuload | include user"),
            (wlc, "cpu", "show cpu\nshow memory"),
            (wlc, "cpu", "show\tcpu"),
            (wlc, "cpu", "show cpuload\x00"),
            (wlc, "cpu", "ｓｈｏｗ cpu"),
        ):
            with self.subTest(key=key,item=item,text=text), self.assertRaises(ValueError):
                checked_model_command(key,item,text)

    def test_no_override_is_identity_and_changing_one_model_preserves_every_other_spec(self):
        base = tuple(commands_for("WLC"))
        lab = ModelKey("WLC", "aos8", "7240XM")
        other = ModelKey("WLC", "aos8", "7210")
        self.assertIs(with_model_override(base,lab,lab,None,None),base)
        self.assertIs(with_model_override(base,other,lab,"cpu","show cpuload"),base)
        self.assertIs(with_model_override(base,None,lab,"cpu","show cpuload"),base)
        idx = next(i for i,s in enumerate(base) if s.id=="cpu")
        changed = with_model_override(base,lab,lab,"cpu","show cpuload")
        self.assertEqual(changed[:idx]+changed[idx+1:],base[:idx]+base[idx+1:])
        self.assertEqual(changed[idx],replace(base[idx],commands=("show cpuload",)))
        self.assertEqual(base[idx].commands,("show cpu","show cpuload"))
        with self.assertRaises(ValueError):
            with_model_override(base+(base[idx],),lab,lab,"cpu","show cpuload")

    def test_existing_nonresource_commands_are_editable_without_arbitrary_pipes(self):
        from nc.model_command_policy import editable_model_items
        bb=ModelKey("BB","comware","5940")
        self.assertTrue({"power","interface","ospf","vrrp","log","crc"}.issubset({i["item"] for i in editable_model_items(bb)}))
        self.assertEqual(checked_model_command(bb,"vrrp","show vrrp"),"show vrrp")
        with self.assertRaises(ValueError):checked_model_command(bb,"ospf","display ospf peer | include Full")
        with self.assertRaises(ValueError):checked_model_command(bb,"version","display version")
        with self.assertRaises(ValueError):checked_model_command(bb,"ifnet","show logbuffer reverse | inc IFNET")
        from nc.model_command_metrics import assess_model_command
        self.assertFalse(assess_model_command(bb,"ospf","display ospf peer","unrelated result",{},complete=True,transport_status="success").parsed)
        self.assertTrue(assess_model_command(bb,"power","display power","PowerID State\n1 Normal",{},complete=True,transport_status="success").parsed)

    def test_3810m_shared_memory_stays_unmodified(self):
        switch = ModelKey("BB","aos-s","JL075A")
        self.assertEqual(checked_model_command(switch,"cpu","show cpu"), "show cpu")
        with self.assertRaises(ValueError):
            checked_model_command(switch,"memory","show system")
        ff = ModelKey("BB","comware","5940")
        self.assertEqual(checked_model_command(ff,"memory","display memory"), "display memory")

    def test_exact_live_observation_omits_ambiguous_conflicting_and_stale_peers(self):
        from nc.model_command_policy import bind_verified_model, exact_model_group

        def model(device, observed, firmware="8.10.0.10 LSR", evidence=True):
            return bind_verified_model(device, device[0]*32,role="WLC",platform="aos8",
                                       observed_model=observed,firmware=firmware,evidence_complete=evidence)
        tested = model("a1","Aruba7240XM")
        same = model("b1","7240xm", "8.10.0.11 LSR")
        conflict = model("c1","Aruba 7240XM")
        replaced = model("d1","7240XM")
        other = model("e1","7210")
        current = {"a1":"a"*32,"b1":"b"*32,"c1":"c"*32,"d1":"f"*32,"e1":"e"*32}
        self.assertEqual(exact_model_group((tested,same,conflict,model("c1","7220"),
            replaced,other),tested=tested,current_registrations=current),(tested,same))
        self.assertNotEqual(tested.firmware,same.firmware)
        self.assertEqual(exact_model_group((tested,same,model("a1","7220")),
                                           tested=tested,current_registrations=current),())
        self.assertIsNone(model("f1","Aruba7240XM",evidence=False))
        self.assertIsNone(model("f1","WLC lab 7240XM"))
        self.assertIsNone(model("f1","Aruba7240XM",firmware=""))

    def test_5940_submodels_do_not_inherit_each_others_approval(self):
        from nc.model_command_policy import bind_verified_model, exact_model_group

        one,two = (bind_verified_model(label,"b"*32,role="BB",platform="comware",
                        observed_model=f"HPE FF 5940-{suffix}",firmware="7.1.070 R2702P01",
                        evidence_complete=True) for label,suffix in
                        (("lab-one","32QSFP+"),("lab-two","48SFP+")))
        self.assertNotEqual(one.key,two.key)
        self.assertEqual(checked_model_command(one.key,"memory","display memory"),"display memory")
        self.assertEqual(exact_model_group((one,two),tested=one,
                         current_registrations={one.device_id:one.registration,two.device_id:two.registration}),(one,))

class FF5945ModelIdentity(unittest.TestCase):
    def test_two_observed_comware_variants_are_separate(self):
        from nc.model_command_policy import bind_verified_model
        models=[]
        for label in ("HPE FF 5945 4-slot","HPE FF 5945 48SFP28 8QSFP28"):
            proof=bind_verified_model("fixture","a"*32,role="BB",platform="comware",
                observed_model=label,firmware="7.1",evidence_complete=True)
            self.assertIsNotNone(proof)
            models.append(proof.key.model)
        self.assertNotEqual(*models)
        self.assertIsNone(bind_verified_model("fixture","a"*32,role="BB",platform="comware",
            observed_model="HPE FF 5945 4-slot",firmware="7.1",evidence_complete=False))
