"""D04: read-only product identity with synthetic command output."""
import unittest

from nc.switch_identity import SwitchIdentity, parse_switch_identity


AOS = ("RAM and Flash - System Memory Information\nSystem Name\n: LAB-SW-01\n"
       "Member :1\nProduct SKU\n: JL075A\nFlash Size : 1 GB\nRAM Size : 4 GB\n")
COMWARE = ("HPE Comware Software, Version 7.1.070, Release 2702P01\n"
           "HPE FF 5940-32QSFP+ Switch uptime is 0 weeks, 0 days\n")


class SwitchIdentityTests(unittest.TestCase):
    def test_aos_confirmed_model_and_separate_version(self):
        r = parse_switch_identity(aos_memory=AOS, aos_system="Software revision : KB.16.10.0027")
        self.assertEqual((r.platform, r.hostname, r.product_code, r.version, r.status),
                         ("aos-s", "LAB-SW-01", "JL075A", "KB.16.10.0027", "verified"))
        self.assertEqual(r.model_name, "Aruba 3810M JL075A")
        self.assertEqual(parse_switch_identity(aos_memory=AOS.replace("JL075A", "J9779A")).model_name, "J9779A")

    def test_comware_only_takes_explicit_name(self):
        r = parse_switch_identity(comware_version="<not-an-identity>display version\n" + COMWARE,
                                  comware_name="display current-configuration | include sysname\nsysname LAB-CW-01")
        self.assertEqual((r.platform, r.hostname, r.version, r.model_name, r.status),
                         ("comware", "LAB-CW-01", "7.1.070 R2702P01", "HPE FF 5940-32QSFP+", "verified"))
        r = parse_switch_identity(comware_version=COMWARE, comware_name="<not-an-identity>")
        self.assertEqual((r.hostname, r.status), (None, "partial"))

    def test_mixed_or_incomplete_aos_members_do_not_establish_a_model(self):
        for extra, status in (("Member :2\nProduct SKU : JL074A\n", "ambiguous"),
                              ("Member :2\n", "partial"),
                              ("Member :2\nProduct SKU : JL075A\n", "verified"),
                              ("Member :1\nProduct SKU : JL075A\n", "partial"),
                              ("\n-- MORE --\n", "partial")):
            with self.subTest(extra=extra):
                r = parse_switch_identity(aos_memory=AOS+extra)
                self.assertEqual(r.status, status)
                self.assertEqual(r.product_code, "JL075A" if status == "verified" else None)
                self.assertEqual(r.hostname, "LAB-SW-01")

    def test_conflicting_or_unsupported_data_never_confirms_identity(self):
        for kw in (dict(aos_memory="Product SKU : JL075A\nSystem Name : lab"),
                   dict(aos_memory=AOS, comware_version=COMWARE),
                   dict(comware_version="Version 9.1\nHPE Fake uptime is 1 minute"),
                   dict(comware_version=COMWARE+"HPE FF 5940-48SFP+ Switch uptime is 1 minute\n"),
                   dict(aos_memory=AOS+"\nAccess denied\n")):
            with self.subTest(kw=kw):
                r = parse_switch_identity(**kw)
                self.assertNotEqual(r.status, "verified")
                self.assertIsNone(r.product_code)
                self.assertIsNone(r.model_name)

    def test_vendor_fields_require_complete_and_unambiguous_data(self):
        r = parse_switch_identity(aos_memory=AOS+"System Name : OTHER\n")
        self.assertEqual((r.status, r.hostname), ("partial", None))
        r = parse_switch_identity(comware_version=COMWARE, comware_name="sysname LAB\nsysname OTHER")
        self.assertEqual((r.status, r.hostname), ("partial", None))
        self.assertEqual(parse_switch_identity(aos_memory="x"*66000).status, "unknown")


class SwitchDisplayTests(unittest.TestCase):
    def test_independent_cosmetic_choices_never_establish_a_different_model(self):
        from nc.switch_identity import SwitchDisplay, merge_switch_identity
        original = parse_switch_identity(aos_memory=AOS)
        saved = SwitchDisplay(original)
        alias = saved.edit(label="Wireless Room",model_label="JL074A")
        self.assertEqual((alias.label,alias.model_label),("Wireless Room","JL074A"))
        self.assertEqual(alias.model_basis,("aos-s","JL075A"))
        fresh = merge_switch_identity(alias,parse_switch_identity(aos_memory=AOS.replace("LAB-SW-01","renamed")))
        self.assertEqual(fresh.edit(label=None).display_name("192.0.2.1"),"renamed")
        self.assertEqual(fresh.edit(label=None).model_label,"JL074A")
        self.assertEqual(fresh.edit(model_label=None).display_model(),"Aruba 3810M JL075A")
        self.assertEqual(fresh.edit(model_label=None).label,"Wireless Room")

    def test_partial_observation_keeps_prior_values_but_holds_custom_models(self):
        from nc.switch_identity import SwitchDisplay, merge_switch_identity
        original = SwitchDisplay(parse_switch_identity(aos_memory=AOS))
        timeout = merge_switch_identity(original,SwitchIdentity())
        self.assertEqual(timeout.display_name("192.0.2.1"),"LAB-SW-01")
        self.assertEqual(timeout.display_model(),"Aruba 3810M JL075A")
        self.assertIsNone(timeout.model_basis)
        replaced = merge_switch_identity(original,parse_switch_identity(aos_memory=AOS.replace("JL075A","JL074A")))
        self.assertEqual(replaced.display_model(),"Aruba 3810M JL074A")
        self.assertTrue(replaced.model_changed)
        self.assertIsNone(replaced.model_basis)
        replay = merge_switch_identity(replaced,parse_switch_identity(aos_memory=AOS.replace("JL075A","JL074A")))
        self.assertTrue(replay.model_changed)
        self.assertIsNone(replay.model_basis)
