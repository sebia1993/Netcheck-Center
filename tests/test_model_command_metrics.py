import unittest

from nc.model_command_policy import ModelKey
from nc.model_command_metrics import assess_model_command

MODEL=ModelKey("WLC","aos8","7240XM")
TH={"cpu_warn":75,"cpu_crit":90,"mem_warn":80,"mem_crit":95}


class ModelCommandMetrics(unittest.TestCase):
    def assess(self,item,output,**overrides):
        defaults=dict(complete=True,transport_status="success")
        return assess_model_command(MODEL,item,"show "+item,output,TH,**{**defaults,**overrides})

    def test_true_zero_and_resource_levels_do_not_affect_parse_success(self):
        for v,level in ((0,"ok"),(74.9,"ok"),(75,"warn"),(89.9,"warn"),(90,"crit"),(100,"crit")):
            row=self.assess("cpu",f"user {v}% system 0% idle {100-v:.1f}%")
            self.assertEqual((row.parsed,row.level,row.value),(True,level,v))

    def test_truncated_unit_conflict_or_unattested_missing_are_not_zero(self):
        for item,output,extra in (
            ("cpu","user 5% system 2%",{}),
            ("cpu","user 80% system 15% idle 50%",{}),
            ("cpu","user 0% system 0% idle 100%",{"complete":False}),
            ("cpu","user 0% system 0% idle 100%\n--More--",{}),
            ("memory","Memory (KB): total: 1000, used: 100, free: 800",{}),
            ("memory","total: 10 MB used: 1 KB free: 9 GB",{}),
            ("memory","Memory (MB): total: 1000, used: 100, free: 900",{})):
            row=self.assess(item,output,**extra)
            self.assertEqual((row.parsed,row.level,row.value),(False,"unknown",None))

    def test_command_and_transport_fail_distinct_and_no_raw_text(self):
        for state in ("auth_rejected","timeout","permission_denied"):
            row=self.assess("cpu","fixture-private-raw",transport_status=state)
            self.assertEqual(row.reason,state)
            self.assertNotIn("fixture-private-raw",repr(row))
        with self.assertRaises(ValueError):
            assess_model_command(MODEL,"cpu","show unknown","",TH,complete=True,transport_status="success")

    def test_controller_logs_must_be_actual_parseable_records(self):
        def log(text):return assess_model_command(MODEL,"wlog","show log all",text,TH,complete=True,transport_status="success")
        self.assertFalse(log("arbitrary malformed output, not a log record").parsed)
        self.assertFalse(log("Dec 23 10:00:01 x[1]: <300000> <ALRT> |x| alert\ntruncated unknown line").parsed)
        self.assertTrue(log("Dec 23 10:00:01 x[1]: <300000> <ALRT> |x| alert").parsed)

    def test_memory_zero_kib_is_valid_and_finite(self):
        row=self.assess("memory","Memory (KB): total: 1000, used: 0, free: 1000")
        self.assertEqual((row.parsed,row.level,row.value),(True,"ok",0))
