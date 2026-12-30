from decimal import Decimal
import unittest

from nc.model_command_metrics import assess_model_command, evaluate_measurement, parse_criteria, parse_measurement
from nc.model_command_policy import ModelKey, extra_command_item


class TypedModelMetricsTests(unittest.TestCase):
    def settings(self, **changes):
        return dict(dict(label="Loss", unit="%", direction="gte", warning="5.1", critical="10"), **changes)

    def test_exact_typed_values_and_both_boundaries(self):
        criteria = parse_criteria(self.settings(direction="이상"))
        self.assertEqual(parse_criteria(criteria.as_dict()), criteria)
        self.assertEqual([evaluate_measurement(v, criteria) for v in ("0", "5.099", "5.1", 10, None)],
                         ["ok", "ok", "warn", "crit", "unknown"])
        lower = parse_criteria(self.settings(label="Supply", unit="dBm", direction="미만", warning=-60, critical=-70))
        self.assertEqual([evaluate_measurement(v, lower) for v in (-60,-61,-70,-71)],
                         ["ok","warn","warn","crit"])
        self.assertEqual(parse_measurement("Supply = -70.125 dBm", label=lower.label, unit=lower.unit), Decimal("-70.125"))

    def test_invalid_thresholds_and_ambiguous_or_unverified_output(self):
        for changes in ({"warning":True},{"critical":"NaN"},{"critical":101},{"warning":"5","critical":"5"},
                        {"direction":"lt"},{"unit":"%\n"},{"direction":[]},{"regex":"anything"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_criteria(self.settings(**changes))
        for raw in ("Other: 0%", "Loss: 0ms", "Loss: 0", "Loss: 0%\nLoss: 5%", "Loss: 0%\nLoss: 0ms",
                    "Loss: 101%", "Loss: NaN%", "Loss: 0%\n--More--", "Loss: 5%, range 10%"):
            with self.subTest(raw=raw):
                self.assertIsNone(parse_measurement(raw,label="Loss",unit="%"))

    def test_actual_assessment_keeps_existing_command_guard_and_info_semantics(self):
        key = ModelKey("BB","comware","5940")
        item = extra_command_item("a"*32, 1, "once")
        def assess(raw, **options):
            args = dict(complete=True, transport_status="success",criteria=self.settings(label="Neighbor rate",unit="pps"))
            return assess_model_command(key,item,"display lldp neighbor-information",raw,{},**dict(args,**options))
        measurement = assess("Neighbor rate: 10.25 pps")
        self.assertEqual((measurement.parsed,measurement.value,measurement.unit,measurement.level),
                         (True,10.25,"pps","crit"))
        self.assertFalse(assess("Other: 10.25 pps").parsed)
        self.assertFalse(assess("Neighbor rate: 10.25 pps",complete=False).parsed)
        self.assertFalse(assess("Neighbor rate: 10.25 pps",transport_status="timeout").parsed)
        self.assertEqual(assess("Neighbor rate: 10.25 pps",criteria=None).level,"info")
        with self.assertRaises(ValueError):
            assess_model_command(key,item,"display lldp neighbor-information; reload","Neighbor rate: 5 pps",{},
                                 complete=True,transport_status="success",criteria=self.settings())
