"""Offline sample checks must never turn missing/unparsed input into a health pass."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "check_field_samples.py"
FIXTURES = ROOT / "tests" / "fixtures"
REQUIRED = {
    "comware": {"version": "comware_version.txt", "cpu": "comware_cpu_summary.txt",
                "memory": "comware_mem_summary.txt", "interface": "comware_interface_brief.txt"},
    "aos-s": {"version": "aoss_show_system.txt", "cpu": "aoss_show_cpu.txt",
              "interface": "aoss_interfaces_brief.txt"},
    "mm": {"version": "aos8_version.txt", "cpu": "aos8_show_cpu.txt",
           "memory": "aos8_memory.txt", "switches": "mm_show_switches_normal.txt"},
    "wlc": {"version": "aos8_version.txt", "cpu": "aos8_show_cpu.txt", "memory": "aos8_memory.txt"},
}


class FieldSamples(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="field sample tests ")
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)

    def sample(self, name, text, encoding="utf-8"):
        path = self.temp / name
        path.write_text(text, encoding=encoding)
        return path

    def required(self, profile):
        return {key: FIXTURES / name for key, name in REQUIRED[profile].items()}

    def invoke(self, profile, samples=None, extra=()):
        command = [sys.executable, str(SCRIPT), "--profile", profile, "--json", *extra]
        for key, path in (samples or {}).items():
            command.extend(["--sample", f"{key}={path}"])
        return subprocess.run(command, cwd=self.temp, capture_output=True, text=True,
                              encoding="utf-8", timeout=15,
                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1"))

    def report(self, result):
        self.assertTrue(result.stdout.startswith("{"), result.stderr or result.stdout)
        report = json.loads(result.stdout)
        return report, {row["id"]: row for row in report["commands"]}

    def test_known_required_fixtures_are_partial_compatibility_examples(self):
        for profile, required, optional in (("comware", 4, 8), ("aos-s", 3, 7), ("mm", 4, 1), ("wlc", 3, 7)):
            with self.subTest(profile=profile):
                result = self.invoke(profile, self.required(profile))
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                report, rows = self.report(result)
                self.assertEqual(report["status"], "partial")
                self.assertEqual(report["coverage"]["required_recognized"], required)
                self.assertEqual(report["coverage"]["optional_not_supplied"], optional)
                self.assertTrue(all(rows[key]["status"] == "recognized" for key in REQUIRED[profile]))
                self.assertNotIn("health", report)

    def test_missing_required_commands_are_nonzero_and_visible(self):
        result = self.invoke("comware", {"cpu": FIXTURES / "comware_cpu_summary.txt"})
        self.assertEqual(result.returncode, 1, result.stderr)
        report, rows = self.report(result)
        self.assertEqual(report["coverage"]["required_recognized"], 1)
        for key in ("version", "memory", "interface"):
            self.assertEqual(rows[key]["status"], "incomplete")
        self.assertEqual(rows["power"]["status"], "not-supplied")

    def test_empty_malformed_or_paged_required_output_never_passes(self):
        for text, status in (("", "incomplete"), ("private-output-token", "unrecognized"),
                             ("6% in last 1 minute\n---- More ----", "incomplete"),
                             ("% Unrecognized command found at '^' position.", "unrecognized")):
            with self.subTest(status=status, text=text[:20]):
                samples = self.required("comware")
                samples["cpu"] = self.sample("private-device-name.txt", text)
                result = self.invoke("comware", samples)
                self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
                _, rows = self.report(result)
                self.assertEqual(rows["cpu"]["status"], status)
                self.assertNotIn("private-output-token", result.stdout)
                self.assertNotIn("private-device-name", result.stdout)
                self.assertNotIn(str(self.temp), result.stdout)

    def test_partial_version_and_switch_rows_fail(self):
        cases = (("wlc", "version", "ArubaOS (MODEL: Aruba7240XM), Version 8.10.0.7\n"),
                 ("mm", "switches", "IP Address     Status\n----------     ------\n192.0.2.1\n"))
        for profile, command, body in cases:
            with self.subTest(profile=profile, command=command):
                samples = self.required(profile)
                samples[command] = self.sample(command + ".txt", body)
                result = self.invoke(profile, samples)
                self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
                _, rows = self.report(result)
                self.assertIn(rows[command]["status"], ("unrecognized", "incomplete"))

    def test_unused_feature_is_distinct_from_empty_or_malformed_table(self):
        header = "Router ID       Address         State\n"
        cases = (("OSPF is not configured\n", "recognized-unused", 0),
                 (header, "incomplete", 1),
                 (header + "192.0.2.1 192.0.2.2 UNREADABLE\n", "unrecognized", 1))
        for body, status, code in cases:
            with self.subTest(status=status):
                samples = self.required("comware")
                samples["ospf"] = self.sample("ospf.txt", body)
                result = self.invoke("comware", samples)
                self.assertEqual(result.returncode, code, result.stderr + result.stdout)
                _, rows = self.report(result)
                self.assertEqual(rows["ospf"]["status"], status)

    def test_cluster_requires_membership_and_per_controller_load(self):
        samples = self.required("wlc")
        missing = self.invoke("wlc", samples, ("--cluster",))
        self.assertEqual(missing.returncode, 1, missing.stderr)
        _, rows = self.report(missing)
        self.assertEqual(rows["membership"]["status"], "incomplete")
        self.assertEqual(rows["load"]["status"], "incomplete")
        samples.update(membership=FIXTURES / "group_membership_7240xm.txt", load=FIXTURES / "cluster_load_normal.txt")
        result = self.invoke("wlc", samples, ("--cluster",))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        report, _ = self.report(result)
        self.assertEqual(report["coverage"]["required_recognized"], 5)
        samples["load"] = self.sample("load.txt", "Total: Active Clients 0\n")
        result = self.invoke("wlc", samples, ("--cluster",))
        self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
        _, rows = self.report(result)
        self.assertEqual(rows["load"]["status"], "incomplete")

    def test_incomplete_vrrp_block_is_not_a_recognized_group(self):
        samples = self.required("wlc")
        samples["vrrp"] = self.sample("vrrp.txt", "Virtual Router 1:\n    Description\n")
        result = self.invoke("wlc", samples)
        self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
        _, rows = self.report(result)
        self.assertEqual(rows["vrrp"]["status"], "incomplete")

    def test_optional_supplied_malformed_output_is_nonzero(self):
        samples = self.required("aos-s")
        samples["power"] = self.sample("power.txt", "format not recognized\n")
        result = self.invoke("aos-s", samples)
        self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
        _, rows = self.report(result)
        self.assertEqual(rows["power"]["status"], "unrecognized")

    def test_empty_confirmation_is_limited_to_known_filtered_commands(self):
        samples = self.required("wlc")
        samples["ap"] = self.sample("ap.txt", "")
        result = self.invoke("wlc", samples)
        self.assertEqual(result.returncode, 1, result.stderr)
        result = self.invoke("wlc", samples, ("--empty-ok", "ap"))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        _, rows = self.report(result)
        self.assertEqual(rows["ap"]["status"], "recognized-empty")
        samples.pop("ap")
        samples["wlog"] = self.sample("wlog.txt", "")
        result = self.invoke("wlc", samples, ("--empty-ok", "wlog"))
        self.assertEqual(result.returncode, 2)

    def test_unmatched_log_groups_do_not_make_arbitrary_text_recognized(self):
        samples = self.required("wlc")
        samples["wlog"] = self.sample("wlog.txt", "unparsed text with no alerts\n")
        result = self.invoke("wlc", samples)
        self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
        samples["wlog"] = self.sample("wlog.txt", "Nov 10 10:00:00 stm[1]: <501106> <NOTI> |stm| synthetic event\n")
        result = self.invoke("wlc", samples)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_preserved_unparsed_log_lines_are_not_recognized_records(self):
        for profile, fixture in (("comware", "comware_logbuffer_reverse.txt"), ("aos-s", "aoss_logging_r.txt")):
            samples = self.required(profile)
            valid = (FIXTURES / fixture).read_text(encoding="utf-8")
            for body in ("% private unknown output\n", valid + "\n% private unknown output\n"):
                with self.subTest(profile=profile, mixed=body != "% private unknown output\n"):
                    samples["log"] = self.sample("log.txt", body)
                    result = self.invoke(profile, samples)
                    self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
                    _, rows = self.report(result)
                    self.assertIn(rows["log"]["status"], ("unrecognized", "incomplete"))
                    self.assertNotIn("private unknown output", result.stdout)

    def test_mixed_valid_and_unparsed_ospf_rows_are_incomplete(self):
        for profile, fixture in (("comware", "comware_ospf.txt"), ("aos-s", "aoss_ospf.txt")):
            with self.subTest(profile=profile):
                samples = self.required(profile)
                body = (FIXTURES / fixture).read_text(encoding="utf-8")
                samples["ospf"] = self.sample("ospf.txt", body + "\n192.0.2.250 192.0.2.251 BADSTATE Vlan250\n")
                result = self.invoke(profile, samples)
                self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
                _, rows = self.report(result)
                self.assertEqual(rows["ospf"]["status"], "incomplete")

    def test_bom_spaces_and_inputs_are_preserved_without_generated_files(self):
        samples = self.required("comware")
        samples["version"] = self.sample("sanitized version with spaces.txt",
                                         (FIXTURES / "comware_version.txt").read_text(encoding="utf-8"), "utf-8-sig")
        before = {p.name: p.read_bytes() for p in self.temp.iterdir()}
        result = self.invoke("comware", samples)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual({p.name: p.read_bytes() for p in self.temp.iterdir()}, before)

    def test_read_failure_and_invalid_encoding_do_not_echo_paths(self):
        samples = self.required("comware")
        samples["cpu"] = self.temp / "private-missing-host.txt"
        for missing in (True, False):
            with self.subTest(missing=missing):
                if not missing:
                    samples["cpu"].write_bytes(b"\xff\xfeinvalid utf8")
                result = self.invoke("comware", samples)
                self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
                _, rows = self.report(result)
                self.assertEqual(rows["cpu"]["status"], "incomplete")
                self.assertNotIn("private-missing-host", result.stdout + result.stderr)

    def test_invalid_mapping_and_cluster_profile_are_rejected(self):
        for extra, reason in ((("--sample", "no-such-command=private.txt"), "unknown command ID"),
                              (("--cluster",), "--cluster is only valid"),
                              (("--sample", "cpu=a.txt", "--sample", "cpu=b.txt"), "duplicate sample ID")):
            with self.subTest(extra=extra):
                result = self.invoke("comware", extra=extra)
                self.assertEqual(result.returncode, 2)
                self.assertIn(reason, result.stderr)

    def test_high_cpu_is_recognized_without_a_health_verdict(self):
        samples = self.required("wlc")
        samples["cpu"] = self.sample("cpu.txt", "user 98% system 1% idle 1%\n")
        result = self.invoke("wlc", samples)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        _, rows = self.report(result)
        self.assertEqual(rows["cpu"]["status"], "recognized")

    def test_command_listing_exposes_real_fallbacks_and_cluster_requirements(self):
        result = self.invoke("comware", extra=("--list-commands",))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        _, rows = self.report(result)
        self.assertEqual(rows["cpu"]["commands"], ["show cpu summary", "display cpu-usage summary", "display cpu-usage"])
        self.assertTrue(rows["cpu"]["required"])
        self.assertFalse(rows["ospf"]["required"])
        result = self.invoke("wlc", extra=("--cluster", "--list-commands"))
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        _, rows = self.report(result)
        self.assertTrue(rows["membership"]["required"])
        self.assertFalse(rows["ap_load"]["required"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
