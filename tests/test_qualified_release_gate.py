"""Offline invariants: live GitHub publication is deliberately not exercised."""
import pathlib
import re
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[1]


class QualifiedReleaseGate(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / ".github/workflows/build-exe.yml").read_text(encoding="utf-8")
        self.script = (ROOT / "tools/publish_qualified_release.ps1").read_text(encoding="utf-8")

    def test_windows_verification_is_manual_and_does_not_publish_by_default(self):
        # Keep the GitHub Actions key "on" as a string even under YAML 1.1.
        workflow = yaml.load(self.workflow, Loader=yaml.BaseLoader)
        self.assertEqual(set(workflow["on"]), {"workflow_dispatch"})
        publish = workflow["on"]["workflow_dispatch"]["inputs"]["publish_release"]
        self.assertEqual(publish["type"], "boolean")
        self.assertEqual(publish["default"], "false")
        self.assertEqual(workflow["jobs"]["build"]["runs-on"], "windows-latest")

    def test_only_qualified_main_dispatch_gets_publish_permission(self):
        build, publish = self.workflow.split("\n  publish:\n", 1)
        self.assertIn("permissions:\n  contents: read", build)
        self.assertNotIn("contents: write", build)
        self.assertNotIn("gh release", build)
        self.assertIn("github.event_name == 'workflow_dispatch'", publish)
        self.assertIn("github.ref == 'refs/heads/main'", publish)
        self.assertIn("inputs.publish_release", publish)
        self.assertIn("needs.build.result == 'success'", publish)
        self.assertIn("needs: build", publish)
        self.assertIn("contents: write", publish)
        self.assertNotIn("exe-latest", self.workflow + self.script)
        self.assertIn("$env:ACCEPTANCE_EVIDENCE.Contains($env:SOURCE_SHA)", build)
        self.assertIn('if ($env:QUALIFIED_RELEASE -ceq "true")', build)

    def test_distinct_tag_is_create_only_and_verified_before_publication(self):
        script = self.script
        self.assertNotRegex(script, r"(?i)--clobber|git push|--method (PATCH|DELETE)")
        self.assertIn('if ($env:GITHUB_EVENT_NAME -cne "workflow_dispatch"', script)
        self.assertIn('$sha -cne $env:GITHUB_SHA', script)
        self.assertIn('$info.version -cne $version -or $info.commit -cne $sha', script)
        positions = [script.index(item) for item in (
            'Get-FileHash $exe', '$info.sha256 -cne $actual', '$file.VersionInfo.Comments -cne $sha',
            '\nAssertCurrentMain\ngh api --method POST', 'gh release create $tag $exe --repo',
            '--verify-tag --draft', 'gh release download', '\nAssertCurrentMain\n$tagSha',
            'gh release edit', 'releases/latest',
        )]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('@($release.assets).Count -ne 1', script)
        self.assertIn('$release.assets[0].digest -ine "sha256:$actual"', script)
        self.assertNotIn('NetcheckCenter_windows.zip', script)

    def test_candidate_metadata_agrees_without_replacing_existing_release_notes(self):
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        version = re.search(r'^VERSION = "([\d.]+)"$', app, re.M).group(1)
        self.assertEqual(version, "1.10.0")
        self.assertIn(f'$version = "{version}"', self.script)
        self.assertIn('$tag = "v$version"', self.script)
        self.assertTrue((ROOT / f"docs/releases/v{version}.md").is_file())
        self.assertTrue((ROOT / "docs/releases/v1.9.1.md").is_file())
        self.assertTrue((ROOT / "docs/releases/v1.6.20.md").is_file())


if __name__ == "__main__":
    unittest.main()
