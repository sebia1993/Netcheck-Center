"""Privacy and assertion-preservation checks for diagnostic-only helpers."""
import contextlib
import io
import json
import unittest
from unittest.mock import Mock

from tests.browser_telemetry import BrowserTelemetry, browser_telemetry, route_label
from tests.product_browser import BROWSER_SELECTED, launch_options


class BrowserTelemetryTests(unittest.TestCase):
    def test_route_and_failure_labels_do_not_record_payloads(self):
        self.assertEqual(route_label("http://private-user:private-token@localhost/api/state?secret=secret-value"),
                         "/api/state")
        self.assertEqual(route_label("http://localhost/api/private-path-secret"), "other")
        trace = BrowserTelemetry(Mock(), ("#addDev",))
        request = Mock(url="http://localhost/api/state?secret=secret-value",
                       method="GET", failure="unexpected-secret")
        trace.request(request)
        trace.failed(request)
        serialized = json.dumps(list(trace.events))
        self.assertIn('"reason": "other"', serialized)
        self.assertNotIn("secret", serialized)
        self.assertNotIn("localhost", serialized)
        with self.assertRaises(ValueError):
            BrowserTelemetry(Mock(), ("[value=secret]",))

    def test_telemetry_preserves_original_assertion_when_snapshot_unavailable(self):
        page = Mock()
        page.evaluate.side_effect = RuntimeError("private-token")
        output = io.StringIO()
        with contextlib.redirect_stderr(output), self.assertRaisesRegex(AssertionError, "original"):
            with browser_telemetry(page, ("#addDev",)):
                raise AssertionError("original")
        self.assertIn("snapshotUnavailable", output.getvalue())
        self.assertNotIn("private-token", output.getvalue())
        self.assertEqual(page.remove_listener.call_count, 7)

    @unittest.skipUnless(BROWSER_SELECTED, "Use actual browser")
    def test_real_dom_failure_preserves_event_sequence_without_content(self):
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw, pw.chromium.launch(**launch_options()) as browser:
            page = browser.new_page()
            output = io.StringIO()
            with contextlib.redirect_stderr(output), self.assertRaisesRegex(AssertionError, "original"):
                with browser_telemetry(page, ("#addDev",)):
                    page.goto("about:blank")
                    page.evaluate("""() => {
                        document.body.innerHTML=`<div class="tabs"><button data-tab="settings"
                          aria-selected="true">private-label</button></div><section id="tab-settings">
                          <input value="not-for-log"></section>`;
                    }""".replace('\n',''))
                    page.evaluate("() => { setTimeout(() => { throw new TypeError('private-message'); }, 0); }")
                    page.wait_for_event("pageerror")
                    raise AssertionError("original")
            evidence = output.getvalue()
            for secret in ("private-label", "not-for-log", "private-message", "about:blank"):
                self.assertNotIn(secret, evidence)
            report = json.loads(evidence.split("NC_BROWSER_TELEMETRY ", 1)[1])
            self.assertEqual(report["dom"]["current"]["selected"], "settings")
            self.assertEqual(report["dom"]["current"]["counts"]["#addDev"], 0)
            self.assertTrue(any(e["kind"] == "pageerror" for e in report["events"]))
