"""Repeat the four reported startup boundaries without replacing the full suite."""
import os
import sys
import unittest
from tests.product_browser import BROWSER_SELECTED

CASES = (
    "tests.test_first_run_ux.FirstRunBrowser.test_cancel_add_and_toggle_a_just_saved_device_without_reopening_settings",
    "tests.test_fixed_device_deletion_browser.DeviceDeletionBrowser.test_draft_delete_preserves_unrelated_pending_name_edit",
    "tests.test_device_account_browser.DeviceAccountBrowser.test_existing_session_required_can_be_reentered_after_restart_without_new_run",
    "tests.test_portable_config_browser.PortableBrowser.test_latest_file_during_delayed_status_survives_mount_and_ack_rerender",
)


def main():
    if not BROWSER_SELECTED:
        print("Select installed Edge or explicit Chromium for actual tests.", file=sys.stderr)
        return 1
    os.environ["NC_BROWSER_TELEMETRY_ALL"] = "1"
    suite = unittest.TestSuite()
    for _ in range(3):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromNames(CASES))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.testsRun != 12 or result.skipped:
        print(f"Invalid coverage: {result.testsRun} executed, {len(result.skipped)} skipped; expected 12/0.", file=sys.stderr)
        return 1
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
