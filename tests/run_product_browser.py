"""CI entry point: exact registered product browser cases, with no skip allowed."""
import sys
import unittest

from tests.product_browser import BROWSER_SELECTED


def main():
    if not BROWSER_SELECTED:
        print("Select installed Edge (NC_TEST_EDGE=1) or NC_TEST_CHROMIUM.", file=sys.stderr)
        return 1
    suite = unittest.defaultTestLoader.loadTestsFromNames([
        "tests.test_device_account_browser",
        "tests.test_first_run_ux.FirstRunBrowser",
        "tests.test_inspection_journey.InspectionJourney",
        "tests.test_drawer_console.DrawerConsoleBrowser",
        "tests.test_menu_journey.MenuJourney",
        "tests.test_installed_web.LocalBrowser",
        "tests.test_ack_navigation_browser",
        "tests.test_settings_exit_browser",
        "tests.test_search_refresh_browser",
        "tests.test_visual_comparison.VisualComparison",
        "tests.test_bulk_journey.BulkJourney",
        "tests.test_model_command_browser",
        "tests.test_model_command_open_browser",
        "tests.test_switch_temporary_account.TemporarySwitchAccountTests.test_browser_temporary_flow",
        "tests.test_ifnet_history.IfnetHistoryTests.test_actual_browser_ifnet_row_detail_confirm_no_ssh",
        "tests.test_engine_execution_modes.EngineExecutionModeTests.test_actual_browser_draft_trial_and_apply_extra_command",
        "tests.test_engine_execution_modes.EngineExecutionModeTests.test_actual_browser_mode_save_manual_modal_cancel_and_one_shot",
        "tests.test_engine_execution_modes.EngineExecutionModeTests.test_typed_metric_actual_browser_trial_and_two_device_runtime",
        "tests.test_fixed_device_deletion_browser.DeviceDeletionBrowser",
        "tests.test_switch_bulk_browser.BulkSwitchBrowser",
        "tests.test_stability_registration.StabilityRegistration",
        "tests.test_topology_editor.TopologyBrowser",
        "tests.test_stability_topology_capacity.TopologyCapacity",
        "tests.test_portable_config_browser.PortableBrowser",
        "tests.test_portable_controller_browser.PortableControllerBrowser",
        "tests.test_driver_review_browser.DriverReviewBrowser",
        "tests.test_driver_review_integration.DriverIntegration.test_actual_product_browser_local_owner",
    ])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    expected = 124
    if result.testsRun != expected or result.skipped:
        print(f"Invalid coverage: expected {expected} executed with zero skipped; "
              f"ran {result.testsRun}, skipped {len(result.skipped)}.", file=sys.stderr)
        return 1
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
