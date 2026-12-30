"""Repeat all six actual browser cases without reducing the 47-case CI suite."""
import os
import sys
import unittest

from tests.product_browser import BROWSER_SELECTED

CASE = "tests.test_stability_topology_capacity.TopologyCapacity.test_12_visible_ids_manual_coordinate_and_default"


def main():
    if not BROWSER_SELECTED:
        raise SystemExit("An actual installed browser is required")
    for run, delay, legacy in (("baseline", True, True),
                               ("normal", False, False),
                               ("held-1", True, False),
                               ("held-2", True, False)):
        os.environ["NC_TOPOLOGY_TEARDOWN_DELAY"] = "1" if delay else "0"
        os.environ["NC_TOPOLOGY_TEARDOWN_LEGACY"] = "1" if legacy else "0"
        print(f"TOPOLOGY_REPEAT {run}", flush=True)
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromName(CASE)
        )
        if result.testsRun != 1 or result.skipped or result.errors:
            return 1
        if legacy:
            # The unmodified server lifecycle must produce the specific RED
            # on every subcase, after all existing card/position assertions.
            # No unsafe SQLite close, native crash, or other failure is expected.
            if len(result.failures) != 6 or any(
                "AssertionError: server_close returned before request workers exited" not in details
                for _, details in result.failures
            ):
                return 1
            print("TOPOLOGY_BASELINE expected teardown failures=6/6", flush=True)
        elif not result.wasSuccessful():
            return 1
        else:
            print(f"TOPOLOGY_REPEAT_PASS {run} 6/6", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
