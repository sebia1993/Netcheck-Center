"""Opt-in product browser switches, shared by the actual UI tests."""
import os


def launch_options():
    executable = os.environ.get("NC_TEST_CHROMIUM")
    if executable:
        return {"executable_path": executable}
    if os.environ.get("NC_TEST_EDGE") == "1":
        return {"channel": "msedge"}
    return {}


BROWSER_SELECTED = bool(launch_options())


def open_advanced(page):
    """Reveal the optional settings using the same control as an operator."""
    if page.locator("#advancedSettings").get_attribute("open") is None:
        page.locator("#advancedSettings > summary").click()


def acceptance_screen(page, filename):
    """Optional synthetic-only review screenshots, never production credentials."""
    from pathlib import Path
    if folder:=os.environ.get("NC_ACCEPTANCE_SCREENSHOTS"):
        target=Path(folder)
        target.mkdir(parents=True,exist_ok=True)
        page.screenshot(path=str(target/filename))
