"""Hosted-only final ZIP smoke: fresh and prior-source synthetic demo profiles.

This check never opens the production account drawer or Windows Credential
Manager. Prior state is created by v1.6.20 source on the same hosted Windows
worker, not an old distributed executable. No DPI claims.
"""
from contextlib import contextmanager
from hashlib import file_digest, sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.request import Request, urlopen
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright
from windows_switch_registration_partial_check import free_port

BASELINE = "1d2df035a43340392429d09827eb21063a6231d8"
TABS = ["devices", "cluster", "admin", "history", "settings"]


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def unpack(archive, target):
    """Accept trusted CI-created ZIPs only, still refuse ambiguous path entries."""
    with ZipFile(archive) as zipped:
        root = target.resolve()
        for member in zipped.infolist():
            dest = (root / member.filename).resolve()
            if not dest.is_relative_to(root) or ":" in member.filename:
                raise ValueError("Archive path outside extraction root")
        zipped.extractall(root)


@contextmanager
def launch(command, root, profile):
    home = profile / "home"
    home.mkdir(parents=True, exist_ok=True)
    local = profile / "local"
    env = dict(os.environ, LOCALAPPDATA=str(local), APPDATA=str(profile/"roaming"),
               USERPROFILE=str(home), HOME=str(home), NC_STATE_DIR=str(profile/"state"), CI="true")
    env.pop("NC_VERSION_OVERRIDE", None)
    port = free_port()
    instance = local / "NetcheckCenter" / "instance-demo.json"
    instance.unlink(missing_ok=True)
    process = subprocess.Popen([*command,"--demo","--no-browser","--port",str(port)], cwd=root, env=env)

    def request(path, *, post=False):
        headers = {"X-NC-Token": token}
        if post:
            headers["Content-Type"] = "application/json"
        with urlopen(Request(origin+path, data=b"{}" if post else None, headers=headers),timeout=10) as reply:
            return json.load(reply)

    try:
        verdict = "missing"
        expected_dir = os.path.normcase(str((root/"data-demo").resolve()))
        for _ in range(300):
            if process.poll() is not None:
                raise AssertionError("Isolated demo server exited before readiness")
            try:
                ready = json.loads(instance.read_text(encoding="utf-8"))
                if not isinstance(ready,dict):
                    verdict = "invalid-record"
                elif ready.get("pid") != process.pid:
                    verdict = "pid-mismatch"
                elif ready.get("port") != port:
                    verdict = "port-mismatch"
                elif ready.get("demo") is not True or ready.get("data_dir") != expected_dir:
                    verdict = "profile-mismatch"
                elif not isinstance(ready.get("token"),str) or not ready["token"]:
                    verdict = "invalid-receipt"
                else:
                    token = ready["token"]
                    break
            except FileNotFoundError:
                verdict = "missing"
            except (OSError, ValueError):
                verdict = "unreadable"
            time.sleep(.2)
        else:
            raise AssertionError(f"Isolated demo server did not publish expected identity ({verdict})")
        origin = f"http://127.0.0.1:{port}"
        yield origin, request
        assert request("/api/quit",post=True)["ok"]
        assert process.wait(timeout=20) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def profile_snapshot(request, run_id=None):
    state = request("/api/state")
    run = request("/api/run" + (f"?id={run_id}" if run_id is not None else ""))
    assert run["id"] is not None and run["devices"]
    return state, run


def prior_python():
    """Bypass the Windows venv redirector so Popen owns the serving PID."""
    executable = Path(sys._base_executable).resolve(strict=True)
    if not executable.is_file():
        raise AssertionError("Base build interpreter unavailable")
    return executable


def proof(browser, candidate, profile, commit, prior=None):
    with launch([str(candidate/"NetcheckCenter.exe")],candidate,profile) as (origin, request):
        state, run = profile_snapshot(request, prior["id"] if prior else None)
        assert state["build_commit"] == commit
        if prior:
            # Preserve full stored record, not a newly seeded lookalike.
            assert run == prior
        page = browser.new_page()
        try:
            page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin+"/") else route.abort())
            page.goto(origin,wait_until="domcontentloaded")
            tabs = page.locator(".tabs").get_by_role("tab")
            expect(tabs).to_have_count(len(TABS))
            assert tabs.evaluate_all("(tabs) => tabs.map(tab => tab.dataset.tab)") == TABS
            expect(page.locator("#tab-devices .row[data-dev]").first).to_be_visible()
            page.locator('.tabs [data-tab="history"]').click()
            expect(page.locator("#historyRuns")).to_be_visible()
            page.locator("#historyVrrpBtn").click()
            expect(page.locator("#tab-history #tab-vrrp")).to_be_visible()
            page.locator('.tabs [data-tab="devices"]').click()
            page.locator("#tab-devices .row[data-dev]").first.click()
            page.locator('#drawer [data-dtab="console"]').click()
            expect(page.locator("#drawer #cCmd")).to_be_visible()
            page.locator(".drawer-head [data-close]").click()
            settings=page.locator(".tabs").get_by_role("tab",name="설정")
            settings.focus()
            page.keyboard.press("Enter")
            expect(settings).to_have_attribute("aria-selected","true")
        finally:
            page.close()
        return state["config"]["devices"], run


def main(zip_path, baseline_tree, evidence_path):
    if sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("NC_TEST_RUNNER") != "github-hosted":
        raise SystemExit("Fresh GitHub-hosted Windows only")
    commit = os.environ.get("GITHUB_SHA","")
    if not re.fullmatch("[a-f0-9]{40}",commit):
        raise SystemExit("Missing exact candidate commit")
    expected = zip_path.with_suffix(".zip.sha256").read_text(encoding="ascii").strip().lower()
    assert re.fullmatch("[a-f0-9]{64}",expected) and digest(zip_path) == expected
    # Git archive selects exact committed content rather than a possibly
    # dirty checkout. No network lookup or third-party install is performed.
    prior_archive = subprocess.check_output(["git","-C",str(baseline_tree),"archive","--format=zip",BASELINE],
                                             timeout=60)
    with TemporaryDirectory(prefix="nc-package-demo-") as scratch, sync_playwright() as pw:
        base = Path(scratch)
        old, fresh, upgrade = (base/p for p in ("prior","fresh","upgrade"))
        unpack(BytesIO(prior_archive),old)
        unpack(zip_path,fresh)
        unpack(zip_path,upgrade)
        assert not any((p/"data-demo").exists() or (p/"data").exists() or
                       (p/"config/config.json").exists() for p in (fresh, upgrade))
        with launch([str(prior_python()),str(old/"app.py")],old,base/"prior-profile") as (_, request):
            old_state, old_run = profile_snapshot(request)
            assert old_state["version"] == "1.6.20"
            old_devices = old_state["config"]["devices"]
        shutil.copytree(old/"data-demo",upgrade/"data-demo")
        browser = pw.chromium.launch(channel="msedge")
        try:
            fresh_devices, fresh_run = proof(browser,fresh,base/"fresh-profile",commit)
            again_devices, _ = proof(browser,fresh,base/"fresh-profile",commit,fresh_run)
            upgraded_devices, _ = proof(browser,upgrade,base/"upgrade-profile",commit,old_run)
            reopened_devices, _ = proof(browser,upgrade,base/"upgrade-profile",commit,old_run)
        finally:
            browser.close()
        assert fresh_devices == again_devices
        stable_fields = ("id","name","host","role","port","enabled")
        def identities(devices):
            return [tuple(d.get(key) for key in stable_fields) for d in devices]
        assert identities(old_devices) == identities(upgraded_devices) == identities(reopened_devices)
        evidence_path.write_text(json.dumps({
            "candidate_commit":commit, "zip_sha256":expected, "prior_source_commit":BASELINE,
            "scope":"hosted-demo-only: fresh, prior-source-profile upgrade, both relaunched",
            "tabs":len(TABS), "prior_run_sha256":sha256(json.dumps(old_run,sort_keys=True).encode()).hexdigest(),
        },indent=2),encoding="utf-8")


if __name__ == "__main__":
    main(*(Path(s).resolve() for s in sys.argv[1:]))
