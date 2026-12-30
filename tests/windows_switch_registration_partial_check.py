"""Packaged Windows EXE D10 *partial* gate: isolation and negative UI paths.

Does not qualify positive D10: demo deliberately has no switch inspector and
the production endpoint rejects loopback before any SSH. Never relax either
boundary. Run only on a fresh GitHub-hosted Windows worker.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from playwright.sync_api import expect, sync_playwright

SSH_PORT = 22


def bind_ssh_listener(sock, address):
    """Reserve the exact test endpoint on Windows, without sharing another service's port."""
    if not hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        raise OSError("D10 requires Windows exclusive TCP binding.")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    sock.bind((address, SSH_PORT))
    sock.listen(4)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def require_no_named_task():
    command = (
        "$ErrorActionPreference='Stop'; "
        "$matches=@(Get-ScheduledTask | Where-Object { $_.TaskName -ieq 'NetcheckCenter AutoCheck' }); "
        "if ($matches.Count -ne 0) { exit 42 }"
    )
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                            capture_output=True, timeout=30)
    if result.returncode:
        raise AssertionError("Unable to verify an empty scheduler namespace; refusing to start the EXE.")


@contextmanager
def packaged(exe, isolated, *, demo, known_host=None):
    copied = isolated / "program"
    shutil.copytree(exe.parent, copied, ignore=shutil.ignore_patterns(
        "data", "data-demo", "config", "보고서", "장비이미지", "장비이미지-데모"))
    binary = copied / exe.name
    env = dict(os.environ, CI="true", LOCALAPPDATA=str(isolated / "local"),
               NC_STATE_DIR=str(isolated / "state"))
    env.pop("NC_VERSION_OVERRIDE", None)
    if known_host:
        home = isolated / "home"
        ssh = home / ".ssh"
        ssh.mkdir(parents=True)
        (ssh / "known_hosts").write_text(known_host+"\n", encoding="ascii")
        env["USERPROFILE"] = env["HOME"] = str(home)
    cfg_path = copied / ("data-demo/config.json" if demo else "config/config.json")
    cfg_path.parent.mkdir()
    cfg_path.write_text(json.dumps({"devices": [], "schedule": {"enabled": False, "background": False},
                                    "remote": {"enabled": False}}), encoding="utf-8")
    port = free_port()
    args = [str(binary), "--no-browser", "--port", str(port)]
    if demo:
        args.append("--demo")
    proc = subprocess.Popen(args, cwd=copied, env=env)
    try:
        instance = Path(env["LOCALAPPDATA"]) / "NetcheckCenter" / ("instance-demo.json" if demo else "instance.json")
        for _ in range(300):
            if proc.poll() is not None:
                raise AssertionError("Isolated EXE exited before readiness.")
            try:
                info = json.loads(instance.read_text(encoding="utf-8"))
                if info.get("pid") == proc.pid and info.get("port") == port:
                    break
            except (OSError, ValueError):
                pass
            time.sleep(.2)
        else:
            raise AssertionError("Isolated EXE did not publish its expected instance identity.")
        yield f"http://127.0.0.1:{port}", info["token"], cfg_path
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=10)


def exercise(browser, exe, isolated, sha, *, demo):
    with packaged(exe, isolated, demo=demo) as (origin, token, cfg):
        page = browser.new_page()
        network = []
        checks = []
        page.on("request", lambda r: checks.append(r.method) if r.url == origin+"/api/check" else None)
        def local_only(route):
            if route.request.url.startswith(origin+"/"):
                route.continue_()
            else:
                network.append(True)
                route.abort()
        page.route("**/*", local_only)
        headers = {"X-NC-Token": token}
        def read(path):
            response = page.request.get(origin + path, headers=headers)
            assert response.ok, "Isolated packaged status read failed"
            return response.json()
        try:
            page.goto(origin, wait_until="domcontentloaded", timeout=45000)
            settings = page.get_by_role("tab", name="설정")
            expect(settings).to_be_visible(timeout=15000)
            settings.click()
            state = read("/api/state")
            assert state["build_commit"] == sha and state["version"] == "1.10.0"
            original, history = cfg.read_bytes(), read("/api/runs")
            assert json.loads(original)["devices"] == []
            opener = page.locator("#addDev")
            expect(opener).to_have_accessible_name("장비 추가")
            opener.press("Enter")
            chooser = page.locator("dialog#addDeviceDialog")
            expect(chooser).to_be_visible()
            lookup = chooser.locator("#lookupDev")
            if demo:
                assert state.get("switch_registration_available") is not True
                expect(lookup).to_be_hidden()
                expect(page.get_by_role("button", name="IP 조회 후 등록", exact=True)).to_have_count(0)
                page.keyboard.press("Escape")
                expect(chooser).to_be_hidden()
                expect(opener).to_be_focused()
            else:
                assert state["switch_registration_available"] is True
                expect(lookup).to_have_accessible_name("IP 조회 후 등록")
                lookup.press("Enter")
                single = chooser.locator("#switchReviewOpen")
                expect(single).to_have_accessible_name("한 대 조회")
                expect(single).to_be_focused()
                page.keyboard.press("Enter")
                expect(chooser).to_be_hidden()
                dialog = page.get_by_role("dialog",name="IP로 장비 등록",exact=True)
                host = dialog.get_by_label("관리 IP")
                expect(host).to_be_focused()
                expect(dialog.get_by_label("SSH 포트")).to_have_count(0)
                with socket.socket() as excluded:
                    try:
                        bind_ssh_listener(excluded, "127.0.0.1")
                    except OSError as exc:
                        raise AssertionError(
                            "D10 cannot reserve loopback TCP 22 exclusively; rejection was not verified."
                        ) from exc
                    excluded.setblocking(False)
                    host.fill("127.0.0.1")
                    for activate in (lambda: host.press("Enter"), lambda: dialog.get_by_role("button", name="조회",exact=True).click()):
                        with page.expect_response(lambda r: r.url == origin+"/api/switch-registration"
                                                  and r.request.method=="POST"
                                                  and r.request.post_data_json.get("action")=="preview") as rejected:
                            activate()
                        body = rejected.value.request.post_data_json
                        assert body["host"] == "127.0.0.1" and body["port"] == SSH_PORT
                        assert rejected.value.status == 400 and rejected.value.json().get("status") == "invalid"
                        expect(dialog.get_by_role("button",name="이 장비 등록")).to_be_hidden()
                        assert cfg.read_bytes() == original and read("/api/runs") == history
                    try:
                        unexpected, _ = excluded.accept()
                    except BlockingIOError:
                        pass
                    else:
                        unexpected.close()
                        raise AssertionError("Rejected endpoint received a transport connection.")
                page.keyboard.press("Escape")
                expect(dialog).to_be_hidden()
                expect(opener).to_be_focused()
            assert cfg.read_bytes() == original and read("/api/runs") == history
            assert not checks and not network
        finally:
            page.close()


def main():
    if (sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("NC_TEST_RUNNER") != "github-hosted"):
        raise SystemExit("This test requires a fresh GitHub-hosted Windows runner.")
    sha = os.environ.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise SystemExit("The expected 40-digit Actions commit SHA is required.")
    exe = Path(sys.argv[1]).resolve(strict=True)
    require_no_named_task()
    with TemporaryDirectory(prefix="netcheck-d10-partial-") as tmp, sync_playwright() as pw:
        with pw.chromium.launch(channel="msedge") as browser:
            for demo, key in ((True,"demo"), (False,"production-invalid-only")):
                root = Path(tmp)/key
                root.mkdir()
                exercise(browser, exe, root, sha, demo=demo)
    require_no_named_task()
    print("D10 PARTIAL: packaged Edge invalid Enter and lookup caused zero connections, writes or checks; "
          "demo inspector unavailable by design. Successful preview and double-confirm persistence NOT QUALIFIED.")


if __name__ == "__main__":
    main()
