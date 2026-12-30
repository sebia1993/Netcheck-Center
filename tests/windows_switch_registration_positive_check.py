"""D10: packaged Windows browser acceptance with an exact local synthetic SSH target."""
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.mock_ssh import HOST_KEY, MockDevice
from tests.test_switch_identity import AOS
from tests.windows_switch_registration_partial_check import (
    SSH_PORT, bind_ssh_listener, packaged, require_no_named_task,
)

# The first explicit read distinguishes AOS-8 controllers from AOS-S switches.
# This synthetic AOS-S response intentionally has no ArubaOS controller banner.
# Each preview must perform exactly these three reads, in this order, once.
COMMANDS = {"show version": "Image stamp: KB.16.10.0027",
            "show system memory": AOS,
            "show system information": "Software revision : KB.16.10.0027"}
RFC1918 = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def verified_private_addresses():
    """Read addresses already assigned to this runner; never modify networking."""
    probe = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "$ErrorActionPreference='Stop'; "
         "Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred | "
         "Select-Object -ExpandProperty IPAddress"],
        capture_output=True, text=True, check=True, timeout=30,
    )
    for ip in sorted(set(probe.stdout.split())):
        address = ip_address(ip)
        if any(address in block for block in RFC1918):
            yield str(address)


class SelfOnlySwitch(MockDevice):
    """Existing synthetic channel, bound only to a proved local adapter IP."""
    def __init__(self, address, user, password):
        if not any(ip_address(address) in block for block in RFC1918):
            raise ValueError("A single RFC1918 interface address is required.")
        self.address = address
        self.prompt, self.responder = "LAB-SW-01#", lambda cmd: COMMANDS.get(cmd, "")
        self.user, self.pw = user, password
        self.legacy = self.kbd_only = False
        self.login_question = self.motd = ""
        self.received, self.answers = [], []
        self.sessions = self.rejected_peers = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            bind_ssh_listener(self.sock, address)
            self.sock.settimeout(.2)
        except OSError:
            self.sock.close()
            raise
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.worker = threading.Thread(target=self._accept, daemon=True)
        self.worker.start()

    def _accept(self):
        while not self._stop:
            try:
                wire, peer = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if peer[0] != self.address:
                self.rejected_peers += 1
                wire.close()
                continue
            self.sessions += 1
            self._handle(wire)

    def close(self):
        super().close()
        self.worker.join(timeout=3)
        if self.worker.is_alive():
            raise AssertionError("Synthetic SSH session did not close.")

    @property
    def known_host(self):
        return f"{self.address} {HOST_KEY.get_name()} {HOST_KEY.get_base64()}"


def exercise(browser, exe, root, sha, switch):
    with packaged(exe, root, demo=False, known_host=switch.known_host) as (origin, token, cfg):
        context = browser.new_context()
        page = context.new_page()
        forbidden, actions = [], []
        def browser_route(route):
            r = route.request
            if not r.url.startswith(origin + "/"):
                forbidden.append("external")
                route.abort()
                return
            if r.method == "POST" and r.url == origin + "/api/switch-registration":
                body = r.post_data_json
                action = body.get("action")
                actions.append(action)
                if action in ("preview", "confirm") and (
                        body.get("host") != switch.address or body.get("port") != SSH_PORT):
                    forbidden.append("unexpected registration endpoint")
                    route.abort()
                    return
            if r.method == "POST" and r.url == origin + "/api/check":
                forbidden.append("check")
                route.abort()
                return
            route.continue_()
        page.route("**/*", browser_route)
        headers = {"X-NC-Token": token}
        def read(path):
            response = page.request.get(origin+path,headers=headers)
            assert response.ok
            return response.json()
        def preview(dialog, activation):
            with page.expect_response(lambda r: r.url == origin+"/api/switch-registration"
                                      and r.request.method == "POST"
                                      and r.request.post_data_json.get("action") == "preview") as observed:
                activation()
            response = observed.value
            try:
                payload = response.json()
                result = payload.get("status") if isinstance(payload, dict) else None
            except (ValueError, TypeError):
                result = None
            if result not in {"review", "invalid", "auth_rejected", "permission_denied",
                              "timeout", "trust_required", "unverified", "account_required",
                              "busy", "stale", "unavailable"}:
                result = "unexpected"
            # Do not log request/response bodies, credentials, addresses, or
            # receipts. A failed preflight is not a missing browser field.
            trace = (f"HTTP {response.status}/{result}; accepted={switch.sessions}; "
                     f"rejected_peers={switch.rejected_peers}; commands={len(switch.received)}")
            assert response.status == 200 and result == "review", f"D10 preview refused: {trace}"
            print(f"D10 preview evidence: {trace}", flush=True)
            expect(dialog.get_by_label("표시 호스트명")).to_have_value("LAB-SW-01")
            expect(dialog.get_by_label("표시 모델명")).to_have_value("Aruba 3810M JL075A")
        try:
            page.goto(origin, wait_until="domcontentloaded", timeout=45000)
            initial = read("/api/state")
            assert (initial["build_commit"], initial["version"]) == (sha, "1.10.0")
            assert initial["switch_registration_available"] is True and not initial["config"]["devices"]
            assert not initial["credentials"], "Fresh runner unexpectedly has an existing saved account."
            assert page.request.post(origin+"/api/credentials",headers=headers,data={
                "credential_version":initial["credential_version"],
                "profile":"shared","username":switch.user,"password":switch.pw,"remember":False}).ok
            page.get_by_role("tab",name="설정",exact=True).click()
            opener = page.locator("#addDev")
            opener.click()
            chooser = page.locator("dialog#addDeviceDialog")
            chooser.get_by_role("button",name="IP 조회 후 등록",exact=True).click()
            chooser.get_by_role("button",name="한 대 조회",exact=True).click()
            expect(chooser).to_be_hidden()
            dialog = page.get_by_role("dialog",name="IP로 장비 등록",exact=True)
            ip = dialog.get_by_label("관리 IP")
            expect(dialog.get_by_label("SSH 포트")).to_have_count(0)
            original, history = cfg.read_bytes(), read("/api/runs")
            ip.fill(switch.address)
            page.wait_for_timeout(650)  # Typing alone must not trigger the former 450 ms lookup.
            assert not actions and switch.sessions == 0
            preview(dialog,lambda: ip.press("Enter"))
            assert cfg.read_bytes() == original and read("/api/runs") == history
            assert not read("/api/state")["config"]["devices"]
            with page.expect_response(lambda r: r.url == origin+"/api/switch-registration"
                                      and r.request.method=="POST" and r.request.post_data_json.get("action")=="cancel"):
                dialog.get_by_role("button",name="IP 다시 입력").click()
            preview(dialog,lambda: dialog.get_by_role("button",name="조회",exact=True).click())
            label = dialog.get_by_label("표시 호스트명")
            label.press("Enter")
            assert cfg.read_bytes() == original and read("/api/runs") == history
            assert not read("/api/state")["config"]["devices"]
            confirm = dialog.get_by_role("button",name="이 장비 등록")
            with page.expect_response(lambda r: r.url == origin+"/api/switch-registration"
                                      and r.request.method=="POST" and r.request.post_data_json.get("action")=="confirm") as saved:
                confirm.evaluate("button=>{button.click();button.click();}")
            assert saved.value.ok and saved.value.json()["status"] == "registered"
            expect(dialog).to_be_hidden()
            expect(opener).to_be_focused()
            roster = json.loads(cfg.read_bytes())["devices"]
            assert len(roster) == 1 and switch.port == SSH_PORT
            assert (roster[0]["host"], roster[0]["protocol"], roster[0]["port"]) == (switch.address, "ssh", SSH_PORT)
            assert len(read("/api/state")["config"]["devices"]) == 1
            assert read("/api/runs") == history and not forbidden
            assert actions.count("preview") == 2 and actions.count("confirm") == 1
            assert switch.sessions == 2 and switch.received == list(COMMANDS) * 2
        finally:
            context.close()


def main():
    if (sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("NC_TEST_RUNNER") != "github-hosted"):
        raise SystemExit("Requires a fresh GitHub-hosted Windows runner.")
    sha = os.environ.get("GITHUB_SHA","")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise SystemExit("Expected exact GitHub SHA.")
    exe = Path(sys.argv[1]).resolve(strict=True)
    require_no_named_task()
    switch = None
    for addr in verified_private_addresses():
        try:
            switch = SelfOnlySwitch(addr, "fixture-local", secrets.token_urlsafe(24))
            break
        except OSError:
            continue
    if switch is None:
        raise SystemExit("D10 cannot reserve TCP 22 exclusively on a runner-owned RFC1918 address; "
                         "synthetic SSH registration was not verified.")
    try:
        with TemporaryDirectory(prefix="netcheck-d10-positive-") as tmp,sync_playwright() as pw:
            with pw.chromium.launch(channel="msedge") as browser:
                exercise(browser, exe, Path(tmp), sha, switch)
    finally:
        switch.close()
    require_no_named_task()
    print("D10 positive: inspected local synthetic endpoint twice; previews made zero writes/checks; "
          "double confirm saved one exact endpoint once; no external connections.")


if __name__ == "__main__":
    main()
