"""빌드된 Windows EXE를 실제로 띄워 계정 저장 → SSH 점검 → 재시작 후 계정 유지까지 확인.

    python tests/windows_exe_check.py dist\\NetcheckCenter\\NetcheckCenter.exe
GitHub Actions(Windows)에서 실행합니다.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.mock_ssh import MockDevice  # noqa: E402
from tests.test_e2e_ssh import aruba, comware  # noqa: E402

EXE = Path(sys.argv[1]).resolve()
USER, PW = "tacacs_netops", "Tq93kx_Pw!"   # TACACS 계정처럼: DB·로그·자격 증명 관리자에 평문으로 남으면 안 됨
PORT = 8799
BASE = f"http://127.0.0.1:{PORT}"


def req(path, body=None, token=""):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, headers={"X-NC-Token": token, "Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as resp:
        return resp.read().decode("utf-8")


def start():
    p = subprocess.Popen([str(EXE), "--browser", "--no-browser", "--port", str(PORT)], cwd=EXE.parent)
    for _ in range(60):
        try:
            page = req("/")
            return p, re.search(r'NC_TOKEN = "([^"]+)"', page).group(1)
        except Exception:
            time.sleep(1)
    p.kill()
    raise SystemExit("EXE 화면 서버가 뜨지 않았습니다")


def check(token):
    req("/api/check", {}, token)
    for _ in range(120):
        time.sleep(1)
        if not json.loads(req("/api/state", token=token))["engine"]["running"]:
            break
    return json.loads(req("/api/run", token=token))


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("NC_TEST_RUNNER") != "github-hosted":
        raise SystemExit("계정 저장 검사는 사용자 계정이 없는 GitHub 호스팅 러너에서만 실행하세요.")
    base = comware({})

    def bb_resp(cmd):   # 장비 로그에 계정 이름이 찍히는 상황
        out = base(cmd)
        return out.replace(" op logged in", f" {USER} logged in") if "logbuffer" in cmd else out

    bb = MockDevice("<BB-3>", bb_resp, user=USER, pw=PW, legacy=True)  # 오래된 Comware처럼 SHA-1 SSH만 제공
    wlc = MockDevice("(WLC-01) #", aruba("wlc"), user=USER, pw=PW)
    cfg_dir = EXE.parent / "config"
    cfg_dir.mkdir(exist_ok=True)
    (cfg_dir / "config.json").write_text(json.dumps({
        "devices": [
            {"id": "bb3", "name": "BB-3", "role": "BB", "host": "127.0.0.1", "port": bb.port},
            {"id": "wlc1", "name": "WLC-01", "role": "WLC", "host": "127.0.0.1", "port": wlc.port, "cluster_primary": True},
        ],
        "schedule": {"enabled": False},
        "ssh": {"bb_connect_timeout": 30, "bb_command_timeout": 30, "ctrl_connect_timeout": 30, "ctrl_command_timeout": 30, "retries": 0},
    }), encoding="utf-8")

    p, tok = start()
    try:
        initial = json.loads(req("/api/state", token=tok))
        req("/api/credentials", {"profile": "shared", "username": USER, "password": PW, "remember": True,
                                 "credential_version": initial["credential_version"]}, tok)
        state = json.loads(req("/api/state", token=tok))
        print("계정 상태:", state["credentials"], "keyring:", state["keyring"])
        run = check(tok)
        for d, v in run["devices"].items():
            print(d, v["connected"], v["status"], v.get("error"))
            assert v["connected"], f"{d} SSH 접속 실패: {v.get('error')}"
        assert run["devices"]["bb3"]["metrics"]["cpu"] is not None, "CPU 값 없음"
        raw = json.loads(req(f"/api/raw?run={run['id']}&device=bb3&cmd=log", token=tok))
        assert "**** logged in" in raw["output"], "장비 로그의 계정이 가려지지 않았습니다"
    finally:
        p.kill(); p.wait()

    # 보안: 점검 DB·로그·키·자격 증명 관리자에 계정이 평문으로 없는지
    data_dir = EXE.parent / "data"
    blob = b"".join(f.read_bytes() for f in data_dir.glob("netcheck.sqlite3*"))
    for needle in (USER, PW, "logged in", "Comware"):
        assert needle.encode() not in blob, f"점검 DB에 평문이 있습니다: {needle}"
    logtxt = (data_dir / "netcheck.log").read_text(encoding="utf-8")
    assert USER not in logtxt and PW not in logtxt, "로그 파일에 계정이 있습니다"
    assert (data_dir / "db.key").read_bytes().startswith(b"DPAPI1"), "DB 키가 DPAPI로 보호되지 않았습니다"
    import keyring
    from keyring.backends.Windows import WinVaultKeyring
    keyring.set_keyring(WinVaultKeyring())
    stored = keyring.get_password("NetcheckCenter", "shared") or ""
    assert stored.startswith("dpapi1:") and USER not in stored and PW not in stored, "자격 증명 관리자 값이 암호화되지 않았습니다"
    print("보안 확인 OK: DB·로그에 계정·장비 출력 평문 없음, DB 키 DPAPI 보호, 자격 증명 관리자 값 암호화")

    # 재시작: Windows 자격 증명 관리자에서 계정을 다시 읽는지
    p, tok = start()
    try:
        state = json.loads(req("/api/state", token=tok))
        print("재시작 후 계정 상태:", state["credentials"])
        assert set(state["credentials"]) == {"shared"}, "재시작 후 계정이 유지되지 않았습니다"
        run = check(tok)
        assert all(v["connected"] for v in run["devices"].values()), "재시작 후 SSH 접속 실패"
        req("/api/credentials", {"profile": "shared", "clear": True,
                                 "credential_version": state["credential_version"]}, tok)
    finally:
        p.kill(); p.wait()
        (cfg_dir / "config.json").unlink(missing_ok=True)
        for d in ("data",):
            import shutil
            shutil.rmtree(EXE.parent / d, ignore_errors=True)
    print("Windows EXE 계정·SSH 점검 확인 완료")


if __name__ == "__main__":
    main()
