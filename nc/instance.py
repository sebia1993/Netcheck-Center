"""한 PC에서 하나만 실행 + 새 버전 실행 시 이전 버전 교체.

같은 포트를 이미 쓰는 프로그램이 있으면:
- 같은 버전이면 그 창을 앞으로 띄우고 이번 실행은 끝냅니다.
- 이전 버전이면 종료할지 물어보고, 예를 누르면 이전 버전을 끄고 새 버전으로 실행합니다.
  (v1.3.2 이하처럼 종료 요청을 모르는 버전은 Windows 작업 종료로 끕니다. NetcheckCenter.exe 만 대상)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Callable

NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def instance_file(demo: bool = False) -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "NetcheckCenter" / ("instance-demo.json" if demo else "instance.json")


def _config_digest(config: dict) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode("utf-8")).hexdigest()


def _profile_digest(path: Path) -> str:
    canonical = os.path.normcase(str(path.resolve()))
    return hashlib.sha256(os.fsencode(canonical)).hexdigest()


def write_instance(port: int, token: str, version: str, *, demo: bool = False, data_dir: Path | None = None,
                   config: dict | None = None, config_path: Path | None = None) -> None:
    p = instance_file(demo)
    tmp = None
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        info = {"pid": os.getpid(), "port": port, "token": token, "version": version, "demo": demo}
        if data_dir is not None:
            info["data_dir"] = os.path.normcase(str(data_dir.resolve()))
        if config is not None:
            info["config_digest"] = _config_digest(config)
        if config_path is not None:
            info["profile_digest"] = _profile_digest(config_path)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=p.parent, delete=False) as f:
            tmp = Path(f.name)
            json.dump(info, f)
        # Windows에서 예약 작업 등이 실행 기록을 읽는 동안 교체가 잠시 거절될 수 있습니다.
        for attempt in range(5):
            try:
                tmp.replace(p)
                break
            except PermissionError as exc:
                if getattr(exc, "winerror", None) not in (5, 32, 33) or attempt == 4:
                    raise
                time.sleep(0.05 * (2 ** attempt))
    except OSError:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def clear_instance(*, demo: bool = False) -> None:
    try:
        if _read_instance(demo).get("pid") == os.getpid():
            instance_file(demo).unlink()
    except OSError:
        pass


def _read_instance(demo: bool = False) -> dict:
    try:
        record = json.loads(instance_file(demo).read_text(encoding="utf-8"))
        return record if isinstance(record, dict) else {}
    except (OSError, ValueError):
        return {}


def _http(port: int, path: str, token: str = "", body: dict | None = None, timeout: float = 3) -> dict | None:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                 headers={"X-NC-Token": token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload = json.loads(r.read().decode("utf-8"))
            return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def running_instance(*, demo: bool = False, data_dir: Path | None = None, config: dict | None = None,
                     config_path: Path | None = None) -> dict | None:
    """같은 모드·데이터 폴더·점검 설정으로 실행 중인 화면 서버만 자동 점검을 대신할 수 있음."""
    info = _read_instance(demo)
    port = info.get("port")
    if type(port) is not int or not 1 <= port <= 65535 or info.get("demo") is not demo:
        return None
    if data_dir is not None and info.get("data_dir") != os.path.normcase(str(data_dir.resolve())):
        return None
    # The same live profile remains the scheduler owner while its mutable
    # settings are being written. Legacy records keep the exact digest check.
    if config_path is not None and "profile_digest" in info:
        if info["profile_digest"] != _profile_digest(config_path):
            return None
    elif config is not None and info.get("config_digest") != _config_digest(config):
        return None
    v = _http(port, "/api/version", timeout=3)
    if not v or v.get("app") != "netcheck" or v.get("demo") is not demo or v.get("version") != info.get("version"):
        return None
    return {**info, **v}


def port_free(port: int) -> bool:
    s = socket.socket()
    if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # 방금 닫힌 연결(TIME_WAIT)은 무시
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def wait_port_free(port: int, seconds: float = 15) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        if port_free(port):
            return True
        time.sleep(0.3)
    return False


def listener_pid(port: int) -> int | None:
    """Windows netstat으로 127.0.0.1:port 를 듣고 있는 프로세스 번호."""
    if sys.platform != "win32":
        return None
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True,
                             timeout=10, creationflags=NO_WINDOW).stdout
    except Exception:
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[1].endswith(f":{port}") and "LISTEN" in parts[3].upper():
            try:
                return int(parts[4])
            except ValueError:
                pass
    return None


def image_name(pid: int) -> str:
    try:
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], capture_output=True,
                             text=True, timeout=10, creationflags=NO_WINDOW).stdout
        m = re.match(r'\s*"([^"]+)"', out)
        return m.group(1) if m else ""
    except Exception:
        return ""


def _looks_like_netcheck(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as r:
            return "NC_TOKEN" in r.read(4096).decode("utf-8", "replace")
    except Exception:
        return False


def take_over(port: int, my_version: str, ask: Callable[[str], bool], say: Callable[[str], None],
              *, demo: bool = False) -> str:
    """포트가 사용 중일 때 처리. 반환: 'ready'(이어서 실행) / 'focused'(기존 창 사용, 종료) / 'busy'(실행 불가)."""
    running = _http(port, "/api/version")
    if running is None and _looks_like_netcheck(port):
        running = {"app": "netcheck", "version": ""}  # v1.3.2 이하: 버전 확인 기능 없음
    if running and running.get("app") == "netcheck" and "demo" in running and running["demo"] is not demo:
        say(f"{port}번 포트에서 다른 모드로 실행 중입니다. 다른 포트를 지정하세요.")
        return "busy"
    inst = _read_instance(demo)
    token = inst.get("token", "") if inst.get("port") == port else ""

    if running and running.get("app") == "netcheck" and running.get("version") == my_version:
        if token and _http(port, "/api/focus", token, {}) is not None:
            return "focused"
        say("무선망 통합 점검이 이미 실행 중입니다.\n작업 표시줄에서 열려 있는 창을 확인하세요.")
        return "focused"

    old_ver = (running or {}).get("version") or "이전 버전"
    pid = listener_pid(port)
    img = image_name(pid) if pid else ""
    is_ours = bool(running and running.get("app") == "netcheck") or img.lower().startswith("netcheckcenter")
    if not is_ours:
        say(f"{port}번 포트를 다른 프로그램({img or '알 수 없음'})이 사용 중이라 실행할 수 없습니다.\n"
            "설정 파일(config\\config.json)의 server.port 를 바꾸거나 그 프로그램을 종료하세요.")
        return "busy"

    if not ask(f"무선망 통합 점검 {('v' + old_ver) if old_ver[0].isdigit() else old_ver}이(가) 이미 실행 중입니다.\n\n"
               f"그 프로그램을 종료하고 새 버전(v{my_version})으로 실행할까요?"):
        return "busy"

    if token:
        _http(port, "/api/quit", token, {})
        if wait_port_free(port, 10):
            return "ready"
    if pid and img.lower().startswith("netcheckcenter"):
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, timeout=15, creationflags=NO_WINDOW)
        except Exception:
            pass
        if wait_port_free(port, 15):
            return "ready"
    say("이전 버전을 종료하지 못했습니다.\n작업 표시줄이나 작업 관리자에서 'NetcheckCenter'를 종료한 뒤 다시 실행하세요.")
    return "busy"
