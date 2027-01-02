"""모바일·다른 PC에서 보기: 사내망에서 휴대폰·다른 PC로 점검 화면을 봅니다.

- 설정에서 켰을 때만, 별도 포트(기본 8780)로 엽니다. 이 PC 전용 화면(127.0.0.1:8765)과는 분리되어 있습니다.
- 비밀번호로 로그인해야 하며(비밀번호는 PBKDF2 해시로만 저장), 로그인 실패가 잦으면 잠시 막습니다.
- 할 수 있는 일: 점검 결과·원본 출력·이력·VRRP 이력 보기, 지금 점검, VRRP 확인·초기화, 엑셀 받기.
- 할 수 없는 일: 설정·접속 계정 변경, 장비에 직접 명령, 프로그램 끄기(이 PC에서만 가능).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

log = logging.getLogger("netcheck")

SESSION_SECONDS = 12 * 3600
MAX_FAIL = 5
LOCK_SECONDS = 300
MIN_PASSWORD = 6
REMOTE_GET = {"/api/state", "/api/run", "/api/runs", "/api/raw", "/api/trends", "/api/events", "/api/vrrp"}
REMOTE_POST = {"/api/check", "/api/vrrp/ack", "/api/heartbeat"}


def hash_password(pw: str, salt: bytes | None = None) -> dict:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 200_000)
    return {"salt": salt.hex(), "hash": dk.hex(), "iter": 200_000}


def check_password(pw: str, rec: dict) -> bool:
    if not rec or not rec.get("hash"):
        return False
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(rec["salt"]), int(rec.get("iter", 200_000)))
    return hmac.compare_digest(dk.hex(), rec["hash"])


def local_ips() -> list[str]:
    ips: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))  # 패킷은 보내지 않음: 기본 경로의 내 IP 확인용
            ips.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return [ip for ip in ips if not ip.startswith(("127.", "169.254."))]


def qr_svg(text: str) -> str:
    try:
        import io

        import qrcode
        import qrcode.image.svg as svg

        img = qrcode.make(text, image_factory=svg.SvgPathImage, box_size=8, border=2)
        buf = io.BytesIO()
        img.save(buf)
        return buf.getvalue().decode("utf-8")
    except Exception:  # pragma: no cover - QR이 없어도 주소로 접속 가능
        return ""


LOGIN_PAGE = """<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>무선망 통합 점검 · 로그인</title>
<style>
:root{color-scheme:light dark;--bg:#f4f6f9;--card:#fff;--ink:#172033;--muted:#5b6577;--line:#d8dee8;--pri:#2346c8;--crit:#c8352a}
@media (prefers-color-scheme:dark){:root{--bg:#10141c;--card:#1a2030;--ink:#e8ecf3;--muted:#9aa4b5;--line:#2d3546;--pri:#6c8cff;--crit:#ff7a6e}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);
font-family:"Pretendard","Malgun Gothic","Apple SD Gothic Neo",system-ui,sans-serif;padding:16px}
form{width:100%;max-width:360px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:28px 22px}
h1{font-size:20px;margin:0 0 6px}p{color:var(--muted);font-size:14px;margin:0 0 20px;line-height:1.5}
input{width:100%;font-size:17px;padding:13px 14px;border-radius:10px;border:1px solid var(--line);background:transparent;color:inherit}
button{width:100%;margin-top:14px;font-size:17px;font-weight:700;padding:13px;border:0;border-radius:10px;background:var(--pri);color:#fff}
.err{color:var(--crit);font-size:14px;margin:12px 0 0}
</style></head><body><form method="post" action="/login">
<h1>📶 무선망 통합 점검</h1><p>%SITE%<br>점검 PC에서 정한 보기 비밀번호를 입력하세요.</p>
<input type="password" name="password" autocomplete="current-password" placeholder="비밀번호" autofocus required>
<button>로그인</button>%ERR%</form></body></html>"""


class RemoteAccess:
    def __init__(self, app: Any, auth_path: Path) -> None:
        self.app = app
        self.auth_path = auth_path
        self.httpd = None
        self.port: int | None = None
        self.error = ""
        self.sessions: dict[str, float] = {}
        self.fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------- 비밀번호
    def _auth(self) -> dict:
        try:
            return json.loads(self.auth_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def has_password(self) -> bool:
        return bool(self._auth().get("hash"))

    def set_password(self, pw: str) -> None:
        if len(pw) < MIN_PASSWORD:
            raise ValueError(f"보기 비밀번호는 {MIN_PASSWORD}자 이상으로 정하세요.")
        self.auth_path.parent.mkdir(parents=True, exist_ok=True)
        self.auth_path.write_text(json.dumps(hash_password(pw)), encoding="utf-8")
        with self._lock:
            self.sessions.clear()  # 비밀번호를 바꾸면 기존 로그인은 모두 끊음

    # ------------------------------------------------------------- 세션
    def login(self, ip: str, pw: str) -> tuple[str | None, str]:
        now = time.time()
        with self._lock:
            recent = [t for t in self.fails.get(ip, []) if now - t < LOCK_SECONDS]
            self.fails[ip] = recent
            if len(recent) >= MAX_FAIL:
                return None, f"로그인 실패가 많아 {LOCK_SECONDS // 60}분 동안 막았습니다. 잠시 뒤 다시 시도하세요."
        if not check_password(pw, self._auth()):
            with self._lock:
                self.fails.setdefault(ip, []).append(now)
            log.warning("모바일 보기 로그인 실패: %s", ip)
            return None, "비밀번호가 맞지 않습니다."
        tok = secrets.token_urlsafe(24)
        with self._lock:
            self.fails.pop(ip, None)
            self.sessions = {k: v for k, v in self.sessions.items() if v > now}
            self.sessions[tok] = now + SESSION_SECONDS
        log.info("모바일 보기 로그인: %s", ip)
        return tok, ""

    def valid(self, tok: str | None) -> bool:
        if not tok:
            return False
        with self._lock:
            exp = self.sessions.get(tok)
            return bool(exp and exp > time.time())

    def logout(self, tok: str | None) -> None:
        with self._lock:
            self.sessions.pop(tok or "", None)

    # ------------------------------------------------------------- 서버
    def status(self) -> dict:
        urls = [f"http://{ip}:{self.port}/" for ip in local_ips()] if self.httpd and self.port else []
        return {"running": bool(self.httpd), "port": self.port, "error": self.error, "urls": urls,
                "has_password": self.has_password(), "sessions": sum(1 for v in self.sessions.values() if v > time.time()),
                "qr": self._qr(urls[0]) if urls else ""}

    _qr_cache: tuple[str, str] = ("", "")

    def _qr(self, url: str) -> str:
        if self._qr_cache[0] != url:
            self._qr_cache = (url, qr_svg(url))
        return self._qr_cache[1]

    def sync(self, cfg: dict) -> None:
        r = cfg.get("remote") or {}
        want = bool(r.get("enabled")) and self.has_password()
        port = int(r.get("port") or 8780)
        if self.httpd and (not want or port != self.port):
            self.stop()
        if want and not self.httpd:
            self.start(port)
        if not want:
            self.error = "" if not r.get("enabled") else "보기 비밀번호를 먼저 정하세요."

    def start(self, port: int) -> None:
        from .server import _Server

        try:
            httpd = _Server(("0.0.0.0", port), make_remote_handler(self))
        except OSError as exc:
            self.error = f"포트 {port}를 열지 못했습니다({exc.strerror or exc}). 다른 포트로 바꿔 보세요."
            log.warning(self.error)
            return
        httpd.daemon_threads = True
        self.httpd, self.port, self.error = httpd, port, ""
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.5}, name="netcheck-remote", daemon=True).start()
        log.info("모바일 보기 시작: 포트 %d (%s)", port, ", ".join(local_ips()) or "IP 확인 불가")

    def stop(self) -> None:
        h, self.httpd = self.httpd, None
        if h:
            try:
                h.shutdown()
                h.server_close()
            except Exception:
                pass
            log.info("모바일 보기 중지")
        with self._lock:
            self.sessions.clear()


def open_firewall(port: int) -> tuple[bool, str]:
    """Windows 방화벽에 이 포트(사내망·개인 네트워크) 허용 규칙 추가. 관리자 확인(UAC) 창이 뜹니다."""
    if sys.platform != "win32":
        return False, "Windows에서만 지원합니다."
    import ctypes

    name = f"NetcheckCenter 모바일 보기 TCP {port}"
    args = (f'advfirewall firewall add rule name="{name}" dir=in action=allow protocol=TCP '
            f'localport={int(port)} profile=domain,private')
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", "netsh", args, None, 0)
    if rc <= 32:
        return False, "관리자 권한 확인이 취소되었거나 실패했습니다. 회사 PC라면 IT 담당자에게 방화벽 허용을 요청하세요."
    return True, "관리자 확인 후 방화벽 규칙이 추가됩니다."


def make_remote_handler(ra: RemoteAccess):
    from http.server import BaseHTTPRequestHandler

    app = ra.app

    class Handler(BaseHTTPRequestHandler):
        server_version = "NetcheckCenter"

        def log_message(self, fmt: str, *args) -> None:
            log.debug("remote %s %s", self.address_string(), fmt % args)

        def _send(self, code: int, payload: Any, ctype: str = "application/json; charset=utf-8",
                  extra: dict | None = None) -> None:
            data = payload if isinstance(payload, bytes) else (
                payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _cookie(self) -> str | None:
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "ncs":
                    return v
            return None

        def _redirect(self, to: str, extra: dict | None = None) -> None:
            self._send(303, b"", "text/plain", {"Location": to, **(extra or {})})

        def _login_page(self, err: str = "", code: int = 200) -> None:
            site = app.engine.cfg.get().get("site_name", "")
            from html import escape
            page = LOGIN_PAGE.replace("%SITE%", escape(site)).replace("%ERR%", f'<p class="err">{escape(err)}</p>' if err else "")
            self._send(code, page, "text/html; charset=utf-8")

        def do_GET(self) -> None:
            url = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=url.path == "/api/runs").items()}
            tok = self._cookie()
            if url.path == "/login":
                return self._login_page()
            if url.path.startswith("/static/"):
                rel = url.path[len("/static/"):]
                target = (app.web_dir / rel).resolve()
                if app.web_dir.resolve() not in target.parents or not target.is_file():
                    return self._send(404, {"error": "없음"})
                import mimetypes
                ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
                if ctype.startswith("text/") or ctype.endswith("javascript"):
                    ctype += "; charset=utf-8"
                return self._send(200, target.read_bytes(), ctype)
            if url.path in ("/", "/index.html"):
                if not ra.valid(tok):
                    return self._redirect("/login")
                page = ((app.web_dir / "index.html").read_text(encoding="utf-8")
                        .replace("__NC_TOKEN__", tok or "").replace("__NC_DESKTOP__", "false").replace("__NC_REMOTE__", "true"))
                return self._send(200, page, "text/html; charset=utf-8")
            if url.path in ("/report.xlsx", "/report"):
                if not ra.valid(q.get("t")):
                    return self._send(403, {"error": "다시 로그인하세요."})
                return self._report(url.path, q)
            if url.path.startswith("/api/"):
                if not ra.valid(self.headers.get("X-NC-Token")):
                    return self._send(401, {"error": "로그인이 만료되었습니다. 새로고침 후 다시 로그인하세요."})
                if url.path not in REMOTE_GET:
                    return self._send(403, {"error": "이 기능은 점검 PC에서만 쓸 수 있습니다."})
                try:
                    code, payload = app.handle_get(url.path, q)
                except (KeyError, ValueError) as exc:
                    code, payload = 400, {"error": f"요청 값 오류: {exc}"}
                if url.path == "/api/state" and code == 200:
                    payload = dict(payload, remote_view=True, credentials={}, background={}, remote={})
                    payload.pop("credential_version", None)
                return self._send(code, payload)
            self._send(404, {"error": "없는 경로입니다."})

        def do_HEAD(self) -> None:
            self.do_GET()

        def _report(self, path: str, q: dict) -> None:
            rid = int(q["id"]) if q.get("id") else None
            cfg = app.engine.cfg.get()
            if path == "/report.xlsx":
                snapshot = app.engine.store.report_snapshot(rid)
                if not snapshot:
                    return self._send(404, {"error": "점검 기록이 없습니다."})
                run, raw = snapshot
                from .excel import build_workbook, report_filename
                data = build_workbook(run, cfg.get("site_name", ""), cfg["thresholds"], raw)
                return self._send(200, data, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                  {"Content-Disposition": f"attachment; filename=\"netcheck.xlsx\"; filename*=UTF-8''{quote(report_filename(run))}"})
            run = app.engine.store.get_run(rid)
            if not run:
                return self._send(404, {"error": "점검 기록이 없습니다."})
            from .report import html_filename, render
            disp = {"Content-Disposition": f'attachment; filename="{html_filename(run)}"'} if q.get("download") else {}
            return self._send(200, render(run), "text/html; charset=utf-8", disp)

        def do_POST(self) -> None:
            url = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            if length > 64 * 1024:
                return self._send(413, {"error": "요청이 너무 큽니다."})
            raw = self.rfile.read(length) if length else b""
            if url.path == "/login":
                form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}
                tok, err = ra.login(self.client_address[0], form.get("password", ""))
                if not tok:
                    return self._login_page(err, 401)
                return self._redirect("/", {"Set-Cookie": f"ncs={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}"})
            tok = self.headers.get("X-NC-Token")
            if not ra.valid(tok):
                return self._send(401, {"error": "로그인이 만료되었습니다. 새로고침 후 다시 로그인하세요."})
            if url.path == "/api/logout":
                ra.logout(tok)
                return self._send(200, {"ok": True}, extra={"Set-Cookie": "ncs=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
            if url.path not in REMOTE_POST:
                return self._send(403, {"error": "이 기능은 점검 PC에서만 쓸 수 있습니다."})
            if url.path == "/api/heartbeat":   # 원격 화면은 프로그램 창 수명과 무관
                return self._send(200, {"ok": True})
            try:
                body = json.loads(raw or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._send(400, {"error": "JSON 형식이 아닙니다."})
            code, payload = app.handle_post(url.path, body)
            self._send(code, payload)

    return Handler
