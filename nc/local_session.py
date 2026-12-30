"""Local-only browser grants. No passwords, permanent session URLs or cookie auth."""

from __future__ import annotations

import hmac
import re
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit


class LocalSession:
    """One random server capability per run, issued only through a one-use ticket."""

    def __init__(self, state: Path, *, clock=time.monotonic):
        self._clock = clock
        self._state = state
        self._tickets = {}
        self._reload = {}
        self._lock = threading.Lock()
        self._idle = threading.Condition(self._lock)
        self._active = 0
        self._closing = False
        self.stopped = threading.Event()

    def issue(self) -> str:
        with self._lock:
            if self._closing:
                raise RuntimeError("종료 중에는 새 화면을 열 수 없습니다.")
            return self._issue(self._tickets, 60)

    def _issue(self, grants, seconds):
        now = self._clock()
        for key in list(grants):
            if grants[key] <= now:
                del grants[key]
        if len(grants) >= 64:
            del grants[next(iter(grants))]
        key = secrets.token_urlsafe(32)
        grants[key] = now + seconds
        return key

    def exchange(self, ticket: str) -> str | None:
        """The refreshed page receives a new single-use grant, never the old one."""
        if not isinstance(ticket, str) or not re.fullmatch("[A-Za-z0-9_-]{43}", ticket):
            return None
        with self._lock:
            expires = self._tickets.pop(ticket, None) or self._reload.pop(ticket, None)
            if self._closing or not expires or expires <= self._clock():
                return None
            return self._issue(self._reload, 12 * 3600)

    def enter(self):
        with self._lock:
            if self._closing:
                return False
            self._active += 1
            return True

    def leave(self):
        with self._idle:
            self._active -= 1
            self._idle.notify_all()

    def stop_if_idle(self, engine, *, from_request=False):
        # Lock out new HTTP handlers before checking the engine's own admission gate.
        with self._idle:
            # Let an in-flight dashboard refresh finish without making the
            # user repeat an exit or update. Never interrupt a running check.
            self._idle.wait_for(lambda: self._active <= int(from_request) or self._closing, timeout=.5)
            if self._closing:
                return True
            if self._active > int(from_request) or not engine.stop_if_idle():
                return False
            self._closing = True
            self._tickets.clear()
            self._reload.clear()
            self.stopped.set()
            return True

    def theme(self):
        try:
            current = (self._state / "theme.txt").read_text(encoding="ascii")
        except (OSError, UnicodeError):
            return ""
        return current if current in ("light", "dark") else ""

    def save_theme(self, value):
        if value not in ("light", "dark"):
            raise ValueError
        with self._lock:
            self._state.mkdir(parents=True, exist_ok=True)
            path = self._state / "theme.txt"
            if path.is_symlink() or self._state.is_symlink() or getattr(self._state, "is_junction", lambda: False)():
                raise OSError
            import tempfile
            with tempfile.NamedTemporaryFile("w", encoding="ascii", dir=self._state, delete=False) as f:
                tmp = Path(f.name)
                f.write(value)
            try:
                tmp.replace(path)
            finally:
                tmp.unlink(missing_ok=True)


def local_origin_ok(handler, *, write=False):
    headers = handler.headers
    host, port = handler.server.server_address[:2]
    if host != "127.0.0.1" or handler.client_address[0] != host:
        return False
    authority = f"{host}:{port}"
    origins = headers.get_all("Origin", [])
    sites = headers.get_all("Sec-Fetch-Site", [])
    return (
        headers.get_all("Host") == [authority]
        and (origins == ["http://" + authority] or (not write and not origins))
        and (not sites or sites == ["same-origin"] or (not write and sites == ["none"]))
        and handler.path.startswith("/") and not handler.path.startswith("//")
        and "#" not in handler.path
    )


def valid_token(headers, token):
    values = headers.get_all("X-NC-Token", [])
    return (len(values) == 1 and values[0].isascii()
            and hmac.compare_digest(values[0], token))


def installed_handler(base, app):
    """Put the same boundary in front of every installed API, including downloads."""
    session = app.local_session

    class InstalledHandler(base):
        timeout = 12

        def log_message(self, fmt, *args):
            # Never log query strings, authentication grants or request bodies.
            pass

        def end_headers(self):
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                             "img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; "
                             "connect-src 'self'; frame-ancestors 'none'; form-action 'none'")
            super().end_headers()

        def _denied(self):
            return self._send(403, {"error": "트레이의 ‘점검 화면 열기’로 다시 접속하세요."})

        def _dispatch(self, write):
            if not local_origin_ok(self, write=write):
                return self._denied()
            try:
                url = urlsplit(self.path)
            except ValueError:
                return self._denied()
            # The inner router uses urlparse, which treats a trailing ';...' as
            # path parameters. Only canonical paths may cross the session gate.
            if ";" in url.path:
                return self._denied()
            if not session.enter():
                return self._send(503, {"error": "프로그램 종료 중입니다."})
            try:
                if not write and (url.path in ("/", "/index.html") or url.path.startswith("/static/")):
                    return super().do_GET()
                if write:
                    lengths = self.headers.get_all("Content-Length", [])
                    if (url.query or self.headers.get_all("Transfer-Encoding")
                            or self.headers.get_all("Content-Encoding")
                            or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,8}", lengths[0])
                            or len(self.headers.get_all("Content-Type", [])) != 1
                            or self.headers.get_content_type() != "application/json"):
                        return self._send(400, {"error": "요청 형식을 확인하세요."})
                    if url.path == "/api/local-session":
                        if int(lengths[0]) != 2 or self.rfile.read(2) != b"{}":
                            return self._denied()
                        grants = self.headers.get_all("X-NC-Launch", [])
                        replacement = session.exchange(grants[0]) if len(grants) == 1 else None
                        if not replacement:
                            return self._denied()
                        return self._send(200, {"token": app.token, "reload": replacement, "theme": session.theme()})
                if not valid_token(self.headers, app.token):
                    return self._denied()
                if url.path in ("/api/focus", "/api/bye") or url.path.startswith("/api/remote/"):
                    return self._send(404, {"error": "설치판에서는 지원하지 않는 요청입니다."})
                if url.path in ("/report", "/report.xlsx") and not re.fullmatch(
                        r"id=[1-9]\d{0,17}(&download=1)?", url.query):
                    return self._send(400, {"error": "보고서 회차를 확인하세요."})
                return super().do_POST() if write else super().do_GET()
            finally:
                session.leave()

        def do_GET(self):
            self._dispatch(False)

        def do_POST(self):
            self._dispatch(True)

    return InstalledHandler
