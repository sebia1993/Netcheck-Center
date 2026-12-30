"""보안: 저장 데이터 암호화와 계정 가리기.

1) 점검 DB 암호화(AES-256-GCM)
   - 키는 처음 실행 때 무작위로 만들고 data\\db.key 에 저장합니다.
   - Windows에서는 그 키를 DPAPI(현재 Windows 사용자 전용)로 한 번 더 잠급니다.
     → DB 파일과 키 파일을 다른 PC나 다른 사용자 계정으로 가져가도 열 수 없습니다.
2) 자격 증명 관리자에 넣는 접속 계정도 DPAPI로 암호화해 넣습니다.
3) 계정 가리기: 접속 계정(TACACS 등)이 장비 출력·로그·오류 문구에 섞여 있으면
   저장·기록 전에 **** 로 바꿉니다. 1자 아이디·1~2자 비밀번호는 IP·CPU 값과 구별하기 위해
   계정 필드, 로그인 프롬프트와 인증 문맥에서만 가립니다.
"""

from __future__ import annotations

import ast
import base64
import errno
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import sys
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from pathlib import Path

PREFIX = b"NC1"          # 암호화된 DB 값 표시
ENTROPY = b"NetcheckCenter/v1"
MASK = "****"


class KeyUnavailable(Exception):
    """키 파일을 이 PC·사용자에서 풀 수 없음(다른 PC에서 가져온 DB 등)."""


# ------------------------------------------------------------------ Windows DPAPI

def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def mk(b: bytes):
        buf = ctypes.create_string_buffer(b, len(b))
        return BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    src, _k1 = mk(data)
    ent, _k2 = mk(ENTROPY)
    out = BLOB()
    crypt32 = ctypes.windll.crypt32
    if protect:
        ok = crypt32.CryptProtectData(ctypes.byref(src), "NetcheckCenter", ctypes.byref(ent), None, None, 0x1,
                                      ctypes.byref(out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(src), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out))
    if not ok:
        raise OSError(ctypes.GetLastError(), "DPAPI 실패")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def dpapi_available() -> bool:
    return sys.platform == "win32"


def protect_text(s: str) -> str:
    """자격 증명 관리자 등에 넣을 문자열 암호화. Windows가 아니면 표시만 붙여 그대로 둠."""
    if dpapi_available():
        return "dpapi1:" + base64.b64encode(_dpapi(s.encode("utf-8"), True)).decode()
    return "plain1:" + s


def unprotect_text(s: str) -> tuple[str, bool]:
    """(원문, 예전 평문 형식이었는지)."""
    if s.startswith("dpapi1:"):
        return _dpapi(base64.b64decode(s[7:]), False).decode("utf-8"), False
    if s.startswith("plain1:"):
        return s[7:], False
    return s, True   # v1.5.4 이하: 평문 JSON


# ------------------------------------------------------------------ DB 암호화

class Cipher:
    def __init__(self, key: bytes, protected: bool) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self._aes = AESGCM(key)
        self._mac = hashlib.sha256(b"nc-index" + key).digest()
        self.protected = protected   # 키가 DPAPI로 잠겨 있는지

    def enc(self, data: bytes) -> bytes:
        nonce = os.urandom(12)
        return PREFIX + nonce + self._aes.encrypt(nonce, data, None)

    def dec(self, blob: bytes) -> bytes:
        return self._aes.decrypt(blob[3:15], blob[15:], None)

    def tag(self, text: str) -> str:
        """같은 값인지 비교용(원문을 알 수 없는 해시). 중복 확인에 사용."""
        return hmac.new(self._mac, text.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def is_encrypted(v) -> bool:
    return isinstance(v, (bytes, bytearray, memoryview)) and bytes(v[:3]) == PREFIX


# 새 DB는 변환 완료 표시 자체를 암호화해 기동 시 키를 검증합니다.
ENCRYPTION_VERSION = b"NetcheckCenter/db-encryption/1"
ENCRYPTED_COLUMNS = {
    "runs": ("summary",),
    "baselines": ("data",),
    "ifnet_history": ("data",),
    "admin_receipts": ("data",),
    "device_results": ("data",),
    "events": ("text",),
    "vrrp_history": ("grp", "text", "log_time"),
    "raw_outputs": ("error", "output"),
}


def verify_database_key(db: sqlite3.Connection, cipher: Cipher | None) -> bool:
    """키 불일치 시 쓰기 전에 중단합니다. 현재 버전의 변환 완료 표시가 있으면 True."""
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    marker = (db.execute("SELECT probe FROM nc_encryption WHERE id=1").fetchone()
              if "nc_encryption" in tables else None)
    sample = marker
    if sample is None:
        # 이전 버전은 표시가 없으므로, 평문과 암호문이 섞여 있어도 암호문 하나를 찾습니다.
        for table, fields in ENCRYPTED_COLUMNS.items():
            if table not in tables:
                continue
            for field in fields:
                sample = db.execute(
                    f"SELECT {field} FROM {table} WHERE typeof({field})='blob' AND substr({field},1,3)=? LIMIT 1",
                    (PREFIX,),
                ).fetchone()
                if sample is not None:
                    break
            if sample is not None:
                break
    if sample is None:
        return False
    if cipher is None:
        raise KeyUnavailable("암호화된 점검 기록에 필요한 db.key가 없습니다.")
    from cryptography.exceptions import InvalidTag

    try:
        value = cipher.dec(sample[0])
    except (InvalidTag, TypeError, ValueError) as exc:
        raise KeyUnavailable("점검 기록과 db.key가 일치하지 않거나 기록이 손상되었습니다.") from exc
    return marker is not None and value == ENCRYPTION_VERSION


_KEY_LOCK = threading.Lock()


@contextmanager
def _key_file_lock(path: Path):
    # Keep this sidecar: unlinking a locked inode lets another process lock a
    # different file. OS locks are released even if the first launcher crashes.
    with _KEY_LOCK:
        fd = os.open(str(path) + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, "r+b") as lock:
            if sys.platform == "win32":
                import msvcrt

                # CRT locks may extend past EOF. Do not read/write this byte
                # before acquisition: another owner's lock also denies I/O.
                while True:
                    lock.seek(0)
                    try:
                        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                            raise
                        time.sleep(0.05)
                try:
                    yield
                finally:
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def _read_key(path: Path) -> Cipher:
    raw = path.read_bytes()
    if raw.startswith(b"DPAPI1"):
        if not dpapi_available():
            raise KeyUnavailable("Windows DPAPI로 잠긴 키입니다.")
        try:
            key = _dpapi(raw[6:], False)
            if len(key) != 32:
                raise ValueError("잘못된 키 길이")
            return Cipher(key, True)
        except (OSError, ValueError) as exc:
            raise KeyUnavailable("이 PC·사용자에서 키를 풀 수 없습니다.") from exc
    if raw.startswith(b"PLAIN1") and len(raw) == 38:
        return Cipher(raw[6:], False)
    raise KeyUnavailable("키 파일 형식이 잘못되었습니다.")


def _write_new_key(path: Path) -> None:
    key = os.urandom(32)
    data = b"DPAPI1" + _dpapi(key, True) if dpapi_available() else b"PLAIN1" + key
    fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def load_or_create_key(path: Path, *, database: Path | None = None) -> Cipher:
    """처음 설치하거나 평문 DB만 있는 경우 새 키를 만들고, 키 분실 시에는 중단합니다."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _key_file_lock(path):
            try:
                return _read_key(path)
            except FileNotFoundError:
                pass
            if database is not None:
                try:
                    database.stat()
                except FileNotFoundError:
                    pass
                else:
                    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
                        verify_database_key(db, None)
            _write_new_key(path)
            # Every caller uses the committed envelope, including the creator.
            return _read_key(path)
    except sqlite3.Error as exc:
        raise KeyUnavailable("기존 점검 기록을 확인할 수 없어 키를 생성하지 않았습니다.") from exc
    except OSError as exc:
        raise KeyUnavailable("db.key를 읽거나 저장할 수 없습니다. 파일과 폴더 권한을 확인하세요.") from exc


# ------------------------------------------------------------------ 계정 가리기

_USER_LABEL = r"(?:user(?:[ _-]?(?:name|id))?|login(?:[ _-]?(?:name|as))?|account|uid|아이디|사용자|계정)"
_SECRET_LABEL = r"(?:(?:enable|login)[ _-]+)?(?:password|passwd|pwd|pw|secret|비밀번호|암호)"
_USER_KEY = re.compile(_USER_LABEL, re.I)
_SECRET_KEY = re.compile(_SECRET_LABEL, re.I)
_CREDENTIAL_FIELD = re.compile(
    rf"(?<![\w@.-])(?P<label>{_USER_LABEL}|{_SECRET_LABEL})(?![\w@.-])"
    r"(?P<separator>['\"]?\s*[:=]\s*|[ \t]+(?:is[ \t]+)?)", re.I,
)
_QUOTED_VALUE = re.compile(r'''"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\([^()\r\n]*\)''')
_AUTH_CONTEXT = re.compile(r"\b(?:ssh|sshs|telnet|auth(?:entication)?|login|logged)\b", re.I)
_INVALID_USER_PREFIX = re.compile(r"\binvalid[ \t]+$", re.I)
_USER_AUTH_SUFFIX = re.compile(
    r"[ \t]+(?:failed[ \t]+to[ \t]+authenticate|(?:authentication|login)[ \t]+failed)\b", re.I,
)
_AUTH_USER_PREFIX = re.compile(
    r"\b(?:(?:authentication|login)\s+(?:failed|succeeded|successful)\s+for|"
    r"(?:failed|accepted)\s+(?:password|publickey)\s+for|logging\s+in\s+as)"
    r"\s+(?:(?:invalid\s+)?user\s+)?", re.I,
)
_LOGIN_VALUE = re.compile(
    r'''(?<!\S)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s]+)'''
    r"(?=\s+(?:logged\s+(?:in|out)|authenticated|로그인|로그아웃)\b)", re.I,
)
# A digit in an IP, a percentage or a slot/port is not a complete credential.
_VALUE_END = re.compile(r'''[\s,;)\]}'"]''')


def _short_value(text: str, start: int, rx: re.Pattern | None) -> tuple[int, str] | None:
    """Return only an exact credential value span, retaining its quote syntax."""
    if rx is None:
        return None
    quoted = _QUOTED_VALUE.match(text, start)
    if quoted:
        end = quoted.end()
        token = quoted.group()
        try:
            value = token[1:-1] if token.startswith("(") else json.loads(token)
        except ValueError:
            try:
                value = ast.literal_eval(token)
            except (SyntaxError, ValueError):
                value = token[1:-1]  # Literal newlines in a device's quoted echo.
        if isinstance(value, str) and rx.fullmatch(value):
            return end, token[0] + MASK + token[-1]
        # Never reinterpret a nonmatching quoted string's opening quote as a password.
        return None
    match = rx.match(text, start)
    if match:
        end = match.end()
        if end == len(text) or _VALUE_END.match(text[end]):
            return end, MASK
        if text[end] == "." and (end + 1 == len(text) or text[end + 1].isspace()):
            return end, MASK
    return None


def _mask_short_contexts(text: str, users: re.Pattern | None, secrets: re.Pattern | None) -> str:
    spans: list[tuple[int, int, str]] = []
    for match in _CREDENTIAL_FIELD.finditer(text):
        label = match["label"]
        rx = users if _USER_KEY.fullmatch(label) else secrets
        value = _short_value(text, match.end(), rx)
        if value is None:
            continue
        if label.lower() == "user" and not any(c in match["separator"] for c in ":="):
            # Aruba CPU reports use `user 7.2%`; a bare `user 7` also needs auth context.
            line = text[text.rfind("\n", 0, match.start()) + 1:match.start()]
            if not (_AUTH_CONTEXT.search(line) or _INVALID_USER_PREFIX.search(line)
                    or _USER_AUTH_SUFFIX.match(text, value[0]) or _QUOTED_VALUE.match(text, match.end())):
                continue
        spans.append((match.end(), *value))
    if users is not None:
        for match in _AUTH_USER_PREFIX.finditer(text):
            value = _short_value(text, match.end(), users)
            if value is not None:
                spans.append((match.end(), *value))
        for match in _LOGIN_VALUE.finditer(text):
            value = _short_value(text, match.start(), users)
            if value is not None and value[0] == match.end():
                spans.append((match.start(), *value))
    parts, cursor = [], 0
    for start, end, replacement in sorted(spans):
        if start < cursor:
            continue
        parts.extend((text[cursor:start], replacement))
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def _mask_text(text: str, regular: re.Pattern | None, users: re.Pattern | None,
               secrets: re.Pattern | None) -> str:
    # Migration passes serialized JSON. Decode strings before masking so quotes,
    # escapes, object keys, numbers and device identifiers keep their meanings.
    if text.lstrip().startswith(("{", "[")):
        try:
            document = json.loads(text)

            def scrub(value, key=""):
                if isinstance(value, str):
                    context = users if _USER_KEY.fullmatch(key) else secrets if _SECRET_KEY.fullmatch(key) else None
                    if context is not None and context.fullmatch(value):
                        return MASK
                    return _mask_text(value, regular, users, secrets)
                if isinstance(value, dict):
                    return {k: scrub(v, k) for k, v in value.items()}
                if isinstance(value, list):
                    return [scrub(v) for v in value]
                return value

            masked = scrub(document)
            return json.dumps(masked, ensure_ascii=False) if masked != document else text
        except (ValueError, TypeError, RecursionError):
            # Malformed or excessively nested diagnostics must not break logging.
            pass
    if users is not None or secrets is not None:
        text = _mask_short_contexts(text, users, secrets)
    return regular.sub(MASK, text) if regular else text


class Redactor:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._users: set[str] = set()
        self._secrets: set[str] = set()
        self._re: re.Pattern | None = None
        self._short_user: re.Pattern | None = None
        self._short_secret: re.Pattern | None = None

    def set_account(self, username: str | None, password: str | None) -> None:
        with self._lock:
            self._users = {username} if username and len(username) >= 2 else set()
            self._secrets = {password} if password and len(password) >= 3 else set()
            self._short_user = re.compile(re.escape(username), re.I) if username and len(username) < 2 else None
            self._short_secret = re.compile(re.escape(password), re.I) if password and len(password) < 3 else None
            parts = []
            for s in sorted(self._secrets, key=len, reverse=True):
                parts.append(re.escape(s))                                   # 비밀번호: 어디에 있든
            for u in sorted(self._users, key=len, reverse=True):
                pattern = r"(?<![\w.@-])" + re.escape(u) + r"(?![\w@-])"
                # These literal CLI labels are also common login names. Limit
                # exceptions to recognized metric rows, never to passwords.
                if u.casefold() == "admin":
                    pattern += r"(?![ \t]+state[ \t]+(?:up|down),[ \t]+vr[ \t]+state\b)"
                elif u.casefold() == "user":
                    pattern += r"(?![ \t]+\d+(?:\.\d+)?%,[ \t]+system[ \t]+\d+(?:\.\d+)?%)"
                parts.append(pattern)
            self._re = re.compile("|".join(parts), re.I) if parts else None

    def __call__(self, text):
        if not text or not isinstance(text, str):
            return text
        with self._lock:
            rx, users, secrets = self._re, self._short_user, self._short_secret
        return _mask_text(text, rx, users, secrets) if rx or users or secrets else text

    @property
    def active(self) -> bool:
        with self._lock:
            return any((self._re, self._short_user, self._short_secret))


redact = Redactor()


class RedactLogFilter(logging.Filter):
    """로그 파일에도 계정이 남지 않게."""

    def __init__(self, formatter: logging.Formatter | None = None) -> None:
        super().__init__()
        self._formatter = formatter or logging.Formatter()

    def filter(self, record: logging.LogRecord) -> bool:
        if redact.active:
            try:
                msg = record.getMessage()
            except Exception:
                # Logging's error fallback otherwise prints the raw args.
                msg = "로그 메시지 형식 오류"
                record.msg, record.args = msg, ()
            new = redact(msg)
            if new != msg:
                record.msg, record.args = new, ()
            if record.exc_text:
                record.exc_text = redact(record.exc_text)
            elif record.exc_info:
                record.exc_text = redact(self._formatter.formatException(record.exc_info))
            if record.stack_info:
                record.stack_info = redact(record.stack_info)
        return True
