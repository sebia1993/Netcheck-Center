"""접속 계정 보관.

- 기본: 프로그램 메모리에만 보관(종료하면 사라짐)
- 선택: Windows 자격 증명 관리자(keyring)에 저장해 재시작 후에도 자동 점검 유지
비밀번호는 설정 파일, DB, 로그, 보고서 어디에도 쓰지 않습니다.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass

from .secure import protect_text, redact, unprotect_text

SERVICE = "NetcheckCenter"


@dataclass
class Credential:
    username: str
    password: str
    secret: str = ""


_KR = None
_KR_CHECKED = False


def _keyring():
    """Windows 자격 증명 관리자 백엔드. EXE에서는 자동 탐색이 실패할 수 있어 직접 지정합니다."""
    global _KR, _KR_CHECKED
    if _KR_CHECKED:
        return _KR
    _KR_CHECKED = True
    try:
        import sys

        import keyring  # type: ignore

        if sys.platform == "win32":
            from keyring.backends.Windows import WinVaultKeyring  # type: ignore

            keyring.set_keyring(WinVaultKeyring())
        backend = keyring.get_keyring()
        name = type(backend).__module__ + "." + type(backend).__name__
        if "fail" in name.lower() or "null" in name.lower():
            return None
        _KR = keyring
    except Exception:
        _KR = None
    return _KR


SHARED = "shared"
LEGACY = ("backbone", "aruba")  # v1.4.0 이하: 백본·Aruba 계정을 따로 저장했음


def _p(profile: str) -> str:
    """계정은 하나(공통)만 씁니다. 예전 이름(backbone/aruba)도 같은 계정으로 봅니다."""
    return SHARED


class CredentialStore:
    def __init__(self, persistent: bool = True) -> None:
        self._persistent = persistent
        self._lock = threading.RLock()
        self._mem: dict[str, Credential] = {}
        self._remembered: set[str] = set()

    @property
    def keyring_available(self) -> bool:
        return self._persistent and _keyring() is not None

    def load_saved(self, profiles: list[str]) -> None:
        if not self._persistent:
            return
        kr = _keyring()
        if kr is None:
            return
        # 공통 계정이 없으면 예전 백본 계정 → Aruba 계정 순으로 옮겨 씀
        with self._lock:
            for p in [SHARED, *LEGACY]:
                if self._mem.get(SHARED):
                    break
                try:
                    raw = kr.get_password(SERVICE, p)
                except Exception:
                    continue
                if not isinstance(raw, str) or not raw:
                    continue
                try:
                    text, legacy = unprotect_text(raw)
                    d = json.loads(text)
                    if not isinstance(d, dict) or any(
                        not isinstance(d.get(key), str) or not d[key] for key in ("u", "p")
                    ):
                        continue
                except (ValueError, KeyError, OSError, TypeError, AttributeError):
                    continue
                self._mem[SHARED] = Credential(d["u"], d["p"], "")
                self._remembered.add(SHARED)
                redact.set_account(d["u"], d["p"])
                if p != SHARED or legacy:   # 원본은 공통 계정 저장에 성공한 뒤에만 지움
                    self.set(SHARED, self._mem[SHARED], remember=True)
                else:
                    self._delete_profiles(kr, LEGACY)

    def set(self, profile: str, cred: Credential, remember: bool) -> str | None:
        profile = _p(profile)
        cred = Credential(cred.username, cred.password, "")  # enable 비밀번호는 쓰지 않음
        with self._lock:
            self._mem[profile] = cred
            redact.set_account(cred.username, cred.password)   # 장비 출력·로그에 섞인 계정은 **** 로
            if not self._persistent:
                return "이 실행에서는 접속 계정을 메모리에만 보관합니다." if remember else None
            kr = _keyring()
            if remember:
                if kr is None:
                    return "이 PC에서는 자격 증명 관리자를 사용할 수 없어 이번 실행 동안만 기억합니다."
                try:
                    kr.set_password(SERVICE, profile,
                                    protect_text(json.dumps({"u": cred.username, "p": cred.password, "s": cred.secret})))
                    self._remembered.add(profile)
                except Exception as exc:  # pragma: no cover
                    return f"자격 증명 관리자 저장 실패: {type(exc).__name__}"
                return self._delete_profiles(kr, LEGACY)
            return self.forget_saved(profile)

    @staticmethod
    def _delete_profiles(kr, profiles) -> str | None:
        failed = False
        for name in profiles:
            try:
                # Backends report a missing entry as a delete error; absence is
                # already the desired state, while lookup failures are uncertain.
                if kr.get_password(SERVICE, name) is not None:
                    kr.delete_password(SERVICE, name)
            except Exception:
                failed = True
        if failed:
            return "자격 증명 관리자 삭제 실패: 저장된 계정이 남아 있을 수 있습니다."
        return None

    def forget_saved(self, profile: str) -> str | None:
        profile = _p(profile)
        with self._lock:
            if not self._persistent:
                self._remembered.discard(profile)
                return None
            kr = _keyring()
            if kr is None:
                # A fresh process may not have loaded existing saved profiles.
                # An unavailable backend cannot establish that they are absent.
                self._remembered.add(profile)
                return "자격 증명 관리자를 사용할 수 없어 저장된 계정의 삭제를 확인할 수 없습니다."
            warning = self._delete_profiles(kr, (SHARED, *LEGACY))
            if warning:
                self._remembered.add(profile)
            else:
                self._remembered.discard(profile)
            return warning

    def clear(self, profile: str) -> str | None:
        profile = _p(profile)
        with self._lock:
            warning = self.forget_saved(profile)
            self._mem.pop(profile, None)
            redact.set_account(None, None)
            return warning

    def get(self, profile: str = SHARED) -> Credential | None:
        with self._lock:
            return self._mem.get(_p(profile))

    def status(self) -> dict[str, dict]:
        with self._lock:
            return {
                p: {"set": True, "username": c.username, "remembered": p in self._remembered}
                for p, c in self._mem.items()
            }
