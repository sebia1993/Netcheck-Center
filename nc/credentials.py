"""접속 계정 보관.

- 기본: 프로그램 메모리에만 보관(종료하면 사라짐)
- 선택: Windows 자격 증명 관리자(keyring)에 저장해 재시작 후에도 자동 점검 유지
비밀번호는 설정 파일, DB, 로그, 보고서 어디에도 쓰지 않습니다.
"""

from __future__ import annotations

import json
import re
import sys
import threading
from uuid import uuid4
from dataclasses import dataclass

from .secure import dpapi_available, protect_text, redact, unprotect_text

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


_DEVICE_SERVICE = "NetcheckCenter/device-exception-v1"
_DEVICE_BINDING = re.compile(r"(?:[a-f0-9]{32}|[a-f0-9]{64})")
_DEVICE_REFERENCE = re.compile(r"[a-f0-9]{32}")


def _device_user_vault():
    """No platform or alternate-backend downgrade for new device exceptions."""
    if sys.platform != "win32" or not dpapi_available():
        return None
    try:
        from keyring.backends.Windows import WinVaultKeyring

        kr = _keyring()
        return kr if kr is not None and type(kr.get_keyring()) is WinVaultKeyring else None
    except Exception:
        return None


def _decode_device_secret(blob, binding, reference):
    from .device_account_session import _checked_credential

    if not isinstance(blob, str) or not blob.startswith("dpapi1:") or len(blob) > 32768:
        return None
    plaintext, legacy = unprotect_text(blob)
    data = json.loads(plaintext)
    if (legacy is not False or not isinstance(data, dict) or set(data) != {"slot", "target", "u", "p"}
            or data["slot"] != reference or data["target"] != binding):
        return None
    return _checked_credential(Credential(data["u"], data["p"]))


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
        # _remembered can refer to a previous account after a failed save or
        # deletion. Only this projection describes the current generation.
        self._shared_storage = "missing"
        self._shared_review_revision = 0
        # Local editor token is independent of collection revisions and model approvals.
        self._edit_version = uuid4().hex
        self._shared_model_epoch = None

    @property
    def keyring_available(self) -> bool:
        return self._persistent and _keyring() is not None

    @property
    def device_vault_available(self) -> bool:
        return self._persistent and _device_user_vault() is not None

    def stage_device_vault(self, binding, candidate) -> tuple[str, str | None]:
        """Prepare one verified slot; the owning device transaction activates it.

        This never changes active credentials. A failed write or readback
        returns no reference; even a leftover entry cannot be selected by
        lookup because callers must hold the exact active reference.
        """
        from .device_account_session import _checked_credential

        account = _checked_credential(candidate)
        if not isinstance(binding,str) or not _DEVICE_BINDING.fullmatch(binding) or account is None:
            return "storage_failed", None
        kr = _device_user_vault() if self._persistent else None
        if kr is None:
            return "unavailable", None
        reference = uuid4().hex
        try:
            blob = protect_text(json.dumps(dict(slot=reference, target=binding, u=account.username,
                                               p=account.password), ensure_ascii=True, separators=(",",":")))
            if not isinstance(blob,str) or not blob.startswith("dpapi1:") or len(blob) > 32768:
                return "storage_failed", None
        except Exception:
            return "storage_failed", None
        with self._lock:
            try:
                if kr.get_password(_DEVICE_SERVICE, reference) is not None:
                    return "storage_failed", None
            except Exception:
                return "storage_failed", None
            try:
                kr.set_password(_DEVICE_SERVICE, reference, blob)
                recovered = kr.get_password(_DEVICE_SERVICE, reference)
                if recovered == blob and _decode_device_secret(recovered,binding,reference) == account:
                    return "saved", reference
            except Exception:
                pass
            try:
                if kr.get_password(_DEVICE_SERVICE, reference) is not None:
                    kr.delete_password(_DEVICE_SERVICE, reference)
                if kr.get_password(_DEVICE_SERVICE, reference) is None:
                    return "storage_failed", None
            except Exception:
                pass
            return "cleanup_failed", None

    def read_device_vault(self, binding, reference) -> Credential | None:
        """Read only an already authorized reference, never discover old entries."""
        if (not self._persistent or not isinstance(binding,str) or not _DEVICE_BINDING.fullmatch(binding)
                or not isinstance(reference,str) or not _DEVICE_REFERENCE.fullmatch(reference)):
            return None
        kr = _device_user_vault()
        if kr is None:
            return None
        with self._lock:
            try:
                return _decode_device_secret(kr.get_password(_DEVICE_SERVICE, reference), binding, reference)
            except Exception:
                return None

    def discard_device_vault(self, binding, reference) -> bool:
        """Retire exactly one matching slot after its stored reference was detached."""
        if (not self._persistent or not isinstance(binding,str) or not _DEVICE_BINDING.fullmatch(binding)
                or not isinstance(reference,str) or not _DEVICE_REFERENCE.fullmatch(reference)):
            return False
        kr = _device_user_vault()
        if kr is None:
            return False
        with self._lock:
            try:
                blob = kr.get_password(_DEVICE_SERVICE, reference)
                if blob is None:
                    return True
                if _decode_device_secret(blob,binding,reference) is None:
                    return False
                kr.delete_password(_DEVICE_SERVICE, reference)
                return kr.get_password(_DEVICE_SERVICE, reference) is None
            except Exception:
                return False

    def load_saved(self, profiles: list[str]) -> None:
        if not self._persistent:
            return
        kr = _keyring()
        # 공통 계정이 없으면 예전 백본 계정 → Aruba 계정 순으로 옮겨 씀
        with self._lock:
            if self._mem.get(SHARED):
                return
            self._shared_storage = "unknown" if kr is None else "missing"
            if kr is None:
                return
            for p in [SHARED, *LEGACY]:
                try:
                    raw = kr.get_password(SERVICE, p)
                except Exception:
                    self._shared_storage = "unknown"
                    continue
                if raw is None:
                    continue
                self._shared_storage = "unknown"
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
                mark = d.get("model_epoch")
                self._shared_model_epoch = mark if isinstance(mark,str) and re.fullmatch(r"[a-f0-9]{32}",mark) else uuid4().hex
                self._shared_review_revision += 1
                self._edit_version = uuid4().hex
                self._remembered.add(SHARED)
                self._shared_storage = "saved"
                redact.set_account(d["u"], d["p"])
                if p != SHARED or legacy or not isinstance(mark,str) or not re.fullmatch(r"[a-f0-9]{32}",mark):   # 원본은 공통 계정 저장에 성공한 뒤에만 지움
                    self.set(SHARED, self._mem[SHARED], remember=True)
                else:
                    self._delete_profiles(kr, LEGACY)
                break

    def set(self, profile: str, cred: Credential, remember: bool) -> str | None:
        profile = _p(profile)
        cred = Credential(cred.username, cred.password, "")  # enable 비밀번호는 쓰지 않음
        with self._lock:
            self._mem[profile] = cred
            self._shared_model_epoch = uuid4().hex
            self._shared_review_revision += 1
            self._edit_version = uuid4().hex
            self._shared_storage = "unknown" if self._persistent else "session"
            redact.set_account(cred.username, cred.password)   # 장비 출력·로그에 섞인 계정은 **** 로
            if not self._persistent:
                return "이 실행에서는 접속 계정을 메모리에만 보관합니다." if remember else None
            kr = _keyring()
            if remember:
                if kr is None:
                    return "이 PC에서는 자격 증명 관리자를 사용할 수 없어 이번 실행 동안만 기억합니다."
                try:
                    kr.set_password(SERVICE, profile,
                                    protect_text(json.dumps({"u": cred.username, "p": cred.password, "s": cred.secret, "model_epoch":self._shared_model_epoch})))
                    self._remembered.add(profile)
                    self._shared_storage = "saved"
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
            self._shared_storage = "session" if profile in self._mem else "missing"
            if not self._persistent:
                self._remembered.discard(profile)
                return None
            kr = _keyring()
            if kr is None:
                # A fresh process may not have loaded existing saved profiles.
                # An unavailable backend cannot establish that they are absent.
                self._remembered.add(profile)
                self._shared_storage = "unknown"
                return "자격 증명 관리자를 사용할 수 없어 저장된 계정의 삭제를 확인할 수 없습니다."
            warning = self._delete_profiles(kr, (SHARED, *LEGACY))
            if warning:
                self._remembered.add(profile)
                self._shared_storage = "unknown"
            else:
                self._remembered.discard(profile)
            return warning

    def clear(self, profile: str) -> str | None:
        profile = _p(profile)
        with self._lock:
            warning = self.forget_saved(profile)
            self._mem.pop(profile, None)
            self._shared_storage = "unknown" if warning else "missing"
            self._shared_model_epoch = None
            self._shared_review_revision += 1
            self._edit_version = uuid4().hex
            redact.set_account(None, None)
            return warning

    def get(self, profile: str = SHARED) -> Credential | None:
        with self._lock:
            return self._mem.get(_p(profile))

    def shared_storage(self) -> str:
        """Local UI hint only. Never authorize an operation from this value."""
        with self._lock:
            return self._shared_storage

    def review_shared(self) -> tuple[Credential | None, int]:
        """Snapshot the account used by a run plus its private generation.

        This result is for the collector only; it must never be serialized
        in status, settings, diagnostics or a review receipt.
        """
        with self._lock:
            saved = self._mem.get(SHARED)
            copy = Credential(saved.username, saved.password, "") if saved is not None else None
            return copy, self._shared_review_revision

    def model_approval_epoch(self):
        """Opaque credential generation. No username, password or digest."""
        with self._lock:
            return self._shared_model_epoch if self._mem.get(SHARED) else None

    def edit_snapshot(self) -> dict:
        """Keep the displayed identity and its precondition from the same instant."""
        with self._lock:
            return {"credentials": self.status(), "credential_version": self._edit_version}

    def status(self) -> dict[str, dict]:
        with self._lock:
            return {
                p: {"set": True, "username": c.username, "remembered": p in self._remembered}
                for p, c in self._mem.items()
            }
