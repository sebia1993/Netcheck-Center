"""Current-user profiles for the installed edition, separate from the ZIP edition.

The caller holds the desktop lock from before opening a profile until every
database connection has closed. A first import is built in a sibling directory
and published by a single rename. Nothing here ever moves the original files.
"""
from __future__ import annotations

import ctypes
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
from typing import Callable
import uuid

from . import credentials, profile_dialogs, secure
from .config import BACKUP_NAME, ConfigStore, validate
from .store import Store

_MARKER = ".netcheck-profile.json"
_DATABASE = "netcheck.sqlite3"
_PORTABLE_SERVICE = "NetcheckCenter"
_DEVICE_SUFFIX = "/device-exception-v1"
_HISTORY = tuple(secure.ENCRYPTED_COLUMNS)
_TABLES = {*_HISTORY, "nc_encryption", "device_account_requirements",
           "device_account_vault_refs", "sqlite_sequence"}


class ProfileRequired(RuntimeError):
    """A human must pick an import or choose a fresh profile before scheduling."""


def _local_data() -> Path:
    if sys.platform == "win32":
        # Do not trust a launcher-supplied path for data removal.
        path = ctypes.create_unicode_buffer(260)
        if ctypes.WinDLL("shell32").SHGetFolderPathW(None, 28, None, 0, path) or not path.value:
            raise RuntimeError("현재 Windows 사용자의 앱 데이터 경로를 확인하지 못했습니다.")
        return Path(path.value)
    return Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local/share").absolute()


def profile_root(demo: bool = False) -> Path:
    return _local_data() / "NetcheckCenter" / "profiles" / ("demo" if demo else "production")


def _plain(path: Path, *, directory: bool = False) -> bool:
    """Only work with local regular files, never redirected or shared file names."""
    try:
        entry = path.lstat()
    except FileNotFoundError:
        return False
    reparse = getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    valid = stat.S_ISDIR(entry.st_mode) if directory else stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1
    if reparse or not valid:
        raise RuntimeError(f"연결 또는 공유 경로에는 작업할 수 없습니다. {path}")
    return True


def _directory(folder: Path) -> bool:
    if not folder.is_absolute() or ".." in folder.parts or folder.drive.startswith("\\\\"):
        raise RuntimeError("이 PC의 절대 경로를 지정하세요.")
    for parent in reversed(folder.parents):
        _plain(parent, directory=True)
    return _plain(folder, directory=True)


def _data(root: Path, demo: bool) -> Path:
    return root / ("data-demo" if demo else "data")


def _read_owner(root: Path, *, pending_for: Path | None = None) -> dict:
    profile = pending_for or root
    if profile not in (profile_root(False), profile_root(True)) or not _directory(root):
        raise RuntimeError("현재 사용자의 설치형 데이터 폴더가 아닙니다.")
    marker = root / _MARKER
    if not _plain(marker):
        raise RuntimeError(f"설치 정보가 없는 데이터 폴더를 보존했습니다. {root}")
    record = json.loads(marker.read_text(encoding="utf-8"))
    if (not isinstance(record, dict) or record.get("profile") != profile.name
            or record.get("product") != "NetcheckCenter" or record.get("format") != 1
            or not isinstance(record.get("id"), str) or not re.fullmatch("[0-9a-f]{32}", record["id"])):
        raise RuntimeError("설치형 데이터의 소유 정보를 확인할 수 없습니다.")
    if pending_for and (root.parent != profile.parent or record.get("staging") != root.name
                        or not root.name.startswith(f".creating-{profile.name}-")):
        raise RuntimeError("이전 작업의 임시 폴더를 확인할 수 없습니다.")
    return record


def migrated_from(root: Path) -> Path | None:
    """A hint only. Verify the scheduled task owner separately before changing it."""
    source = _read_owner(root).get("source")
    return Path(source) if isinstance(source, str) and Path(source).is_absolute() else None


def _vault_name(record: dict) -> str:
    return f"NetcheckCenter/installed-v1/{record['id']}"


def _vault():
    if sys.platform != "win32":
        return None
    vault = credentials._device_user_vault()
    if vault is None:
        raise RuntimeError("Windows 자격 증명 관리자를 확인하지 못했습니다.")
    return vault


def _slots(db: sqlite3.Connection):
    """Only the recorded device binding and its exact vault reference are authoritative."""
    for binding, reference in db.execute("SELECT target, reference FROM device_account_vault_refs"):
        if (not isinstance(binding, str) or not credentials._DEVICE_BINDING.fullmatch(binding)
                or not isinstance(reference, str) or not credentials._DEVICE_REFERENCE.fullmatch(reference)):
            raise RuntimeError("장비별 계정의 보관함 연결을 확인할 수 없습니다.")
        yield binding, reference


def _prepare_shared(vault) -> str | None:
    """Prepare the normal account mask before Store encrypts any legacy plaintext history."""
    if vault is None:
        return None
    for name in (credentials.SHARED, *credentials.LEGACY):
        protected = vault.get_password(_PORTABLE_SERVICE, name)
        if protected is None:
            continue
        value, _ = secure.unprotect_text(protected)
        raw = json.loads(value)
        if not isinstance(raw, dict) or not all(isinstance(raw.get(k), str) and raw[k] for k in ("u", "p")):
            raise RuntimeError("이전 공통 계정 형식을 확인할 수 없습니다.")
        secure.redact.set_account(raw["u"], raw["p"])
        return secure.protect_text(value)
    return None


@contextmanager
def _copy_vault(db: sqlite3.Connection, destination: str, vault, shared: str | None):
    """Copy verified protected values. Never delete or relabel the ZIP edition's accounts."""
    if vault is None:
        yield
        return
    additions = []
    try:
        def put(service, key, blob):
            if vault.get_password(service, key) is not None:
                raise RuntimeError("이전할 계정의 대상이 이미 있습니다.")
            additions.append((service, key))
            vault.set_password(service, key, blob)
            if vault.get_password(service, key) != blob:
                raise RuntimeError("이전한 계정의 저장 결과를 확인할 수 없습니다.")

        if shared is not None:
            put(destination, credentials.SHARED, shared)
        for target, reference in _slots(db):
            protected = vault.get_password(_PORTABLE_SERVICE + _DEVICE_SUFFIX, reference)
            if protected is None:
                # Keep the missing slot and its requirement. No fallback to the shared password.
                continue
            if credentials._decode_device_secret(protected, target, reference) is None:
                raise RuntimeError("이전 장비별 계정의 대상을 확인할 수 없습니다.")
            put(destination + _DEVICE_SUFFIX, reference, protected)
        yield
    except BaseException:
        for service, key in additions:
            if vault.get_password(service, key) is not None:
                vault.delete_password(service, key)
        raise


def _read_database(path: Path):
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)


def _check_tables(db: sqlite3.Connection) -> set[str]:
    names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if (not {"runs", "device_results"} <= names or names - _TABLES
            or db.execute("SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view')").fetchone()):
        raise RuntimeError("지원하는 Netcheck 점검 기록 형식이 아닙니다.")
    return names


def _check_database_files(data: Path) -> bool:
    _directory(data)
    for name in ("db.key", "db.key.lock", _DATABASE + "-wal", _DATABASE + "-shm", _DATABASE + "-journal"):
        _plain(data / name)
    return _plain(data / _DATABASE)


def _check_existing(root: Path, demo: bool) -> None:
    data = _data(root, demo)
    config = data if demo else root / "config"
    for folder in (config, root / "state", root / ("장비이미지-데모" if demo else "장비이미지"), root / "보고서"):
        _directory(folder)
    for file in (config / "config.json.lock", config / "config.tmp", config / ".portable-restore.dat",
                 root / "state" / BACKUP_NAME, root / "state" / "설정백업.tmp", root / "state" / "theme.txt",
                 root / "state/startup-migration.json", data / "netcheck.log"):
        _plain(file)
    if not (_check_database_files(data) and _plain(data / "db.key") and _plain(config / "config.json")):
        raise RuntimeError("설치형 설정이나 DB, 키가 누락됐습니다. 기존 데이터는 보존했습니다.")
    with closing(_read_database(data / _DATABASE)) as db:
        _check_tables(db)
        if not secure.verify_database_key(db, secure._read_key(data / "db.key")):
            raise RuntimeError("점검 기록과 설치형 DB 키를 확인하지 못했습니다.")


def verify_profiles() -> None:
    """Read-only preflight under maintenance locks. Never bootstrap a missing profile."""
    for demo in (False, True):
        root = profile_root(demo)
        if _directory(root):
            _read_owner(root)
            _check_existing(root, demo)
            data = _data(root, demo)
            config = (data if demo else root / "config") / "config.json"
            validate(json.loads(config.read_text(encoding="utf-8-sig")), loading=True)
            with closing(_read_database(data / _DATABASE)) as db:
                if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise RuntimeError("설치형 점검 기록의 무결성 검사가 실패했습니다.")


def _copy_database(source: Path, destination: Path):
    """Freeze new writes until the committed snapshot, including WAL, is copied."""
    def progress(status, remaining, total):
        if status in (sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_BUSY):
            raise RuntimeError("이전 점검 DB가 사용 중입니다. 이전 프로그램을 종료하세요.")

    # The backup reader must not be the same connection that holds the write lock.
    with closing(sqlite3.connect(source.as_uri() + "?mode=rw", uri=True, timeout=1)) as gate:
        gate.execute("BEGIN IMMEDIATE")
        with closing(_read_database(source)) as original, closing(sqlite3.connect(destination)) as copy:
            _check_tables(original)
            original.backup(copy, pages=512, progress=progress)
            if copy.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise RuntimeError("점검 기록 사본에 오류가 있습니다.")
            summary = "SELECT count(*), max(id) FROM runs"
            if copy.execute(summary).fetchone() != original.execute(summary).fetchone():
                raise RuntimeError("점검 기록의 회차를 확인하지 못했습니다.")
        gate.rollback()


def _copy_zip(source: Path, stage: Path) -> bool:
    from .instance import running_instance
    from .server import IMAGE_EXT, IMAGE_NAMES

    if not _directory(source) or source.is_relative_to(profile_root().parent):
        raise RuntimeError("기존 ZIP을 풀어 사용하던 폴더를 선택하세요.")
    config = source / "config"
    data = source / "data"
    if not _directory(config) or not _plain(config / "config.json"):
        raise RuntimeError("선택한 폴더에 config/config.json이 없습니다.")
    if running_instance(data_dir=data):
        raise RuntimeError("이전 프로그램을 종료한 뒤 다시 시도하세요.")
    contents = (config / "config.json").read_bytes()
    raw = json.loads(contents.decode("utf-8-sig"))
    if not isinstance(raw, dict) or not isinstance(raw.get("devices"), list):
        raise RuntimeError("가져올 장비 목록을 확인할 수 없습니다.")
    validate(raw, loading=True)
    (stage / "config").mkdir()
    (stage / "config/config.json").write_bytes(contents)
    if _plain(config / ".portable-restore.dat"):
        shutil.copyfile(config / ".portable-restore.dat", stage / "config/.portable-restore.dat")
    images = source / "장비이미지"
    if _directory(images):
        names = {s.lower() for s in IMAGE_NAMES.values()}
        for file in images.iterdir():
            if file.stem.lower() in names and file.suffix.lower() in IMAGE_EXT and _plain(file):
                (stage / images.name).mkdir(exist_ok=True)
                shutil.copyfile(file, stage / images.name / file.name)
    found = _check_database_files(data)
    if found:
        if _plain(data / "db.key"):
            shutil.copyfile(data / "db.key", stage / "data/db.key")
        _copy_database(data / _DATABASE, stage / "data" / _DATABASE)
    elif any((data / name).exists() for name in ("db.key", _DATABASE + "-wal", _DATABASE + "-journal")):
        raise RuntimeError("이전 DB 파일이 누락돼 이관을 중단했습니다.")
    if contents != (config / "config.json").read_bytes() or running_instance(data_dir=data):
        raise RuntimeError("이전 프로그램의 설정이 변경됐습니다. 종료하고 다시 시도하세요.")
    return found


def _summary(source: Path) -> str:
    config = source / "config/config.json"
    if not _directory(config.parent) or not _plain(config):
        raise RuntimeError("선택한 폴더에 config/config.json이 없습니다.")
    raw = validate(json.loads(config.read_text(encoding="utf-8-sig")), loading=True)
    note = f"{source}\n{raw['site_name']} · 장비 {len(raw['devices'])}대"
    if not _check_database_files(source / "data"):
        return note + "\n설정만 발견했습니다. 이력과 계정을 가져오지 않고 자동 점검을 끕니다."
    with closing(_read_database(source / "data" / _DATABASE)) as db:
        _check_tables(db)
        count, latest = db.execute("SELECT count(*), max(started) FROM runs").fetchone()
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(latest)) if latest else "기록 없음"
    return note + f"\n점검 이력 {count}건 · 마지막 점검 {stamp}"


def _source_choice() -> Path | None:
    from .wintask import previous_folder

    legacy = previous_folder()
    backup = profile_root().parents[1] / BACKUP_NAME
    labels = {"new": "새로 시작", "browse": "기존 ZIP 폴더 선택"}
    notes = ["같은 Windows 계정에서 사용한 이전 프로그램은 먼저 종료하세요.",
             "폴더를 선택하면 설정과 점검 이력을 복사하고 원본은 그대로 둡니다."]
    if legacy and (legacy / "config/config.json").is_file():
        try:
            preview = _summary(legacy)
        except (OSError, ValueError, RuntimeError, sqlite3.Error, OverflowError):
            notes.append("예약된 프로그램의 폴더를 읽지 못했습니다. 기존 폴더를 직접 선택해 주세요.")
        else:
            labels["found"] = "발견한 폴더 사용"
            notes.append(preview)
    if backup.is_file():
        labels["backup"] = "설정만 가져오기"
        notes.append("설정 사본만 가져오면 이력·계정은 연결되지 않으며 자동 점검은 꺼집니다.")
    choice = profile_dialogs.choose("Netcheck Center 시작", "장비 목록을 어떻게 시작할까요?",
                                    "\n".join(notes), labels, "new" if len(labels) == 2 else None)
    if choice == "new":
        return None
    if choice == "backup":
        return backup
    if choice == "found":
        return legacy
    if choice == "browse":
        source = profile_dialogs.choose_legacy_folder()
        if source and profile_dialogs.choose(
            "Netcheck Center 설정 이전", "이 폴더의 설정과 이력을 가져올까요?", _summary(source),
            {"import": "이 폴더 사용"},
        ) == "import":
            return source
    raise ProfileRequired("처음 시작을 취소했습니다.")


def _stage(stage: Path, root: Path, demo: bool, source: Path | None):
    record = {"product": "NetcheckCenter", "format": 1, "profile": root.name,
              "id": uuid.uuid4().hex, "staging": stage.name}
    # A machine reset can interrupt the initial import. Mark ownership before
    # creating sensitive files, then record a full import before copying vault slots.
    (stage / _MARKER).write_text(json.dumps(record), encoding="utf-8")
    os.environ["NC_STATE_DIR"] = str(stage / "state")
    data = _data(stage, demo)
    data.mkdir()
    full = False
    if demo:
        from .demo import DEMO_CONFIG
        (data / "config.json").write_text(json.dumps(DEMO_CONFIG, ensure_ascii=False), encoding="utf-8")
    elif source is not None:
        if source == root.parents[1] / BACKUP_NAME and _plain(source):
            (stage / "state").mkdir()
            shutil.copyfile(source, stage / "state" / BACKUP_NAME)
        else:
            full = _copy_zip(source, stage)
            if full:
                record["source"] = str(source)
    config = ConfigStore(data / "config.json" if demo else stage / "config/config.json", backup=not demo)
    if source is not None and not full:
        settings = config.get()
        settings["schedule"]["enabled"] = False
        config.save(settings)
    db_path = data / _DATABASE
    cipher = secure.load_or_create_key(data / "db.key", database=db_path)
    vault = _vault() if full else None
    shared = _prepare_shared(vault)
    store = Store(db_path, cipher)
    try:
        # Validate device attachments before making their protected slots available.
        if full:
            store.list_runs(1)  # Verify the latest encrypted summary before switching profiles.
            for device in config.get()["devices"]:
                revision = config.account_target_revision(device)
                if revision and store.device_account_requirement(device, revision) == "blocked":
                    raise RuntimeError("장비별 계정 연결이 설정과 일치하지 않습니다.")
            change = stage / ".netcheck-profile.tmp"
            change.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
            change.replace(stage / _MARKER)
        with _copy_vault(store._db, _vault_name(record), vault, shared):
            store.close()
            if _plain(root, directory=True):
                raise RuntimeError("기존 설치형 프로필을 덮어쓸 수 없습니다.")
            stage.rename(root)
    finally:
        store.close()
    return record


def prepare_profile(*, demo: bool, interactive: bool, source: Path | None = None) -> Path:
    """Bootstrap the installed edition, once per process before constructing any stores."""
    root = profile_root(demo)
    if _directory(root):
        if source is not None:
            raise RuntimeError("이미 사용 중인 프로필에는 이전 ZIP을 덮어쓸 수 없습니다.")
        record = _read_owner(root)
        _check_existing(root, demo)
    else:
        if demo and source is not None:
            raise RuntimeError("데모에는 실제 점검 이력을 복사할 수 없습니다.")
        if not demo and source is None:
            if not interactive:
                raise ProfileRequired("프로그램을 직접 실행해 최초 설정을 완료하세요.")
            source = _source_choice()
        root.parent.mkdir(parents=True, exist_ok=True)
        previous = os.environ.get("NC_STATE_DIR")
        try:
            from .profile_removal import discard_interrupted
            discard_interrupted(demo)
            with tempfile.TemporaryDirectory(prefix=f".creating-{root.name}-", dir=root.parent) as temp:
                record = _stage(Path(temp), root, demo, source)
        except BaseException:
            if previous is None:
                os.environ.pop("NC_STATE_DIR", None)
            else:
                os.environ["NC_STATE_DIR"] = previous
            raise
    os.environ["NC_STATE_DIR"] = str(root / "state")
    # One desktop process owns one profile. The portable defaults stay untouched in every other process.
    credentials.SERVICE = _vault_name(record)
    credentials._DEVICE_SERVICE = credentials.SERVICE + _DEVICE_SUFFIX
    return root


def uninstall_review(*, silent: bool, before_remove: Callable[[], None] | None = None) -> int:
    """Only interactive users can select a destructive option. A silent uninstall always keeps data."""
    from .profile_removal import apply_uninstall, select_scope

    try:
        scope = "keep" if silent else select_scope()
        if scope is None:
            return 11
        apply_uninstall(scope, before_remove=before_remove)
        return 0
    except Exception as exc:
        if not silent and sys.platform == "win32":
            reason = str(exc) if type(exc) is RuntimeError else "사용 중인 파일, 계정 저장소 및 폴더 권한을 확인하세요."
            ctypes.WinDLL("user32").MessageBoxW(
                None, f"제거를 완료하지 못했습니다.\n{reason}", "Netcheck Center", 0x10)
        return 12
