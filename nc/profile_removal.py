"""Removal policies for current-user profiles. Never accept a deletion path from the CLI."""
from __future__ import annotations

from contextlib import ExitStack, closing
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from typing import Callable

from . import credentials, excel, profile_dialogs, secure
from .installed_profile import (
    BACKUP_NAME, _DATABASE, _DEVICE_SUFFIX, _HISTORY, _MARKER, _check_existing, _check_tables,
    _data, _directory, _plain, _read_database, _read_owner, _slots, _vault, _vault_name, profile_root,
)


@dataclass
class _Plan:
    root: Path
    record: dict
    db: sqlite3.Connection
    tables: set[str]
    files: list[Path]
    folders: list[Path]


def _inventory(root: Path, demo: bool, full: bool):
    """Classify files before any destructive operation, without following links."""
    from .server import IMAGE_EXT, IMAGE_NAMES

    images = root / ("장비이미지-데모" if demo else "장비이미지")
    data = _data(root, demo)
    config = data if demo else root / "config"
    reports = root / "보고서"
    receipts = reports / ".netcheck-reports"
    logs = {data / name for name in ("netcheck.log", "netcheck.log.1", "netcheck.log.2", "netcheck.log.3")}
    owned = {
        config / "config.json", config / "config.json.lock", config / "config.tmp", root / ".netcheck-profile.tmp",
        config / ".portable-restore.dat", root / "state" / BACKUP_NAME,
        root / "state/theme.txt", root / "state/설정백업.tmp", root / "state/startup-migration.json",
        data / "db.key", data / "db.key.lock", data / _DATABASE, data / (_DATABASE + "-shm"),
        data / (_DATABASE + "-wal"), data / (_DATABASE + "-journal"), images / "넣는 방법.txt",
    }
    image_names = {stem.lower() for stem in IMAGE_NAMES.values()}
    directories = {data, config, root / "state", images, reports, receipts}
    files = []
    folders = []
    pending = [root]
    if full and _directory(reports):
        _directory(receipts)
    while pending:
        folder = pending.pop()
        if not _directory(folder):
            raise RuntimeError("제거할 데이터 폴더가 변경되었습니다.")
        folders.append(folder)
        for path in folder.iterdir():
            if path in directories:
                pending.append(path)
                continue
            if not _plain(path):
                raise RuntimeError("제거할 파일이 변경되었습니다.")
            if path == root / _MARKER:
                continue
            if path in logs:
                files.append(path)
                continue
            if folder == reports and excel._GENERATED.fullmatch(path.name):
                if _directory(receipts) and _plain(excel._receipt(path)) and excel._managed(path):
                    files.extend((path, excel._receipt(path)))
                    continue
            if folder == receipts and path.suffix == ".sha256" and excel._GENERATED.fullmatch(path.stem):
                # Only the receipt for a verified report is removed with that report.
                if _plain(reports / path.stem) and excel._managed(reports / path.stem):
                    continue
            if not full:
                continue
            if path in owned or (folder == images and path.stem.lower() in image_names
                                 and path.suffix.lower() in IMAGE_EXT):
                files.append(path)
                continue
            raise RuntimeError(f"직접 보관한 파일을 다른 폴더로 옮긴 후 다시 시도하세요.\n{path}")
    return files, list(reversed(folders))


def _plan(stack: ExitStack, demo: bool, full: bool) -> _Plan | None:
    root = profile_root(demo)
    if not _directory(root):
        return None
    record = _read_owner(root)
    _check_existing(root, demo)
    data = _data(root, demo)
    path = data / _DATABASE
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=1)
    stack.callback(db.close)
    db.execute("PRAGMA locking_mode=EXCLUSIVE")
    db.execute("PRAGMA secure_delete=ON")
    db.execute("BEGIN EXCLUSIVE")
    tables = _check_tables(db)
    if not secure.verify_database_key(db, secure._read_key(data / "db.key")):
        raise RuntimeError("점검 기록의 보호 정보를 확인할 수 없습니다.")
    files, folders = _inventory(root, demo, full)
    return _Plan(root, record, db, tables, files, folders)


def _clear_history(plan: _Plan) -> None:
    # Device exception bindings share this DB. Neither their keys nor the
    # encryption probe can be discarded without changing account selection.
    for table in _HISTORY:
        if table in plan.tables:
            plan.db.execute(f"DELETE FROM {table}")
            if plan.db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                raise RuntimeError("점검 이력 삭제를 확인할 수 없습니다.")
            if "sqlite_sequence" in plan.tables:
                plan.db.execute("DELETE FROM sqlite_sequence WHERE name=?", (table,))


def _clear_vault(vault, record: dict, db: sqlite3.Connection) -> None:
    if vault is None:
        return
    service = _vault_name(record)
    entries = [(service, credentials.SHARED)]  # Only this service's single shared slot is written.
    for binding, key in _slots(db):
        name = service + _DEVICE_SUFFIX
        value = vault.get_password(name, key)
        if value is not None and credentials._decode_device_secret(value, binding, key) is None:
            raise RuntimeError("장비별 보관 계정 소유권을 확인할 수 없습니다.")
        entries.append((name, key))
    for name, key in entries:
        if vault.get_password(name, key) is not None:
            vault.delete_password(name, key)
        if vault.get_password(name, key) is not None:
            raise RuntimeError("Windows 자격 증명 관리자에 계정이 남았습니다.")


def _remove_files(root: Path, files: list[Path], folders: list[Path], full: bool) -> None:
    for path in files:
        _directory(path.parent)
        if _plain(path):  # SQLite can remove a WAL/SHM itself when the last handle closes.
            path.unlink()
    if full:
        for folder in folders:
            if folder != root and _directory(folder):
                folder.rmdir()
        (root / _MARKER).unlink()
        root.rmdir()


def discard_interrupted(demo: bool) -> None:
    """Discard only uncommitted imports with their original staging marker and no published profile."""
    root = profile_root(demo)
    if not _directory(root.parent):
        return
    for stage in root.parent.glob(f".creating-{root.name}-*"):
        if _plain(root, directory=True):
            raise RuntimeError("설치형 데이터와 이전 작업의 임시 폴더가 함께 있어 자동 정리를 중지했습니다.")
        record = _read_owner(stage, pending_for=root)
        files, folders = _inventory(stage, demo, True)
        if not demo and record.get("source"):
            # The source field is committed only after validating a complete DB.
            with closing(_read_database(stage / "data" / _DATABASE)) as db:
                _check_tables(db)
                _clear_vault(_vault(), record, db)
            # An initially closed WAL database can gain an empty WAL/SHM pair on open.
            files, folders = _inventory(stage, demo, True)
        _remove_files(stage, files, folders, True)


def apply_uninstall(scope: str, *, before_remove: Callable[[], None] | None = None) -> None:
    """Caller owns both profile locks. Preflight both profiles before making changes."""
    if scope not in ("keep", "history", "all"):
        raise ValueError("지원하지 않는 제거 범위입니다.")
    if scope == "keep":
        if before_remove:
            before_remove()
        return
    full = scope == "all"
    for demo in (False, True):
        discard_interrupted(demo)
    with ExitStack() as stack:
        plans = [p for demo in (False, True) if (p := _plan(stack, demo, full)) is not None]
        if before_remove:
            before_remove()
        for plan in plans:
            if full:
                if plan.root == profile_root(False):
                    _clear_vault(_vault(), plan.record, plan.db)
            else:
                _clear_history(plan)
        for plan in plans:
            plan.db.commit()
            if plan.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                raise RuntimeError("점검 기록을 사용 중입니다. 점검을 종료한 뒤 다시 시도하세요.")
    for plan in plans:
        if _read_owner(plan.root) != plan.record:
            raise RuntimeError("제거 전 데이터 폴더가 변경됐습니다.")
        _remove_files(plan.root, plan.files, plan.folders, full)


def select_scope() -> str | None:
    choice = profile_dialogs.choose(
        "Netcheck Center 제거 범위", "어디까지 제거할까요?",
        "현재 Windows 사용자의 운영·데모 데이터에 적용됩니다. 외부 보고서와 이전 ZIP 폴더는 유지합니다.",
        {"keep": "프로그램만 제거", "history": "프로그램과 이력 제거", "all": "내부 데이터 전체 제거"},
        default="keep",
    )
    if choice is None or choice == "keep":
        return choice
    description = {
        "history": "점검 이력·명령 원본·비교 기준·내부 자동 보고서와 로그를 삭제합니다.\n등록 장비, 설정과 저장 계정은 보존합니다.",
        "all": "등록 장비·설정·저장 계정·장비 이미지·점검 이력을 포함한 앱 내부 데이터를 모두 삭제합니다.",
    }[choice]
    result = profile_dialogs.choose(
        "Netcheck Center 삭제 확인", "선택한 데이터는 복구할 수 없습니다.",
        description, {"confirm": "삭제 진행"},
    )
    return choice if result == "confirm" else None
