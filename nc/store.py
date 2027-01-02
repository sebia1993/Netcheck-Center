"""SQLite 이력 저장소: 점검 회차, 장비별 결과, 원본 출력(압축), 기준값, 이벤트, VRRP 이력.

v1.5.5부터 내용 칸(결과·원본 출력·로그·기준값·상태 변화·VRRP 이력)은 AES-256-GCM으로 암호화해 저장합니다
(nc.secure.Cipher). 시각·CPU·메모리 숫자처럼 그래프에 쓰는 값만 평문입니다.
DB 파일만 가져가서는 장비 출력·로그·계정 흔적을 볼 수 없습니다."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
import threading
import time
import zlib
from pathlib import Path
from time import monotonic

from .cluster_results import cluster_groups
from .target_history import partial_cpu, partial_memory
from .secure import (ENCRYPTED_COLUMNS, ENCRYPTION_VERSION, PREFIX, Cipher, is_encrypted,
                     redact, verify_database_key)

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS nc_encryption (id INTEGER PRIMARY KEY, probe BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS device_account_requirements (
  device_id TEXT PRIMARY KEY, target TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode='session')
);
CREATE TABLE IF NOT EXISTS device_account_vault_refs (
  device_id TEXT PRIMARY KEY, target TEXT NOT NULL,
  reference TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started REAL NOT NULL, finished REAL, trigger TEXT, overall TEXT, summary TEXT
);
CREATE INDEX IF NOT EXISTS ix_runs_started ON runs(started, id);
CREATE TABLE IF NOT EXISTS device_results (
  run_id INTEGER NOT NULL, device_id TEXT NOT NULL, status TEXT, cpu REAL, mem REAL, data TEXT,
  PRIMARY KEY (run_id, device_id)
);
CREATE INDEX IF NOT EXISTS ix_dr_device ON device_results(device_id, run_id);
CREATE TABLE IF NOT EXISTS raw_outputs (
  run_id INTEGER NOT NULL, device_id TEXT NOT NULL, cmd_id TEXT NOT NULL,
  label TEXT, command TEXT, ok INTEGER, error TEXT, duration REAL, output BLOB,
  PRIMARY KEY (run_id, device_id, cmd_id)
);
CREATE INDEX IF NOT EXISTS ix_raw_wlog_success ON raw_outputs(device_id, run_id)
  WHERE cmd_id='wlog' AND ok=1;
CREATE TABLE IF NOT EXISTS baselines (device_id TEXT PRIMARY KEY, data TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS ifnet_history (binding TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS admin_receipts (run_id INTEGER PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS vrrp_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, device_name TEXT, grp TEXT,
  old TEXT, new TEXT, log_time TEXT, log_ts REAL, detected REAL, prev_check REAL, run_id INTEGER,
  source TEXT, text TEXT, acked REAL
);
CREATE INDEX IF NOT EXISTS vrrp_history_dev ON vrrp_history(device_id, acked);
CREATE INDEX IF NOT EXISTS ix_vrrp_outstanding ON vrrp_history(
  (acked IS NULL) DESC, COALESCE(log_ts, detected) DESC, id DESC
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, run_id INTEGER, device_id TEXT,
  level TEXT, kind TEXT, text TEXT
);
"""



@dataclass(frozen=True, slots=True)
class _DeviceAccountAttachment:
    mode: str
    binding: str | None = field(default=None,repr=False)
    reference: str | None = field(default=None,repr=False)


def _uptime_baseline(result: dict):
    """The indexed value is a comparison reference. Preserve all observed metrics in the snapshot."""
    if any(c.get("key") == "uptime" and c.get("skip_uptime_baseline") for c in result.get("checks", [])):
        return None
    return (result.get("metrics") or {}).get("uptime")


class Store:
    def close(self) -> None:
        """Release the SQLite writer before the installed profile lock is dropped."""
        with self._lock:
            self._db.close()

    # A time-range scan must use the corresponding index rather than walking
    # the entire runs table ordered by its row id. Preserve original ordering.
    # Pre-upgrade rows lack the flag. Only those rows need their saved slot
    # evidence read for the compact chart, and only inside its time window.
    TREND_COLUMNS = (
        "SELECT dr.device_id, r.id, r.started, r.trigger, dr.status, dr.cpu, dr.mem, dr.cpu_partial, dr.mem_partial, "
        "CASE WHEN dr.cpu_partial IS NULL AND dr.cpu IS NOT NULL AND dr.status IN ('unknown','crit','warn') "
        "THEN dr.data END AS legacy_cpu "
    )
    TRENDS_ALL_SQL = (
        TREND_COLUMNS +
        "FROM runs r INDEXED BY ix_runs_started "
        "JOIN device_results dr ON r.id=dr.run_id WHERE r.started>=? ORDER BY r.id"
    )

    def __init__(self, path: Path, cipher: Cipher | None = None) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.cipher = cipher
        self._db = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._atomic_depth = 0
        try:
            migrated = verify_database_key(self._db, cipher)
            self._db.executescript(SCHEMA)
            self._db.execute("PRAGMA secure_delete=ON")   # 지운 내용이 파일에 남지 않게
            for table, col, typ in (("events", "occ_ts", "REAL"), ("events", "last_ok", "REAL"),   # v1.5.2
                                    ("device_results", "cpu_partial", "INTEGER"),
                                    ("device_results", "mem_partial", "INTEGER"),
                                    ("device_results", "uptime", "REAL"),                          # v1.5.5
                                    ("vrrp_history", "text_tag", "TEXT")):                         # v1.5.5
                cols = {r[1] for r in self._db.execute(f"PRAGMA table_info({table})")}
                if col not in cols:
                    self._db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
            self._db.execute("CREATE INDEX IF NOT EXISTS ix_dr_uptime ON device_results(device_id, run_id) "
                             "WHERE uptime IS NOT NULL")
            if cipher is not None and not migrated:
                self._migrate()
        except BaseException:
            self._db.close()
            raise

    def _device_account_target(self, device, registration):
        from .device_account_scope import _target

        target = _target(device)
        if (target is None or type(registration) is not str
                or re.fullmatch(r"[a-f0-9]{32}",registration) is None):
            return None
        # Match immutable normalized connection fields, not display aliases.
        # This stores a local comparison token, not recoverable credentials.
        payload = json.dumps(("netcheck-device-account-v2", target, registration), ensure_ascii=True,
                             separators=(",", ":")).encode("ascii")
        return target[0], self._tag(hashlib.sha256(payload).hexdigest())

    def _read_device_account_attachment(self,key):
        target,mode,ref_target,ref=self._db.execute("""
            SELECT req.target,req.mode,slot.target,slot.reference
              FROM (SELECT ? AS device_id) subject
              LEFT JOIN device_account_requirements req ON req.device_id=subject.device_id
              LEFT JOIN device_account_vault_refs slot ON slot.device_id=subject.device_id
        """,(key[0],)).fetchone()
        if target is None and ref_target is None:
            return _DeviceAccountAttachment("shared",key[1])
        if target!=key[1] or mode!="session":
            return _DeviceAccountAttachment("blocked")
        if ref_target is None:
            return _DeviceAccountAttachment("session",key[1])
        if ref_target!=key[1] or type(ref) is not str or re.fullmatch(r"[a-f0-9]{32}",ref) is None:
            return _DeviceAccountAttachment("blocked")
        return _DeviceAccountAttachment("vault",key[1],ref)

    def device_account_attachment(self,device,registration):
        """Private exact reference; never include in API settings, logs or history."""
        try:
            key=self._device_account_target(device,registration)
            if key is not None:
                with self._lock:
                    return self._read_device_account_attachment(key)
        except (sqlite3.Error,OSError,ValueError,RuntimeError):
            pass
        return _DeviceAccountAttachment("blocked")

    def device_account_requirement(self, device, registration) -> str:
        marker=self.device_account_attachment(device,registration)
        return {"session":"session_required","vault":"vault_required"}.get(marker.mode,marker.mode)

    def replace_device_account_attachment(self,device,registration,expected,reference):
        """Swap a verified reference only if the previous exact state still matches.

        The caller owns proof of single-target authentication and protected
        vault readback. None selects a session credential. Detach old durable
        references here before attempting any vault cleanup outside SQLite.
        """
        if (type(expected) is not _DeviceAccountAttachment or expected.mode=="blocked"
                or reference is not None and (type(reference) is not str
                    or re.fullmatch(r"[a-f0-9]{32}",reference) is None)):
            return False
        try:
            key=self._device_account_target(device,registration)
            if key is None or expected.binding!=key[1]:
                return False
            with self._lock:
                if self._db.in_transaction:
                    return False
                with self._db:
                    self._db.execute("BEGIN IMMEDIATE")
                    if self._read_device_account_attachment(key)!=expected:
                        return False
                    self._db.execute("""INSERT INTO device_account_requirements(device_id,target,mode)
                        VALUES(?,?,'session') ON CONFLICT(device_id) DO NOTHING""",key)
                    if reference is None:
                        self._db.execute("DELETE FROM device_account_vault_refs WHERE device_id=?",(key[0],))
                    else:
                        self._db.execute("""INSERT INTO device_account_vault_refs(device_id,target,reference)
                            VALUES(?,?,?) ON CONFLICT(device_id) DO UPDATE SET reference=excluded.reference""",
                                         (*key,reference))
                    return True
        except (sqlite3.Error,OSError,ValueError,RuntimeError):
            return False

    def restore_shared_device_account(self,device,registration,expected):
        """Detach the exact previously attached exception after verified shared login."""
        if type(expected) is not _DeviceAccountAttachment or expected.mode not in ("session","vault"):
            return False
        try:
            key=self._device_account_target(device,registration)
            if key is None or key[1]!=expected.binding:
                return False
            with self._lock:
                if self._db.in_transaction:
                    return False
                with self._db:
                    self._db.execute("BEGIN IMMEDIATE")
                    if self._read_device_account_attachment(key)!=expected:
                        return False
                    self._db.execute("DELETE FROM device_account_vault_refs WHERE device_id=? AND target=?",key)
                    changed=self._db.execute(
                        "DELETE FROM device_account_requirements WHERE device_id=? AND target=?",key).rowcount
                    if changed!=1:
                        raise RuntimeError("device account scope changed")
                    return True
        except (sqlite3.Error,OSError,ValueError,RuntimeError):
            return False

    def require_session_device_account(self,device,registration):
        """Keep the previous session-only path from detaching a saved vault."""
        prior=self.device_account_attachment(device,registration)
        return (prior.mode in ("shared","session") and
                self.replace_device_account_attachment(device,registration,prior,None))

    # ------------------------------------------------------------- 암호화 도우미
    def _et(self, text: str | None):
        """문자열 → 저장 값(암호화)."""
        if text is None:
            return None
        if self.cipher is None:
            return text
        return self.cipher.enc(text.encode("utf-8"))

    def _dt(self, v) -> str | None:
        """저장 값 → 문자열(예전 평문도 읽음)."""
        if v is None:
            return None
        if is_encrypted(v):
            return self.cipher.dec(bytes(v)).decode("utf-8")
        return v if isinstance(v, str) else bytes(v).decode("utf-8", "replace")

    def _eb(self, text: str) -> bytes:
        """원본 출력: 압축 후 암호화."""
        z = zlib.compress(text.encode("utf-8"), 6)
        return self.cipher.enc(z) if self.cipher is not None else z

    def _db_out(self, v) -> str:
        if v is None:   # 오류만 남은 이전 기록
            return ""
        b = bytes(v)
        if is_encrypted(b):
            b = self.cipher.dec(b)
        return zlib.decompress(b).decode("utf-8", "replace")

    def _tag(self, text: str) -> str:
        return self.cipher.tag(text) if self.cipher is not None else text

    def _legacy_rows(self, table: str):
        """암호화할 행만 작은 단위로 읽습니다. 순회 중 갱신하므로 OFFSET은 쓰지 않습니다."""
        fields = ENCRYPTED_COLUMNS[table]
        needs_conversion = " OR ".join(
            f"({f} IS NOT NULL AND (typeof({f})!='blob' OR substr({f},1,3)!=:prefix))" for f in fields
        )
        sql = f"SELECT rowid, {', '.join(fields)} FROM {table} WHERE ({needs_conversion})"
        last = None
        while True:
            page = sql + (" AND rowid>:last" if last is not None else "") + " ORDER BY rowid LIMIT 16"
            rows = self._db.execute(page, {"prefix": PREFIX, "last": last}).fetchall()
            if not rows:
                return
            yield from rows
            last = rows[-1][0]

    def _migrate(self) -> None:
        """예전(평문) 기록을 암호화하고 계정 흔적을 가린 뒤, 파일에 남은 평문 조각을 지웁니다."""
        changed = 0
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            for table in ("runs", "baselines", "events", "ifnet_history", "admin_receipts"):
                field = ENCRYPTED_COLUMNS[table][0]
                for rowid, value in self._legacy_rows(table):
                    self._db.execute(f"UPDATE {table} SET {field}=? WHERE rowid=?",
                                     (self._et(redact(self._dt(value))), rowid))
                    changed += 1
            for rowid, data in self._legacy_rows("device_results"):
                txt = redact(self._dt(data))
                up = _uptime_baseline(json.loads(txt))
                self._db.execute("UPDATE device_results SET data=?, uptime=? WHERE rowid=?",
                                 (self._et(txt), up, rowid))
                changed += 1
            for rowid, err, out in self._legacy_rows("raw_outputs"):
                if out is not None and not is_encrypted(out):
                    out = self._eb(redact(self._db_out(out)))
                if not is_encrypted(err):
                    err = self._et(redact(self._dt(err)))
                self._db.execute("UPDATE raw_outputs SET output=?, error=? WHERE rowid=?", (out, err, rowid))
                changed += 1
            for rowid, grp, text, log_time in self._legacy_rows("vrrp_history"):
                t = redact(self._dt(text) or "")
                self._db.execute("UPDATE vrrp_history SET grp=?, text=?, log_time=?, text_tag=? WHERE rowid=?",
                                 (self._et(self._dt(grp) or ""), self._et(t), self._et(self._dt(log_time) or ""),
                                  self._tag(t) if t else "", rowid))
                changed += 1
        if changed:
            with self._lock:
                self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._db.execute("VACUUM")          # 예전 평문이 남아 있던 빈 공간까지 정리
                self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO nc_encryption(id, probe) VALUES(1, ?)",
                             (self.cipher.enc(ENCRYPTION_VERSION),))
        self.migrated = changed

    migrated = 0

    @contextmanager
    def atomic(self, deadline: float | None = None):
        """Write a whole check run in one SQLite transaction.

        Inner write methods must not commit independently. The reentrant lock
        keeps readers and unrelated writers out until commit or rollback.
        """
        wait = -1 if deadline is None else max(0.0, deadline - monotonic())
        if not self._lock.acquire(timeout=wait):
            raise TimeoutError("점검 제한 시간 내에 DB 잠금을 얻지 못했습니다.")
        try:
            if self._atomic_depth:
                raise RuntimeError("중첩 DB 트랜잭션은 지원하지 않습니다.")
            previous_timeout = None
            self._atomic_depth = 1
            try:
                if deadline is not None:
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        raise TimeoutError("점검 저장 제한 시간을 초과했습니다.")
                    previous_timeout = self._db.execute("PRAGMA busy_timeout").fetchone()[0]
                    timeout_ms = min(previous_timeout, int(remaining * 1000))
                    self._db.execute(f"PRAGMA busy_timeout={timeout_ms}")
                with self._db:
                    self._db.execute("BEGIN IMMEDIATE")
                    yield
                    if deadline is not None and monotonic() >= deadline:
                        raise TimeoutError("점검 저장 제한 시간을 초과했습니다.")
            finally:
                self._atomic_depth = 0
                if previous_timeout is not None:
                    self._db.execute(f"PRAGMA busy_timeout={previous_timeout}")
        finally:
            self._lock.release()

    def _write_context(self):
        return nullcontext() if self._atomic_depth else self._db

    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    # ------------------------------------------------------------- 회차
    def save_run(self, started: float, finished: float, trigger: str, evaluation: dict,
                 collections: dict, clusters: dict | None) -> int:
        summary = evaluation["summary"]
        with self._lock, self._write_context():
            cur = self._db.execute(
                "INSERT INTO runs(started, finished, trigger, overall, summary) VALUES (?,?,?,?,?)",
                (started, finished, trigger, summary["overall"], self._et(json.dumps(summary, ensure_ascii=False))),
            )
            run_id = int(cur.lastrowid)
            for dev_id, res in evaluation["devices"].items():
                m = res.get("metrics", {})
                self._db.execute(
                    "INSERT INTO device_results(run_id, device_id, status, cpu, mem, data, uptime, cpu_partial, mem_partial) VALUES (?,?,?,?,?,?,?,?,?)",
                    (run_id, dev_id, res["status"], m.get("cpu"), m.get("mem"),
                     self._et(json.dumps(res, ensure_ascii=False)), _uptime_baseline(res),
                     int(partial_cpu(res)), int(partial_memory(res))),
                )
            rows = []
            for dev_id, dc in collections.items():
                for r in dc.results.values():
                    rows.append((run_id, dev_id, r.id, r.label, r.command, int(r.ok), self._et(r.error), r.duration,
                                 self._eb(r.output)))
            for cluster in cluster_groups(clusters).values():
                for key in ("membership", "load"):
                    src = cluster.get(key + "_source_id") or cluster.get("source_id")
                    r = cluster.get(key)
                    if r is not None and src:
                        rows.append((run_id, src, r.id, r.label, r.command, int(r.ok), self._et(r.error), r.duration,
                                     self._eb(r.output)))
            self._db.executemany("INSERT OR REPLACE INTO raw_outputs VALUES (?,?,?,?,?,?,?,?,?)", rows)
        return run_id

    def list_runs(self, limit: int = 50, *, before: int | None = None, run: int | None = None,
                  since: float | None = None, until: float | None = None) -> list[dict]:
        """Newest IDs first, with an exclusive page cursor and a half-open start-time window."""
        conditions, args = [], []
        for value in (before, run):
            if value is not None and (type(value) is not int or not 0 < value < 2**63):
                raise ValueError("점검 회차를 확인하세요.")
        if before is not None:
            conditions.append("id < ?")
            args.append(before)
        if run is not None:
            conditions.append("id = ?")
            args.append(run)
        if since is not None or until is not None:
            if since is None or until is None:
                raise ValueError("조회 시작과 끝을 함께 지정하세요.")
            if not math.isfinite(since) or not math.isfinite(until) or since >= until:
                raise ValueError("점검 조회 기간을 확인하세요.")
            conditions.append("started >= ? AND started < ?")
            args.extend((since, until))
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        rows = self._q("SELECT id, started, finished, trigger, overall, summary FROM runs"
                       + where + " ORDER BY id DESC LIMIT ?", (*args, limit))
        out = []
        for r in rows:
            s = json.loads(self._dt(r["summary"]) or "{}")
            out.append({"id": r["id"], "started": r["started"], "finished": r["finished"], "trigger": r["trigger"],
                        "overall": r["overall"], "counts": s.get("counts", {}), "total_active": s.get("total_active")})
        return out

    def latest_fleet_run_id(self):
        fleet = self.latest_fleet_summary()
        return fleet["id"] if fleet else None

    def latest_fleet_summary(self):
        """Return ID and verdict from one row, independent of per-device detail reads."""
        rows = self._q("SELECT id, started, overall FROM runs WHERE trigger!='device-recheck' ORDER BY id DESC LIMIT 1")
        return dict(rows[0]) if rows else None

    def latest_history(self):
        """Track the newest saved result independently of the live fleet."""
        rows = self._q("SELECT id, started, trigger, overall FROM runs ORDER BY id DESC LIMIT 1")
        if not rows:
            return None
        latest = dict(rows[0])
        if latest["trigger"] == "device-recheck":
            device = self._q("SELECT data FROM device_results WHERE run_id=? LIMIT 1", (latest["id"],))
            if device:
                latest["host"] = json.loads(self._dt(device[0]["data"])).get("host")
        return latest

    def get_run(self, run_id: int | None = None) -> dict | None:
        rows = (self._q("SELECT * FROM runs WHERE id=?", (run_id,)) if run_id
                else self._q("SELECT * FROM runs WHERE trigger!='device-recheck' ORDER BY id DESC LIMIT 1"))
        if not rows:
            return None
        r = rows[0]
        devs = self._q("SELECT device_id, data FROM device_results WHERE run_id=?", (r["id"],))
        raw = self._q("SELECT device_id, cmd_id, label, command, ok, error, duration FROM raw_outputs WHERE run_id=? ORDER BY rowid", (r["id"],))
        cmds: dict[str, list] = {}
        for x in raw:
            cmds.setdefault(x["device_id"], []).append({
                "cmd_id": x["cmd_id"], "label": x["label"], "command": x["command"],
                "ok": bool(x["ok"]), "error": self._dt(x["error"]), "duration": x["duration"],
            })
        devices = {}
        for d in devs:
            data = json.loads(self._dt(d["data"]))
            data["commands"] = cmds.get(d["device_id"], [])
            devices[d["device_id"]] = data
        return {"id": r["id"], "started": r["started"], "finished": r["finished"], "trigger": r["trigger"],
                "overall": r["overall"], "summary": json.loads(self._dt(r["summary"]) or "{}"), "devices": devices}

    def _raw_record(self, r) -> dict:
        return {"command": r["command"], "label": r["label"], "ok": bool(r["ok"]), "error": self._dt(r["error"]),
                "duration": r["duration"], "output": self._db_out(r["output"])}

    def get_raw(self, run_id: int, device_id: str, cmd_id: str) -> dict | None:
        rows = self._q("SELECT * FROM raw_outputs WHERE run_id=? AND device_id=? AND cmd_id=?", (run_id, device_id, cmd_id))
        return self._raw_record(rows[0]) if rows else None

    def report_snapshot(self, run_id: int | None = None):
        """Capture metadata and compressed raw rows from the same SQLite view.

        The in-process lock excludes same-Store pruning; a read transaction
        also pins the WAL snapshot when another connection prunes. Release
        both before workbook construction/decompression, retaining only the
        selected run's copied rows in memory.
        """
        with self._lock:
            own_transaction = not self._db.in_transaction
            if own_transaction:
                self._db.execute("BEGIN")
            try:
                run = self.get_run(run_id)
                if run is None:
                    return None
                rows = {(r["device_id"], r["cmd_id"]):r for r in self._q(
                    "SELECT * FROM raw_outputs WHERE run_id=?", (run["id"],))}
            finally:
                if own_transaction:
                    self._db.rollback()  # read-only snapshot, no database change
        def raw(device_id, cmd_id):
            row = rows.get((device_id, cmd_id))
            return self._raw_record(row) if row is not None else None
        return run, raw

    def previous_metrics(self, *, latest_run: dict | None = None) -> dict[str, dict]:
        """장비별 마지막 가동시간과 마지막 WLC 로그 수집 성공 시각을 따로 조회합니다."""
        with self._lock:
            uptimes = self._db.execute(
                "WITH latest AS (SELECT device_id, MAX(run_id) AS run_id FROM device_results "
                "WHERE uptime IS NOT NULL AND run_id IN (SELECT id FROM runs WHERE trigger!='device-recheck') GROUP BY device_id) "
                "SELECT d.device_id, d.uptime, r.started, d.run_id FROM latest "
                "JOIN device_results d USING(device_id, run_id) JOIN runs r ON r.id=d.run_id"
            )
            metrics = {}
            for dev, up, ts, run_id in uptimes:
                item = metrics[dev] = {"uptime": up, "ts": ts, "wlog_ts": None}
                if latest_run is None:
                    continue
                # Reuse the already loaded snapshot. Read an older record only
                # for a device whose last usable measurement precedes it.
                if run_id == latest_run["id"]:
                    source = latest_run["devices"][dev]
                else:
                    row = self._db.execute("SELECT data FROM device_results WHERE run_id=? AND device_id=?",
                                           (run_id, dev)).fetchone()
                    source = json.loads(self._dt(row[0]))
                item["uptime_source"] = source
            logs = self._db.execute(
                "WITH latest AS (SELECT device_id, MAX(run_id) AS run_id FROM raw_outputs "
                "WHERE cmd_id='wlog' AND ok=1 AND run_id IN (SELECT id FROM runs WHERE trigger!='device-recheck') GROUP BY device_id) "
                "SELECT latest.device_id, r.started FROM latest JOIN runs r ON r.id=latest.run_id"
            )
            for dev, ts in logs:
                metrics.setdefault(dev, {"uptime": None, "ts": None})["wlog_ts"] = ts
            return metrics

    def trend(self, device_id: str, since: float) -> list[dict]:
        rows = self._q(self.TREND_COLUMNS +
            "FROM device_results dr JOIN runs r ON r.id=dr.run_id "
            "WHERE dr.device_id=? AND r.started>=? ORDER BY r.id", (device_id, since))
        points = self._trend_points(rows).get(device_id, [])
        for point in points:
            point.pop("run")
        return points

    def history_identity(self, run_id: int, device_id: str) -> dict | None:
        """Project only the inspected cell's identity, including pre-upgrade snapshots."""
        rows = self._q("SELECT data FROM device_results WHERE run_id=? AND device_id=?", (run_id, device_id))
        if not rows:
            return None
        saved = json.loads(self._dt(rows[0]["data"]) or "{}")
        return {key: saved[key] for key in ("name", "host") if isinstance(saved.get(key), str) and saved[key]}

    def trends_all(self, since: float) -> dict[str, list]:
        rows = self._q(self.TRENDS_ALL_SQL, (since,))
        return self._trend_points(rows)

    def _trend_points(self, rows, *, detail=False) -> dict[str, list]:
        out: dict[str, list] = {}
        for r in rows:
            point = {"run": r["id"], "t": r["started"], "status": r["status"], "cpu": r["cpu"], "mem": r["mem"]}
            if r["trigger"] == "device-recheck":
                point["single"] = True
            partial = r["cpu_partial"]
            if r["legacy_cpu"]:
                partial = partial_cpu(json.loads(self._dt(r["legacy_cpu"])))
            if partial and point["cpu"] is not None:
                point["cpu_partial"], point["cpu"] = point["cpu"], None
            if r["mem_partial"] and point["mem"] is not None:
                point["mem_partial"], point["mem"] = point["mem"], None
            if detail and r["data"]:
                checks = json.loads(self._dt(r["data"])).get("checks") or []
                skipped = {c.get("key") for c in checks if c.get("level") == "excluded"}
                excluded = [key for key, check in (("cpu", "cpu"), ("mem", "memory"))
                            if point[key] is None and check in skipped]
                if excluded:
                    point["excluded"] = excluded
            out.setdefault(r["device_id"], []).append(point)
        return out

    def trends_for_run(self, run_id: int, hours: float, *, device: str | None = None,
                       last: int | None = None) -> dict[str, list] | None:
        """Use both ID and timestamp bounds, including when the system clock changed."""
        with self._lock:
            anchor = self._q("SELECT started FROM runs WHERE id=?", (run_id,))
            if not anchor:
                return None
            end = anchor[0]["started"]
            if last is not None:
                # One bounded reverse index scan per selected device. Other devices'
                # rechecks neither count towards this limit nor create null readings.
                devices = self._q("SELECT device_id FROM device_results WHERE run_id=?", (run_id,))
                rows = []
                for d in devices:
                    recent = self._q(
                        self.TREND_COLUMNS +
                        "FROM device_results dr INDEXED BY ix_dr_device JOIN runs r ON r.id=dr.run_id "
                        "WHERE dr.device_id=? AND dr.run_id<=? AND r.started<=? "
                        "ORDER BY dr.run_id DESC LIMIT ?", (d["device_id"], run_id, end, last))
                    rows.extend(reversed(recent))
                return self._trend_points(rows)

            # Only a single-device chart needs encrypted exclusion evidence.
            columns = self.TREND_COLUMNS
            if device is not None:
                columns += ", CASE WHEN dr.cpu IS NULL OR dr.mem IS NULL THEN dr.data END AS data "
            sql = (columns + "FROM runs r INDEXED BY ix_runs_started "
                   "JOIN device_results dr ON dr.run_id=r.id "
                   "WHERE r.started BETWEEN ? AND ? AND r.id<=? ")
            args = (end - hours * 3600, end, run_id)
            if device is not None:
                sql += "AND dr.device_id=? "
                args += (device,)
            rows = self._q(sql + "ORDER BY r.started, r.id", args)
        return self._trend_points(rows, detail=device is not None)

    # ------------------------------------------------------------- 기준값
    def baselines(self) -> dict[str, dict]:
        return {r["device_id"]: json.loads(self._dt(r["data"])) for r in self._q("SELECT device_id, data FROM baselines")}

    def baseline_times(self) -> dict[str, float]:
        return {r["device_id"]: r["updated"] for r in self._q("SELECT device_id, updated FROM baselines")}

    def save_baselines(self, updates: dict[str, dict]) -> None:
        if not updates:
            return
        now = time.time()
        with self._lock, self._write_context():
            for dev, data in updates.items():
                self._db.execute(
                    "INSERT INTO baselines VALUES (?,?,?) ON CONFLICT(device_id) DO UPDATE SET data=excluded.data, updated=excluded.updated",
                    (dev, self._et(json.dumps(data, ensure_ascii=False)), now),
                )

    def admin_receipts(self, run_id: int) -> list[dict]:
        rows = self._q("SELECT data FROM admin_receipts WHERE run_id=?", (run_id,))
        return json.loads(self._dt(rows[0]["data"])) if rows else []

    def save_admin_receipts(self, run_id: int, items: list[dict]) -> None:
        """Update only inside the transaction that checked the existing scopes."""
        with self._lock:
            if not self._atomic_depth:
                raise RuntimeError("admin receipt transaction required")
            self._db.execute("""INSERT INTO admin_receipts(run_id,data) VALUES(?,?)
                ON CONFLICT(run_id) DO UPDATE SET data=excluded.data""",
                (run_id, self._et(json.dumps(items, ensure_ascii=False))))

    def ifnet_state(self, device, registration):
        key=self._device_account_target(device,registration)
        if key is None:
            return None
        rows=self._q("SELECT data FROM ifnet_history WHERE binding=?", (key[1],))
        return json.loads(self._dt(rows[0]["data"])) if rows else None

    def save_ifnet_state(self, device, registration, state):
        key=self._device_account_target(device,registration)
        with self._lock:
            if key is None or not self._atomic_depth:
                raise ValueError("IFNET registration and transaction required")
            self._db.execute("""INSERT INTO ifnet_history(binding,data) VALUES(?,?)
                ON CONFLICT(binding) DO UPDATE SET data=excluded.data""",
                (key[1],self._et(json.dumps(state,ensure_ascii=False))))

    def reset_baseline(self, device_id: str | None) -> None:
        with self._lock, self._write_context():
            if device_id:
                self._db.execute("DELETE FROM baselines WHERE device_id=?", (device_id,))
            else:
                self._db.execute("DELETE FROM baselines")

    # ------------------------------------------------------------- 이벤트
    def add_events(self, events: list[tuple]) -> None:
        if not events:
            return
        with self._lock, self._write_context():
            rows = []
            for e in events:
                e = list(e) + [None] * (8 - len(e))
                e[5] = self._et(e[5])
                rows.append(tuple(e))
            self._db.executemany("INSERT INTO events(ts, run_id, device_id, level, kind, text, occ_ts, last_ok) "
                                 "VALUES (?,?,?,?,?,?,?,?)", rows)

    def latest_event_id(self) -> int:
        return self._q("SELECT COALESCE(MAX(id),0) AS latest FROM events")[0]["latest"]

    def list_events(self, limit: int = 100) -> list[dict]:
        # An administrative event can outlive its run, or have no device result at all.
        rows = self._q(
            "SELECT e.*, EXISTS (SELECT 1 FROM device_results d JOIN runs r ON r.id=d.run_id "
            "WHERE d.run_id=e.run_id AND d.device_id=e.device_id) AS has_result "
            "FROM events e ORDER BY e.id DESC LIMIT ?", (limit,))
        out = []
        for r in rows:
            d = dict(r)
            d["text"] = self._dt(d["text"])
            d["has_result"] = bool(d["has_result"])
            out.append(d)
        return out

    # ------------------------------------------------------------- VRRP 변경 이력
    def _match_vrrp(self, row):
        """Join complementary observations only inside the actual polling interval."""
        from .parsers import vrrp_group_key

        def group(value):
            return vrrp_group_key(*value.rsplit("/", 1)) if "/" in value else value

        source = row.get("source")
        if source == "check" and row.get("prev_check") is not None:
            end = self._db.execute("SELECT finished FROM runs WHERE id=?", (row.get("run_id"),)).fetchone()
            clause = "v.source='log' AND v.log_ts>? AND v.log_ts<=? ORDER BY v.log_ts DESC"
            values = (row["prev_check"], (end and end[0]) or row["detected"])
        elif source == "log" and row.get("log_ts") is not None:
            clause = ("v.source='check' AND v.prev_check<? AND COALESCE(r.finished,v.detected)>=? "
                      "ORDER BY v.detected DESC")
            values = (row["log_ts"], row["log_ts"])
        else:
            return None
        candidates = self._db.execute(
            "SELECT v.id,v.grp FROM vrrp_history v LEFT JOIN runs r ON r.id=v.run_id "
            "WHERE v.device_id=? AND v.old=? AND v.new=? AND " + clause,
            (row["device_id"], row.get("old"), row.get("new"), *values))
        return next((v["id"] for v in candidates
                     if group(self._dt(v["grp"])) == group(row.get("grp", ""))), None)

    def add_vrrp(self, rows: list[dict]) -> int:
        """rows: device_id, device_name, grp, old, new, log_time, log_ts, detected, prev_check, run_id, source, text.
        같은 장비 로그(text)가 이미 있으면 다시 넣지 않습니다."""
        n = 0
        with self._lock, self._write_context():
            for r in rows:
                tag = self._tag(r["text"]) if r.get("text") else ""
                if tag:
                    dup = self._db.execute("SELECT id,source FROM vrrp_history WHERE device_id=? AND text_tag=? LIMIT 1",
                                           (r["device_id"], tag)).fetchone()
                    if dup:
                        if r.get("source") == "check+log" and dup["source"] == "log":
                            self._db.execute("UPDATE vrrp_history SET source='check+log',prev_check=? WHERE id=?",
                                             (r.get("prev_check"), dup["id"]))
                        continue
                match = self._match_vrrp(r)
                if match is not None:
                    # Enrich the original row without resetting acknowledgements.
                    if r["source"] == "check":
                        self._db.execute("UPDATE vrrp_history SET source='check+log',prev_check=? WHERE id=?",
                                         (r["prev_check"], match))
                    else:
                        self._db.execute(
                            "UPDATE vrrp_history SET source='check+log',log_time=?,log_ts=?,text=?,text_tag=? WHERE id=?",
                            (self._et(r.get("log_time", "")), r["log_ts"], self._et(r.get("text", "")), tag, match))
                    continue
                self._db.execute(
                    "INSERT INTO vrrp_history(device_id, device_name, grp, old, new, log_time, log_ts, detected, prev_check,"
                    " run_id, source, text, acked, text_tag) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,NULL,?)",
                    (r["device_id"], r.get("device_name", ""), self._et(r.get("grp", "")), r.get("old", ""), r.get("new", ""),
                     self._et(r.get("log_time", "")), r.get("log_ts"), r.get("detected"), r.get("prev_check"), r.get("run_id"),
                     r.get("source", ""), self._et(r.get("text", "")), tag))
                n += 1
        return n

    def list_vrrp(self, limit: int = 300, *, offset: int = 0, unacked_only: bool = False) -> list[dict]:
        where = " WHERE acked IS NULL" if unacked_only else ""
        rows = self._q("SELECT * FROM vrrp_history" + where +
                       " ORDER BY (acked IS NULL) DESC, COALESCE(log_ts, detected) DESC, id DESC LIMIT ? OFFSET ?",
                       (limit, offset))
        out = []
        for r in rows:
            d = dict(r)
            for k in ("grp", "text", "log_time"):
                d[k] = self._dt(d[k])
            d.pop("text_tag", None)
            out.append(d)
        return out

    def vrrp_total(self, *, unacked_only: bool = False) -> int:
        where = " WHERE acked IS NULL" if unacked_only else ""
        return int(self._q("SELECT COUNT(*) FROM vrrp_history" + where)[0][0])

    def vrrp_unacked(self) -> int:
        return self.vrrp_total(unacked_only=True)

    def _vrrp_revisions(self) -> dict:
        # IDs only increase. Acknowledgement/pruning removes rows, and
        # enrichment can only advance a pending row to check+log once.
        rows = self._q("SELECT device_id, COUNT(*), MAX(id), SUM(CASE WHEN source='check+log' "
                       "THEN 1 ELSE 0 END) FROM vrrp_history WHERE acked IS NULL GROUP BY device_id")
        devices = {dev: f"{n}:{last}:{matched}" for dev, n, last, matched in rows}
        return {"devices": devices, "all": f"{sum(r[1] for r in rows)}:"
                f"{max((r[2] for r in rows), default=0)}:{sum(r[3] for r in rows)}"}

    def vrrp_page(self, limit: int, *, offset: int, unacked_only: bool) -> dict:
        # Page, totals and all-page confirmation scope must share one snapshot.
        with self._lock:
            own_transaction = not self._db.in_transaction
            if own_transaction:
                self._db.execute("BEGIN")
            try:
                return {"items": self.list_vrrp(limit, offset=offset, unacked_only=unacked_only),
                        "unacked": self.vrrp_unacked(), "total": self.vrrp_total(),
                        "revisions": self._vrrp_revisions()}
            finally:
                if own_transaction:
                    self._db.rollback()

    def ack_vrrp_if_current(self, device_id: str | None, revision: str) -> list[str] | None:
        with self.atomic():
            versions = self._vrrp_revisions()
            current = versions["devices"].get(device_id, "0:0:0") if device_id else versions["all"]
            if current != revision:
                return None
            return self.ack_vrrp(device_id)

    def ack_vrrp(self, device_id: str | None = None) -> list[str]:
        """미확인 VRRP 변경을 확인 처리하고, 해당 백본의 VRRP 기준값만 지웁니다
        (다음 점검 때 그때의 역할이 새 기준이 되어 '역할 변화' 표시가 사라짐). 처리한 장비 id 목록."""
        now = time.time()
        with self._lock, self._write_context():
            if device_id:
                devs = [device_id]
            else:
                devs = [r[0] for r in self._db.execute("SELECT DISTINCT device_id FROM vrrp_history WHERE acked IS NULL")]
                devs += [r[0] for r in self._db.execute("SELECT device_id FROM baselines")]
            devs = sorted(set(devs))
            for dev in devs:
                self._db.execute("UPDATE vrrp_history SET acked=? WHERE device_id=? AND acked IS NULL", (now, dev))
                row = self._db.execute("SELECT data FROM baselines WHERE device_id=?", (dev,)).fetchone()
                if row:
                    data = json.loads(self._dt(row[0]))
                    if "vrrp" in data:
                        data.pop("vrrp")
                        self._db.execute("UPDATE baselines SET data=?, updated=? WHERE device_id=?",
                                         (self._et(json.dumps(data, ensure_ascii=False)), now, dev))
        return devs

    # ------------------------------------------------------------- 보관 기간
    def prune(self, days: int) -> None:
        cutoff = time.time() - days * 86400
        with self._lock, self._write_context():
            old = [r[0] for r in self._db.execute("SELECT id FROM runs WHERE started<?", (cutoff,)).fetchall()]
            for rid in old:
                for t in ("raw_outputs", "device_results", "admin_receipts"):
                    self._db.execute(f"DELETE FROM {t} WHERE run_id=?", (rid,))
                self._db.execute("DELETE FROM runs WHERE id=?", (rid,))
            self._db.execute("DELETE FROM events WHERE ts<?", (cutoff,))
            self._db.execute("DELETE FROM vrrp_history WHERE COALESCE(log_ts, detected)<? AND acked IS NOT NULL", (cutoff,))
