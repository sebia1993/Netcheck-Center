"""점검 실행·자동 주기 스케줄러."""

from __future__ import annotations

import logging
import threading
import os
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .collector import CmdResult, DeviceCollection, collect_device, run_spec
from .commands import CLUSTER_COMMANDS, check_console_command, commands_for
from .config import ConfigStore, ssh_for
from .credentials import CredentialStore
from .evaluate import evaluate_run
from .store import Store

log = logging.getLogger("netcheck")


def next_slot(now: float, interval_min: int, align: bool, last_start: float | None) -> float:
    if align:
        dt = datetime.fromtimestamp(now)
        midnight = dt.replace(hour=0, minute=0, second=0, microsecond=0)
        elapsed = (dt - midnight).total_seconds()
        step = interval_min * 60
        k = int(elapsed // step) + 1
        return (midnight + timedelta(seconds=k * step)).timestamp()
    if last_start is None:
        return now + 5
    return last_start + interval_min * 60


def device_time_limit(device: dict, ssh: dict) -> float:
    """장비 한 대 점검 제한 시간(초). 접속 대기×(재시도+1) + 명령 대기×3, 최소 5분.
    ssh.device_limit_minutes 를 넣으면 그 값을 씁니다."""
    s = ssh_for(device, ssh)
    fixed = float(ssh.get("device_limit_minutes") or 0)
    if fixed > 0:
        return fixed * 60
    return max(300.0, s["connect_timeout"] * (int(s.get("retries", 1)) + 1) + s["command_timeout"] * 3)


def _abort_session(holder: dict) -> None:
    sess = holder.get("session")
    if sess is None:
        return
    fn = getattr(sess, "abort", None) or getattr(sess, "close", None)
    if fn:
        threading.Thread(target=fn, name="netcheck-abort", daemon=True).start()


def _usable_cluster_result(result: CmdResult) -> bool:
    """An accepted command can still contain no usable table."""
    from .parsers import parse_load_distribution, parse_membership

    if not result.ok:
        return False
    if result.id == "membership":
        return bool(parse_membership(result.output))
    return bool(parse_load_distribution(result.output)["rows"])


def _credential_mask(cred):
    """진행 중 계정을 바꿔도 이 접속에 실제 사용한 값은 계속 가림."""
    from .secure import Redactor
    account, enable = Redactor(), Redactor()
    account.set_account(cred.username, cred.password)
    enable.set_account(None, cred.secret)
    return lambda text: enable(account(text))


class _Abandoned(Exception):
    """중단 처리된(너무 오래 걸린) 점검이 뒤늦게 끝남"""


class Engine:
    def __init__(self, cfg: ConfigStore, store: Store, creds: CredentialStore, driver: Any, demo: bool = False) -> None:
        self.cfg = cfg
        self.store = store
        self.creds = creds
        self.driver = driver
        self.demo = demo
        self._lock = threading.RLock()
        self._admin_busy = False
        self._committed: tuple[int, int] | None = None  # generation, run ID
        self.running = False
        self.progress: dict[str, str] = {}
        self.run_started: float | None = None
        self._run_started_mono: float | None = None
        self.run_trigger = ""
        self.last_error = ""
        self.next_run: float | None = None
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._last_auto_start: float | None = None
        self.schedule_paused_reason = ""
        self._gen = 0                 # 점검 회차 번호(멈춘 점검을 버릴 때 사용)
        self._holders: dict[str, dict] = {}
        self.max_run_seconds = 40 * 60  # 이보다 오래 걸리는 점검은 멈춘 것으로 보고 다음 점검을 막지 않음
        self.device_grace = 45.0        # 장비 제한 시간 뒤 이만큼 더 기다렸다가 강제 중단

    # ------------------------------------------------------------- 상태
    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "run_started": self.run_started,
                "run_trigger": self.run_trigger,
                "progress": dict(self.progress),
                "next_run": self.next_run,
                "last_error": self.last_error,
                "demo": self.demo,
                "now": time.time(),
            }

    def _set_progress(self, gen: int, did: str, message: str) -> None:
        with self._lock:
            if gen == self._gen and self.running and self.progress.get(did) != "응답 없음":
                self.progress[did] = message

    # ------------------------------------------------------------- 점검
    def _begin_run(self, trigger: str, now: float | None = None) -> int | None:
        with self._lock:
            if self.running or self._admin_busy:
                return None
            self.running = True
            self.run_started = now or time.time()
            # Keep the wall-clock timestamp for reports, but use monotonic
            # time for deadlines (clock adjustments and historic demo runs).
            self._run_started_mono = time.monotonic()
            self.run_trigger = trigger
            self.progress = {}
            self.last_error = ""
            self._gen += 1
            return self._gen

    def _arm_watchdog(self, gen: int, done: threading.Event) -> None:
        timeout = float(self.max_run_seconds)
        # Existing diagnostics set a negative deadline and then call
        # abandon_stuck_run() explicitly. That sentinel must not instantly
        # cancel a subsequent run. Production defaults remain positive.
        if timeout <= 0:
            return

        def watch() -> None:
            if not done.wait(timeout):
                self.abandon_stuck_run(force=True, expected_gen=gen)

        threading.Thread(target=watch, name="netcheck-watchdog", daemon=True).start()

    def start_check(self, trigger: str = "manual") -> bool:
        gen = self._begin_run(trigger)
        if gen is None:
            return False
        done = threading.Event()
        threading.Thread(target=self._run_safe, args=(trigger, None, gen, done),
                         name="netcheck-run", daemon=True).start()
        # Independent of the periodic scheduler, including when it is disabled.
        self._arm_watchdog(gen, done)
        return True

    def run_blocking(self, trigger: str = "manual", now: float | None = None) -> int | None:
        gen = self._begin_run(trigger, now)
        if gen is None:
            return None
        done = threading.Event()
        self._arm_watchdog(gen, done)
        return self._run_safe(trigger, now, gen, done)

    def run_bounded(self, trigger: str = "auto", now: float | None = None) -> int | None:
        """Bound the caller's wait even when an evaluation does not cooperate.

        The abandoned generation is prevented from committing results. SSH
        sessions receive an abort request; Python cannot forcibly kill an
        arbitrary library thread, so external OS task limits remain useful.
        """
        gen = self._begin_run(trigger, now)
        if gen is None:
            return None
        done, finished = threading.Event(), threading.Event()
        results: list[int | None] = []

        def job() -> None:
            try:
                results.append(self._run_safe(trigger, now, gen, done))
            finally:
                finished.set()

        threading.Thread(target=job, name="netcheck-headless", daemon=True).start()
        if not finished.wait(max(0.05, float(self.max_run_seconds))):
            self.abandon_stuck_run(force=True, expected_gen=gen)
            # Excel or a notification can stall after the transaction committed.
            with self._lock:
                return self._committed[1] if self._committed and self._committed[0] == gen else None
        return results[0] if results else None

    def _run_safe(self, trigger: str, now: float | None = None, gen: int = 0,
                  done: threading.Event | None = None) -> int | None:
        try:
            return self._run(trigger, now, gen)
        except _Abandoned:
            log.warning("너무 오래 걸려 중단 처리한 점검이 뒤늦게 끝났습니다(결과는 버림)")
            return None
        except Exception as exc:  # pragma: no cover - 방어
            log.exception("점검 실패")
            with self._lock:
                if gen == self._gen:
                    self.last_error = f"점검 중 오류: {type(exc).__name__}: {exc}"
            return None
        finally:
            with self._lock:
                if gen == self._gen:
                    self.running = False
                    self._run_started_mono = None
                    self._holders = {}
                    self._wake.set()
            if done is not None:
                done.set()

    def abandon_stuck_run(self, force: bool = False, expected_gen: int | None = None) -> bool:
        """Abandon only the still-active generation and request session cleanup."""
        with self._lock:
            if expected_gen is not None and expected_gen != self._gen:
                return False
            if not self.running or self._run_started_mono is None:
                return False
            elapsed = max(0.0, time.monotonic() - self._run_started_mono)
            if not force and elapsed < self.max_run_seconds:
                return False
            committed = self._committed and self._committed[0] == self._gen
            self._gen += 1
            self.running = False
            self._run_started_mono = None
            holders = list(self._holders.values())
            self._holders = {}
            if committed:
                self.last_error = f"점검 결과는 저장했으나 보고서·알림 처리가 제한시간을 초과해 중단했습니다({elapsed:.1f}초 경과)."
            else:
                self.last_error = f"이전 점검이 제한시간을 초과해 중단 처리했습니다({elapsed:.1f}초 경과). 장비 응답과 DB 상태를 확인하세요."
            message = self.last_error
            self._wake.set()
        for holder in holders:
            _abort_session(holder)
        log.warning(message)
        return True

    def _run(self, trigger: str, now: float | None, gen: int = 0) -> int:
        cfg = self.cfg.get()
        started = now or time.time()
        hook = getattr(self.driver, "begin_run", None)
        if hook:
            hook(started)
        ssh = cfg["ssh"]
        devices = [d for d in cfg["devices"] if d["enabled"]]
        wlcs = [d for d in devices if d["role"] == "WLC"]
        # 클러스터(IN/OUT 등)별 대표 WLC
        groups: dict[str, list[dict]] = {}
        from .config import DEV_SITE
        for w in wlcs:
            if w.get("site") == DEV_SITE:      # 개발망: MM 관리 밖 단독 컨트롤러 → 클러스터 명령 안 함
                continue
            groups.setdefault(w.get("cluster", ""), []).append(w)
        primaries = {name: next((w for w in ws if w.get("cluster_primary")), ws[0]) for name, ws in groups.items()}
        primary_ids = {p["id"] for p in primaries.values()}
        limits = {d["id"]: device_time_limit(d, ssh) for d in devices}
        started_at: dict[str, float] = {}
        holders: dict[str, dict] = {d["id"]: {} for d in devices}
        with self._lock:
            if gen != self._gen:
                raise _Abandoned()
            deadline = (self._run_started_mono + self.max_run_seconds
                        if self._run_started_mono is not None and self.max_run_seconds > 0 else None)
            self.progress = {d["id"]: "대기" for d in devices}
            self._holders = holders

        def job(d: dict) -> DeviceCollection:
            if gen != self._gen:
                raise _Abandoned()
            started_at[d["id"]] = time.time()
            specs = commands_for(d["role"], cfg["extra_commands"].get(d["role"]), d.get("platform", ""))
            specs = [x for x in specs if x.id not in set(d.get("skip") or [])]   # 장비별로 빼는 점검(개발망 백본 OSPF 등)
            if d["id"] in primary_ids:
                specs += list(CLUSTER_COMMANDS)
            self._set_progress(gen, d["id"], "접속 중")

            def prog(msg: str, did=d["id"], name=d["name"]) -> None:
                self._set_progress(gen, did, msg[len(name):].strip() if msg.startswith(name) else msg)

            dc = collect_device(self.driver, d, specs, self.creds.get(d["credential"]), ssh, prog,
                                deadline=started_at[d["id"]] + limits[d["id"]], holder=holders[d["id"]])
            self._set_progress(gen, d["id"], "완료" if dc.connected else "실패")
            return dc

        got: dict[str, DeviceCollection] = {}
        if devices:
            # 장비마다 제한 시간을 두고, 넘기면 세션을 끊고 '응답 없음'으로 처리해 점검이 반드시 끝나게 함
            # 등록된 장비는 한 번에 점검(사업장이 늘어도 나눠 돌지 않게, 최대 32대 동시)
            # (동시 접속 수를 16보다 작게 직접 정했으면 그 값을 따름)
            par = int(ssh.get("parallel", 16))
            workers = max(1, min(32, len(devices))) if par >= 16 else max(1, par)
            pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="netcheck-dev")
            futs = {pool.submit(job, d): d for d in devices}
            pending = set(futs)
            try:
                while pending:
                    done, pending = wait(pending, timeout=1, return_when=FIRST_COMPLETED)
                    for f in done:
                        d = futs[f]
                        try:
                            got[d["id"]] = f.result()
                        except _Abandoned:
                            raise
                        except Exception as exc:  # pragma: no cover - 방어
                            log.exception("%s 점검 오류", d["name"])
                            got[d["id"]] = DeviceCollection(device_id=d["id"], connected=False, started=time.time(),
                                                            error=f"점검 중 오류: {type(exc).__name__} {exc}",
                                                            error_kind="error", finished=time.time())
                    now_t = time.time()
                    for f in list(pending):
                        d = futs[f]
                        st = started_at.get(d["id"])
                        if st and now_t - st > limits[d["id"]] + self.device_grace:
                            pending.discard(f)
                            _abort_session(holders[d["id"]])
                            mins = max(1, round((now_t - st) / 60))
                            log.warning("%s: %d분 넘게 응답이 없어 이 장비 점검을 중단합니다", d["name"], mins)
                            self._set_progress(gen, d["id"], "응답 없음")
                            got[d["id"]] = DeviceCollection(
                                device_id=d["id"], connected=False, started=st, finished=now_t, error_kind="timeout",
                                error=(f"응답 없음: {mins}분 넘게 점검이 끝나지 않아 이 장비는 중단했습니다. "
                                       "장비 부하·회선 상태를 확인하거나 설정 → 접속 대기 시간을 조정하세요."))
                    if gen and gen != self._gen:
                        raise _Abandoned()
            finally:
                if gen != self._gen:
                    for holder in holders.values():
                        _abort_session(holder)
                pool.shutdown(wait=False, cancel_futures=True)
        collections: dict[str, DeviceCollection] = {d["id"]: got[d["id"]] for d in devices if d["id"] in got}

        # Retain the first usable result per command. A failed secondary
        # membership query must not replace a valid primary disconnect report.
        clusters: dict[str, dict] = {}
        for name, members in groups.items():
            primary = primaries[name]
            cluster: dict[str, Any] = {}
            needed = {"membership", "load"}
            order = [primary] + [w for w in members if w["id"] != primary["id"]]
            for w in order:
                if gen != self._gen:
                    raise _Abandoned()
                dc = collections.get(w["id"])
                if not dc or not dc.connected:
                    continue
                if w is not primary:
                    retry = [spec for spec in CLUSTER_COMMANDS
                             if spec.id not in dc.results and (spec.id in needed or spec.optional)]
                    if retry:
                        try:
                            extra = collect_device(self.driver, w, retry, self.creds.get(w["credential"]), ssh,
                                                   deadline=time.time() + limits[w["id"]], holder=holders[w["id"]])
                        except Exception as exc:
                            log.warning("%s 클러스터 재조회 실패: %s", w["name"], type(exc).__name__)
                            continue
                        if extra.connected:
                            dc.results.update(extra.results)
                for key in ("membership", "load"):
                    result = dc.results.get(key)
                    if key not in needed or result is None:
                        continue
                    usable = _usable_cluster_result(result)
                    if usable or key not in cluster:
                        cluster[key] = result
                        cluster[key + "_source"] = w["name"]
                        cluster[key + "_source_id"] = w["id"]
                    if usable:
                        needed.remove(key)
                if not needed:
                    break
            if cluster:
                cluster["source"] = cluster.get("membership_source") or cluster.get("load_source")
                cluster["source_id"] = cluster.get("membership_source_id") or cluster.get("load_source_id")
                clusters[name] = cluster

        if gen and gen != self._gen:
            raise _Abandoned()
        # 접속 계정(TACACS 등)이 장비 출력·오류에 섞여 있으면 저장 전에 **** 로
        from .secure import redact
        for dc in collections.values():
            dc.error = redact(dc.error)
            for r in dc.results.values():
                r.output = redact(r.output)
                r.error = redact(r.error)
        prev_run = self.store.get_run()
        evaluation, new_base = evaluate_run(cfg, collections, clusters, self.store.baselines(),
                                            self.store.previous_metrics(), now=started)
        changes = self._check_changes(prev_run, evaluation, started)
        finished = time.time() if now is None else started + 40
        # Capture continuity metadata before serializing device rows.
        vrrp = self._vrrp_rows(prev_run, evaluation, 0, started, finished)
        # Never hold the engine lock while waiting on a competing SQLite
        # writer. The watchdog can invalidate this generation during I/O.
        if gen != self._gen:
            raise _Abandoned()
        with self.store.atomic(deadline=deadline):
            if gen != self._gen:
                raise _Abandoned()
            run_id = self.store.save_run(started, finished, trigger, evaluation, collections, clusters)
            self.store.save_baselines(new_base)
            self.store.add_events([(started, run_id, *change) for change in changes])
            self.store.add_vrrp([{**row, "run_id": run_id} for row in vrrp])
            self.store.prune(cfg["retention_days"])
            if gen != self._gen:
                raise _Abandoned()
        with self._lock:
            if gen == self._gen:
                self._committed = (gen, run_id)
        self._after_run(cfg, run_id, gen)
        return run_id

    # ------------------------------------------------------------- 점검 후: 엑셀 저장, 알림
    reports_dir: Path | None = None   # app.py가 지정(기본: 프로그램 폴더\보고서)
    last_report: str = ""

    def report_folder(self, cfg: dict | None = None) -> Path:
        cfg = cfg or self.cfg.get()
        folder = cfg["report"].get("folder")
        return Path(folder) if folder else (self.reports_dir or Path("보고서"))

    def _after_run(self, cfg: dict, run_id: int, gen: int = 0) -> None:
        if self.demo_quiet:
            return
        if gen != self._gen:
            return
        run = self.store.get_run(run_id)
        if run is None:
            return
        rep = cfg["report"]
        saved = ""
        if rep.get("excel_auto"):
            try:
                from .excel import save_report

                path = save_report(run, cfg.get("site_name", ""), cfg["thresholds"],
                                   lambda dev, cmd: self.store.get_raw(run_id, dev, cmd),
                                   self.report_folder(cfg), cfg["retention_days"])
                saved = str(path)
                with self._lock:
                    if gen != self._gen:
                        return
                    self.last_report = saved
                if rep.get("open_after") and self.open_reports and not self.demo and os.name == "nt":
                    try:
                        os.startfile(saved)   # type: ignore[attr-defined]   점검이 끝나면 엑셀 자동으로 열기
                    except OSError as exc:
                        log.warning("엑셀 보고서 열기 실패: %s", exc)
            except Exception as exc:
                log.warning("엑셀 보고서 저장 실패: %s", exc)
                with self._lock:
                    if gen != self._gen:
                        return
                    self.last_error = f"엑셀 보고서를 저장하지 못했습니다: {type(exc).__name__} {exc}"
        if gen != self._gen:
            return
        if rep.get("notify"):
            try:
                from .notify import completion_message, show_toast

                title, lines = completion_message(run)
                show_toast(title, lines)
            except Exception as exc:  # pragma: no cover
                log.warning("알림 실패: %s", exc)

    demo_quiet = False   # 데모 이력 채우는 동안에는 알림을 띄우지 않음
    open_reports = False  # 점검 후 엑셀 자동 열기: 실제 프로그램(app.py)에서만 켬(테스트·빌드 서버에서는 열지 않음)

    @staticmethod
    def _vrrp_rows(prev: dict | None, cur: dict, run_id: int, ts: float,
                   finished: float | None = None) -> list[dict]:
        """VRRP 변경 이력: (1) 마지막 관측과 역할이 달라진 그룹, (2) 장비 로그(logbuffer)의 VRRP 상태 변경.
        둘이 같은 변경이면 한 줄로 합쳐 장비 로그의 정확한 시각을 붙입니다."""
        from .parsers import vrrp_group_key

        rows: list[dict] = []
        prev_devs = (prev or {}).get("devices", {})
        def norm(key: str) -> str:
            return vrrp_group_key(*key.rsplit("/", 1)) if "/" in key else key

        for dev_id, res in cur["devices"].items():
            m = res.get("metrics") or {}
            logs = list(m.get("vrrp_logs") or [])
            used: set[int] = set()
            previous = prev_devs.get(dev_id) or {}
            pending = previous.get("unobserved_vrrp") or {}
            old = (previous.get("metrics") or {}).get("vrrp") or pending.get("roles") or {}
            prev_ts = pending.get("observed", (prev or {}).get("started"))
            # Store the last real reading separately, never as a live metric.
            # An outage may span multiple checks and an application restart.
            if old and "vrrp" not in m and not any(
                    c["key"] == "vrrp" and c.get("not_applicable") for c in res.get("checks", [])):
                res["unobserved_vrrp"] = {"roles": old, "observed": prev_ts}
            old_n = {norm(k): v for k, v in old.items()}
            for k, v in (m.get("vrrp") or {}).items():
                g = norm(k)
                if g not in old_n or old_n[g] == v:
                    continue
                row = {"device_id": dev_id, "device_name": res["name"], "grp": g, "old": old_n[g], "new": v,
                       "detected": ts, "prev_check": prev_ts, "run_id": run_id, "source": "check"}
                # Reused VRIDs on different VLANs and stale logbuffer entries
                # must not cause a fresh observation to be deduplicated away.
                candidates = ((x["ts"], i) for i, x in enumerate(logs)
                              if i not in used and norm(x["group"]) == g
                              and x["old"] == old_n[g] and x["new"] == v
                              and prev_ts is not None and x.get("ts") is not None
                              and prev_ts < x["ts"] <= (finished or ts))
                match = max(candidates, default=None)
                if match:
                    _, i = match
                    used.add(i)
                    x = logs[i]
                    row.update(log_time=x["time"], log_ts=x["ts"], text=x["text"], source="check+log")
                rows.append(row)
            for i, x in enumerate(logs):
                if i in used:
                    continue
                rows.append({"device_id": dev_id, "device_name": res["name"], "grp": x["group"], "old": x["old"],
                             "new": x["new"], "log_time": x["time"], "log_ts": x["ts"], "detected": ts,
                             "prev_check": prev_ts, "run_id": run_id, "source": "log", "text": x["text"]})
        return rows

    @staticmethod
    def _check_changes(prev: dict | None, cur: dict, ts: float) -> list[tuple]:
        """실제 관측으로만 장애를 닫고, 미수집 동안에는 마지막 이상 판정을 이어갑니다."""
        from .parsers import recovery_log

        events = []
        newly_unknown = 0
        prev_devs = (prev or {}).get("devices", {})
        prev_ts = (prev or {}).get("started")
        for dev_id, res in cur["devices"].items():
            previous = prev_devs.get(dev_id, {})
            previous_checks = {c["key"]: c for c in previous.get("checks", [])}
            unresolved = {k: c for k, c in previous_checks.items()
                          if c["level"] in ("warn", "crit", "unknown") and c.get("source") != "credential"}
            # An unknown observation can coexist with an earlier measured alarm.
            unresolved.update(previous.get("unobserved_issues", {}))
            current = {c["key"]: c for c in res["checks"]}
            logs = (res.get("metrics") or {}).get("log") or []
            for key in dict.fromkeys([*current, *unresolved]):
                c = current.get(key)
                if c and c.get("not_applicable"):
                    continue  # 명시적으로 판정 대상에서 빠진 항목은 정상 복귀로 기록하지 않음.
                old = unresolved.get(key)
                level = c["level"] if c and c.get("source") != "credential" else None
                if key == "ssh" and res["connected"]:
                    level = "ok"  # Successful connections have no separate SSH check.
                if level == "ok":
                    if old:
                        rec = recovery_log(key, (old.get("evidence") or []) + [old["summary"]], logs) if logs else None
                        events.append((dev_id, "ok", "recovered", f"{res['name']} · {old['label']} 정상 복귀",
                                       rec["ts"] if rec else None, None))
                    continue

                prior = previous_checks.get(key, {})
                old_level = old["level"] if old else None
                if level in ("warn", "crit"):
                    if old_level in ("warn", "crit"):
                        c["since"] = old.get("since") or prev_ts
                        if old.get("last_ok") is not None:
                            c["last_ok"] = old["last_ok"]
                    else:
                        c["since"] = ts
                        if prior.get("level") == "ok":
                            c["last_ok"] = prev_ts

                if old and (level in (None, "info") or (level == "unknown" and old_level in ("warn", "crit"))):
                    # Keep only the fields used on resumption, outside this run's visible checks.
                    fields = ("level", "label", "summary", "evidence", "since", "last_ok")
                    res.setdefault("unobserved_issues", {})[key] = {k: old[k] for k in fields if k in old}

                if level not in ("warn", "crit", "unknown") or level == old_level:
                    continue
                if level == "unknown" and prior.get("level") == "unknown" and prior.get("source") != "credential":
                    continue
                occ = next((x["ts"] for x in (c.get("logs") or []) if x.get("ts")), None)
                events.append((dev_id, level, "new", f"{res['name']} · {c['label']}: {c['summary']}",
                               occ, c.get("last_ok")))
            pending = res.get("unobserved_issues", {}).values()
            if res.get("status") in ("ok", "info") and any(c["level"] in ("warn", "crit") for c in pending):
                res["status"] = "unknown"
                newly_unknown += 1

        if newly_unknown:
            summary = cur["summary"]
            summary["counts"]["ok"] -= newly_unknown
            summary["counts"]["unknown"] += newly_unknown
            if summary["overall"] in ("ok", "info"):
                summary["overall"] = "unknown"
            for member in summary["cluster"]:
                member["status"] = cur["devices"][member["id"]]["status"]
        return events

    # ------------------------------------------------------------- 관리자 확인(지우기)
    ADMIN_KEYS = {"crc": "링크 CRC", "radius": "RADIUS 인증 서버", "port": "포트 링크 이벤트"}

    def _admin_transaction(self):
        # Read the latest baseline only after the device operation has finished.
        # In-memory stores used by offline drivers may only support locking.
        atomic = getattr(self.store, "atomic", None)
        return atomic() if atomic else self._lock

    @staticmethod
    def _reset_admin_category(bl: dict, metrics: dict, key: str) -> None:
        if key == "crc":
            bl["crc_ack"] = {k: 0 for k in (metrics.get("crc") or {})}
        elif key == "radius":
            bl.pop("radius_ack", None)
            bl.pop("radius_last", None)
        elif key == "port":
            # A temporarily absent port must not be treated as a first observation
            # on its return, or its first event after a global reset is lost.
            ports = {**(bl.get("port_ack") or {}), **(metrics.get("port_events") or {})}
            bl["port_ack"] = {k: [0] * len(v) for k, v in ports.items()}

    @staticmethod
    def _run_clear(session, command: str) -> tuple[str, str, bool]:
        """Return output, error and whether command completion is uncertain."""
        import re
        from .parsers import PAGER_RE, PENDING_CONFIRMATION_RE, clean, looks_like_error

        try:
            text = session.run(command, 30)
        except Exception as exc:
            return "", type(exc).__name__, True
        if not isinstance(text, str):
            return "", "장비 응답 없음", True
        body = clean(text).strip()
        if PAGER_RE.search(text) or PENDING_CONFIRMATION_RE.search(body):
            return "", "장비가 추가 확인을 요구했습니다", True
        if looks_like_error(body):
            return "", "장비가 명령을 거부했습니다", False
        # A completed prompt-only command legitimately has an empty body.
        # An unfamiliar message could be another prompt or a vendor-specific error.
        if body and not re.fullmatch(
            r"(?:%\s*)?(?:info:\s*)?(?:ok|done|success(?:ful)?|(?:the )?operation (?:is )?successful|"
            r"(?:(?:port |interface |link-event |radius )?(?:counters?|statistics|events?) (?:were |have been )?)?"
            r"(?:successfully )?(?:cleared|reset|completed)(?: successfully)?)[.!]?", body, re.I):
            return "", "지우기 결과를 확인할 수 없습니다. 다시 점검하세요.", True
        return text, "", False

    @staticmethod
    def _admin_device_scope(dev: dict, commands: list[str]) -> dict:
        # Include the actual transport endpoint even if the display name and logical ID stay the same.
        scope = {k: dev.get(k, "") for k in ("id", "name", "site", "host", "role", "platform", "device_type", "credential")}
        protocol = dev.get("protocol", "ssh")
        return {**scope, "protocol": protocol, "port": dev.get("port", 23 if protocol == "telnet" else 22),
                "commands": commands}

    @staticmethod
    def _admin_conflict() -> dict:
        return {"ok": False, "conflict": True,
                "error": "점검 회차 또는 지우기 대상이 변경되었습니다. 최신 점검 결과에서 다시 확인하세요."}

    def _check_admin_review(self, run: dict, run_id: int | None, devices: list[dict],
                            preview: bool, review: dict | None) -> dict | None:
        scope = {"run_id": run["id"], "devices": devices}
        for device in devices:
            # Netmiko selects transport from the driver type, even with an explicit TCP port.
            dtype = device["device_type"] or ""
            if device["commands"] and ("_serial" in dtype or ("_telnet" in dtype and device["protocol"] != "telnet")):
                return {"ok": False, "conflict": True,
                        "error": f"{device['name']}: 접속 방식과 장비 종류({dtype})가 일치하도록 설정한 뒤 다시 확인하세요."}
            measured = run["devices"][device["id"]]
            if any(k in measured and measured[k] != device[k] for k in ("host", "port", "protocol", "platform", "role")):
                return {"ok": False, "conflict": True,
                        "error": "장비 접속 설정이 점검 당시와 다릅니다. 새로 점검한 뒤 지우기 대상을 확인하세요."}
        if run_id is not None and (run_id != run["id"] or (not preview and review != scope)):
            return self._admin_conflict()
        if preview:
            return {"ok": True, "review": scope}
        return None

    def admin_clear(self, device_id: str, key: str, target: str | None = None, *,
                    run_id: int | None = None, preview: bool = False, review: dict | None = None) -> dict[str, Any]:
        """관리자 확인 목록의 항목을 지웁니다.
        1) 설정 → 관리자 확인 지우기 명령이 있으면 장비에서 실행(예: Comware 'reset counters interface <포트>')
        2) 프로그램 기준(확인 시점의 카운터)을 지금 값으로 저장 → 이후 늘어난 것만 다시 목록에 오름"""
        from .config import ConfigError, check_clear_command, check_clear_template, ssh_for

        if key not in self.ADMIN_KEYS:
            return {"ok": False, "error": "지울 수 없는 항목입니다."}
        cfg = self.cfg.get()
        dev = next((d for d in cfg["devices"] if d["id"] == device_id), None)
        run = self.store.get_run()
        res = (run or {}).get("devices", {}).get(device_id)
        if run_id is not None and (not run or run["id"] != run_id or not dev or not dev.get("enabled", True) or not res):
            return self._admin_conflict()
        if dev is None or res is None:
            return {"ok": False, "error": "장비 또는 점검 결과를 찾을 수 없습니다."}
        chk = next((c for c in res.get("checks", []) if c.get("key") == key), None)
        items = (chk or {}).get("items") or []
        targets = [i["target"] for i in items if not target or i["target"] == target]
        if not targets:
            if review is not None:
                return self._admin_conflict()
            return {"ok": False, "error": "지울 항목이 없습니다(이미 지워졌거나 다음 점검 결과를 기다리는 중)."}
        tkey = {"crc": "crc_aoss" if dev.get("platform") == "aos-s" else "crc_comware", "radius": "radius", "port": "port"}[key]
        metrics = res.get("metrics") or {}
        src = metrics.get("port_events" if key == "port" else key) or {}
        command_targets: dict[str, set[str]] = {}
        try:
            tmpl = check_clear_template((cfg.get("admin_clear") or {}).get(tkey, ""), tkey)
            global_scope = bool(tmpl) and "{target}" not in tmpl
            if global_scope:
                targets = list(dict.fromkeys([*src, *targets]))
                command_targets[tmpl] = set(targets)
            elif tmpl:
                for t in targets:
                    if not t.strip() or t.strip().lower() in ("all", "global", "{target}"):
                        raise ConfigError("지우기 명령의 개별 대상을 확인하세요.")
                    cmd = check_clear_command(tmpl.replace("{target}", t), tkey)
                    command_targets.setdefault(cmd, set()).add(t)
            elif any(t not in src for t in targets):
                return self._admin_conflict()
        except ConfigError as exc:
            return {"ok": False, "error": str(exc)}
        device = {**self._admin_device_scope(dev, list(command_targets)), "key": key, "targets": targets,
                  "global_scope": global_scope}
        check = self._check_admin_review(run, run_id, [device], preview, review)
        if check is not None:
            return check
        ran, errors = [], []
        success_targets: set[str] = set()
        uncertain = False
        if tmpl:
            cred = self.creds.get(dev["credential"])
            if cred is None:
                return {"ok": False, "error": "접속 계정이 없어 장비에서 지울 수 없습니다."}
            mask = _credential_mask(cred)
            try:
                session = self.driver.open(dev, cred, ssh_for(dev, cfg["ssh"]))
            except Exception as exc:
                return {"ok": False, "error": mask(f"장비 접속 실패: {exc}")}
            try:
                # A single global command may cover multiple target rows. Track
                # acknowledgement per successful command rather than per batch.
                for cmd, covered_targets in command_targets.items():
                    out, error, uncertain = self._run_clear(session, cmd)
                    if error:
                        errors.append(f"{cmd}: {error}")
                        if uncertain:
                            break  # do not send a command into a pending confirmation prompt
                        continue
                    ran.append({"command": mask(cmd), "output": mask(out or "")[:400]})
                    success_targets.update(covered_targets)
            finally:
                try:
                    session.close()
                except Exception as exc:
                    # Keep successful device resets even if socket cleanup fails.
                    errors.append(f"세션 종료 실패: {type(exc).__name__}")
        label = self.ADMIN_KEYS[key]
        how = (f"장비 명령 성공 {len(ran)}개 · 실패 {len(errors)}개"
               if tmpl else "프로그램 기준만 초기화(장비 명령 미설정)")
        scope = "장비 전체" if global_scope else ", ".join(targets[:4]) + (" 외" if len(targets) > 4 else "")
        with self._admin_transaction():
            before = self.store.baselines().get(device_id) or {}
            bl = dict(before)
            if global_scope and ran:
                self._reset_admin_category(bl, metrics, key)
            elif not tmpl or success_targets:
                ak = f"{key}_ack"
                ack = dict(bl.get(ak) or {})
                if not tmpl:
                    ack.update({t: src[t] for t in targets})
                elif key == "crc":
                    ack.update({t: 0 for t in success_targets})
                elif key == "port":
                    ack.update({t: [0] * len(src.get(t) or [0]) for t in success_targets})
                else:
                    for t in success_targets:
                        ack.pop(t, None)
                bl[ak] = ack
            if bl != before:
                self.store.save_baselines({device_id: bl})
            self.store.add_events([(time.time(), run["id"], device_id, "warn" if errors else "ok", "admin",
                                    f"{res['name']} · {label} 관리자 확인: {scope} ({how})")])
        log.info("관리자 확인 %s %s %s (%s)", res["name"], label, scope, how)
        return {"ok": not errors, "targets": targets, "ran": ran, "errors": errors, "device_command": bool(tmpl),
                "global_scope": global_scope, "uncertain": uncertain, "error": "; ".join(errors) if errors else ""}

    def admin_clear_all(self, *, run_id: int | None = None, preview: bool = False,
                        review: dict | None = None) -> dict[str, Any]:
        """관리자 확인 '전체 장비 지우기': 목록에 뜬 항목과 상관없이, 지난 점검에서 접속된
        모든 컨트롤러(RADIUS 통계·포트 링크 이벤트)와 모든 백본(인터페이스 카운터·CRC)을 장비에서 지움.
        장비마다 동시에, 장비 안에서는 명령을 차례로. 지운 뒤 프로그램 기준도 0부터 다시 셈."""
        from concurrent.futures import ThreadPoolExecutor

        from .config import ConfigError, DEFAULTS, check_clear_template, ssh_for

        cfg = self.cfg.get()
        try:
            ac = {key: check_clear_template((cfg.get("admin_clear") or {}).get(key, ""), key).removesuffix(" {target}")
                  for key in DEFAULTS["admin_clear"]}
        except ConfigError as exc:
            return {"ok": False, "error": str(exc), "devices": 0}
        run = self.store.get_run()
        if run_id is not None and (not run or run["id"] != run_id):
            return self._admin_conflict()
        results = (run or {}).get("devices") or {}
        plan: dict[str, tuple[dict, list[tuple[str, str]]]] = {}
        skipped: list[str] = []
        for d in cfg["devices"]:
            res = results.get(d["id"])
            if not d.get("enabled", True) or not res:
                continue
            if not res.get("connected"):
                skipped.append(d["name"])
                continue
            cmds: list[tuple[str, str]] = []
            if d["role"] == "WLC":
                for k in ("radius", "port"):
                    if ac.get(k):
                        cmds.append((k, ac[k]))
            elif d["role"] == "BB":
                cmd = ac["crc_aoss" if d.get("platform") == "aos-s" else "crc_comware"]
                if cmd:
                    cmds.append(("crc", cmd))
            if cmds:
                plan[d["id"]] = (d, cmds)
        if not plan:
            if review is not None:
                return self._admin_conflict()
            return {"ok": False, "error": "지울 장비가 없습니다(점검 결과가 없거나 지우기 명령이 설정되지 않음).", "devices": 0}

        devices = [self._admin_device_scope(dev, [cmd for _, cmd in cmds]) for dev, cmds in plan.values()]
        check = self._check_admin_review(run, run_id, devices, preview, review)
        if check is not None:
            return check

        def one(did: str) -> dict[str, Any]:
            dev, cmds = plan[did]
            out = {"device": did, "name": dev["name"], "role": dev["role"], "ran": [], "errors": [], "done": []}
            cred = self.creds.get(dev["credential"])
            if cred is None:
                out["errors"].append("접속 계정 없음")
                return out
            try:
                session = self.driver.open(dev, cred, ssh_for(dev, cfg["ssh"]))
            except Exception as exc:
                out["errors"].append(f"접속 실패: {type(exc).__name__}")
                return out
            try:
                for key, cmd in cmds:
                    _, error, uncertain = self._run_clear(session, cmd)
                    if error:
                        out["errors"].append(f"{cmd}: {error}")
                        if uncertain:
                            out["uncertain"] = True
                            break
                        continue
                    out["ran"].append(cmd)
                    out["done"].append(key)
            finally:
                try:
                    session.close()
                except Exception as exc:
                    out["errors"].append(f"세션 종료 실패: {type(exc).__name__}")
            return out

        with ThreadPoolExecutor(max_workers=min(16, len(plan))) as ex:
            parts = list(ex.map(one, list(plan)))
        # 장비에서 지운 항목은 프로그램 기준도 0부터
        with self._admin_transaction():
            bls = self.store.baselines()
            updates: dict[str, dict] = {}
            events = []
            for p in parts:
                did = p["device"]
                if p["done"]:
                    metrics = results[did].get("metrics") or {}
                    bl = dict(bls.get(did) or {})
                    for key in p["done"]:
                        self._reset_admin_category(bl, metrics, key)
                    updates[did] = bl
                details = ", ".join(p["ran"]) or "성공한 명령 없음"
                if p["errors"]:
                    details += f" · 오류 {len(p['errors'])}건"
                events.append((time.time(), run["id"], did, "warn" if p["errors"] else "ok", "admin",
                               f"{p['name']} · 관리자 확인 전체 지우기: {details}"))
            if updates:
                self.store.save_baselines(updates)
            self.store.add_events(events)
        errors = [f"{p['name']}: {'; '.join(p['errors'])}" for p in parts if p["errors"]]
        log.info("관리자 확인 전체 지우기: 장비 %d대, 명령 %d개, 실패 %d대", len(parts),
                 sum(len(p["ran"]) for p in parts), len(errors))
        # The UI must only hide warnings for categories actually cleared.
        # A successful device may still have another failed category.
        cleared = [{"device": p["device"], "keys": list(dict.fromkeys(p["done"]))}
                   for p in parts if p["done"]]
        return {"ok": not errors, "devices": len(parts), "uncertain": any(p.get("uncertain") for p in parts),
                "controllers": sum(1 for p in parts if p["role"] == "WLC" and p["done"]),
                "backbones": sum(1 for p in parts if p["role"] == "BB" and p["done"]),
                "commands": sum(len(p["ran"]) for p in parts), "cleared": cleared,
                "skipped": skipped, "errors": errors,
                "error": "; ".join(errors[:4]) if errors else ""}

    # ------------------------------------------------------------- 직접 확인
    def console(self, device_id: str, command: str) -> dict[str, Any]:
        reason = check_console_command(command)
        if reason:
            return {"ok": False, "error": reason}
        cfg = self.cfg.get()
        dev = next((d for d in cfg["devices"] if d["id"] == device_id), None)
        if dev is None:
            return {"ok": False, "error": "장비를 찾을 수 없습니다."}
        cred = self.creds.get(dev["credential"])
        if cred is None:
            return {"ok": False, "error": "이 장비의 접속 계정을 먼저 입력하세요."}
        from .commands import CommandSpec
        mask = _credential_mask(cred)
        t0 = time.time()
        try:
            from .config import ssh_for

            dssh = ssh_for(dev, cfg["ssh"])
            session = self.driver.open(dev, cred, dssh)
        except Exception as exc:
            return {"ok": False, "error": mask(str(exc))}
        try:
            r = run_spec(session, CommandSpec("console", command, (" ".join(command.split()),), timeout=60), dssh)
        finally:
            session.close()
        return {"ok": r.ok, "error": mask(r.error), "output": mask(r.output), "command": mask(r.command),
                "duration": round(time.time() - t0, 1)}

    # ------------------------------------------------------------- 스케줄러
    def start_scheduler(self) -> None:
        threading.Thread(target=self._scheduler_loop, name="netcheck-scheduler", daemon=True).start()

    def reschedule(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    _sched_sig: tuple | None = None

    def _plan_next(self, now: float, sched: dict) -> float:
        """다음 자동 점검 시각. 정각 맞춤을 끄거나 주기를 바꾸거나 다시 켜면 '지금부터' 주기를 셈
        (예전에는 마지막 자동 점검이 08:00이면 정각 맞춤을 꺼도 12:00·16:00으로 계속 정각에 돌았음)."""
        sig = (bool(sched["enabled"]), int(sched["interval_minutes"]), bool(sched["align_to_clock"]))
        if self._sched_sig is not None and sig != self._sched_sig and not sched["align_to_clock"]:
            self._last_auto_start = now
        self._sched_sig = sig
        return next_slot(now, sched["interval_minutes"], sched["align_to_clock"], self._last_auto_start)

    def _scheduler_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._scheduler_step()
            except Exception:  # pragma: no cover - 방어: 스케줄러가 죽지 않도록
                log.exception("자동 점검 예약 처리 오류")
                self._stop.wait(30)

    def _scheduler_step(self) -> None:
        cfg = self.cfg.get()
        sched = cfg["schedule"]
        now = time.time()
        if not sched["enabled"] or not cfg["devices"]:
            self.next_run = None
            self._sched_sig = (False, int(sched["interval_minutes"]), bool(sched["align_to_clock"]))
            self._wake.wait(30)
            self._wake.clear()
            return
        if self.next_run is None or self._wake.is_set():
            self._wake.clear()
            self.next_run = self._plan_next(now, sched)
        wait = self.next_run - now
        if wait > 0:
            self._wake.wait(min(wait, 30))
            if self._wake.is_set() and not self.running:
                self._wake.clear()
                self.next_run = self._plan_next(time.time(), self.cfg.get()["schedule"])
            return
        self._last_auto_start = time.time()
        self.next_run = None
        self.abandon_stuck_run()
        if not self.start_check("auto"):
            log.info("이전 점검이 진행 중이라 이번 자동 점검은 건너뜁니다")
        time.sleep(1)
