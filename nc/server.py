"""로컬 전용 웹 서버(127.0.0.1). 화면과 API를 제공합니다."""

from __future__ import annotations

import json
import hmac
import logging
import math
import re
import mimetypes
from urllib.parse import quote
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .admin_overview import admin_overview, observation_view, verdict_overview
from .cluster_overview import cluster_overview
from .config import CREDENTIAL_PROFILES, ConfigError
from .credentials import Credential
from .engine import Engine
from .report import html_filename, render

log = logging.getLogger("netcheck")
MAX_BODY = 256 * 1024
MAX_QUERY_ROWS = 500
MAX_TREND_HOURS = 90 * 24
_ACCOUNT_ROUTE = "/api/device-account"
_SWITCH_REGISTRATION_ROUTE = "/api/switch-registration"
_MODEL_COMMAND_ROUTE = "/api/model-command"
_DRIVER_REVIEW_ROUTE = "/api/driver-review"
_ACCOUNT_BODY_LIMIT = 48 * 1024
_ACCOUNT_RESULT = {
    "applied": 200, "stale": 409, "busy": 409, "invalid": 400,
    "rejected": 422, "timeout": 504, "trust_required": 409,
    "cancelled": 409, "unverified": 409, "storage_failed": 409,
    "storage_unavailable": 409, "cleanup_failed": 409, "applied_cleanup_failed": 200,
}


def _account_json_pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate account request fields")
    return out


def _bounded_limit(raw: str | None, default: int) -> int:
    """Guard SQLite LIMIT: negative values mean unlimited rows in SQLite."""
    n = default if raw is None else int(raw)
    if n <= 0:
        raise ValueError("조회 건수는 1 이상이어야 합니다.")
    return min(n, MAX_QUERY_ROWS)



def _remote_backbones() -> list[dict]:
    from .config import MAIN_SITE, REMOTE_BACKBONES
    return [{**r, "main_site": MAIN_SITE} for r in REMOTE_BACKBONES]


# 구성도 장비 그림을 직접 찍은 사진으로 바꾸기: 장비이미지 폴더에 아래 이름으로 넣으면 됨(png/jpg/webp)
IMAGE_NAMES = {"bb": "백본", "bb-aos": "3810M", "mm": "MM", "wlc-7240xm": "7240XM", "wlc-7210": "7210", "wlc-7220": "7220"}
IMAGE_EXT = (".png", ".jpg", ".jpeg", ".webp")


def device_images(folder: Path | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not folder or not folder.is_dir():
        return out
    files = {f.stem.lower(): f for f in folder.iterdir() if f.is_file() and f.suffix.lower() in IMAGE_EXT}
    for key, stem in IMAGE_NAMES.items():
        f = files.get(stem.lower())
        if f:
            out[key] = f"/device-images/{quote(f.name)}?v={int(f.stat().st_mtime)}"
    return out


def _fixed_devices() -> list[dict]:
    from .config import DEV_SITE, FIXED_DEVICES, MAIN_SITE
    return [{**f, "main_site": MAIN_SITE, "dev_site": DEV_SITE} for f in FIXED_DEVICES]


class App:
    def __init__(self, engine: Engine, web_dir: Path, desktop: bool = False, version: str = "",
                 build_commit: str = "") -> None:
        self.engine = engine
        self._admin_gate = threading.RLock()
        self.desktop = desktop
        self.version = version
        self.build_commit = build_commit
        self.on_quit = None   # 새 버전이 실행될 때 이 프로그램을 끄는 함수
        self.watch = None     # 프로그램 창 감시(창이 닫히면 종료)
        self.on_focus = None  # 같은 버전을 또 실행했을 때 창을 앞으로
        self.on_config_saved = None  # 설정 저장 후(작업 스케줄러 갱신)
        from .collector import NetmikoDriver
        from .switch_inspector import TrustedSwitchInspector
        self.switch_inspector = (TrustedSwitchInspector()
            if type(getattr(engine, "driver", None)) is NetmikoDriver
            and getattr(engine, "demo", None) is False else None)
        self.background: dict = {}   # 창을 닫아도 자동 점검(작업 스케줄러) 등록 상태
        self.web_mode = False        # 웹 버전(브라우저를 닫아도 계속 실행)
        self.local_session = None     # 설치판에서만 일회용 시작 권한 발급
        self.tray_available = False
        self.remote = None           # 모바일·다른 PC에서 보기(nc.remote.RemoteAccess)
        self.web_dir = web_dir
        self.images_dir: Path | None = None   # 직접 찍은 장비 사진 폴더(프로그램 폴더\\장비이미지). GitHub에는 올라가지 않음
        self.token = secrets.token_urlsafe(24)
        self._portable_settings = None
        self._portable_preview = None

    def _ifnet_target(self,device_id,devices=None):
        eng=self.engine
        if not callable(getattr(eng.store,"ifnet_state",None)):
            return None
        device=next((d for d in (devices if devices is not None else eng.cfg.get()["devices"])
                     if d["id"]==device_id and d.get("enabled") is True
                     and d["role"]=="BB" and d.get("platform")=="comware"),None)
        if device is None:return None
        registration=eng.cfg.account_target_revision(device,require_enabled=True)
        if registration is None:return None
        state=eng.store.ifnet_state(device,registration)
        if state is None:return None
        return device,registration,state

    def _ifnet_pending(self,cfg):
        from .ifnet_history import pending
        rows=[]
        for device in cfg["devices"]:
            current=self._ifnet_target(device["id"],cfg["devices"])
            if current is None:continue
            d,_,state=current
            for row in pending(state):
                rows.append({"device":d["id"],"name":d["name"],
                             **{k:v for k,v in row.items() if k not in ("events","event_ids")}})
        if rows:
            latest=self.engine.store.get_run() or {}
            for row in rows:
                dr=(latest.get("devices") or {}).get(row["device"]) or {}
                chk=next((c for c in dr.get("checks",[]) if c.get("key")=="ifnet"),None)
                coverage = dr.get("admin_coverage", {}).get("ifnet")
                if coverage is None:
                    coverage = ("excluded" if chk and chk.get("excluded") else
                                "ok" if chk and (dr.get("metrics",{}).get("ifnet") or {}).get("failed") is False
                                else "unknown")
                row["result_status"] = {"ok": "success", "excluded": "excluded"}.get(coverage, "unavailable")
        return [row for row in rows if row["result_status"]!="excluded"]

    def _ifnet_receipt(self,device,registration,target,ids):
        key=self.engine.store._device_account_target(device,registration)
        serialized=json.dumps(["ifnet-review-v1",key,target,ids],separators=(",",":"),ensure_ascii=True)
        return hmac.digest(self.token.encode(),serialized.encode(),"sha256").hex()

    def _ifnet_detail(self,device,target):
        from .ifnet_history import pending
        current=self._ifnet_target(device)
        if current is None:return 409,{"error":"장비 등록 또는 기록이 변경되었습니다."}
        d,registration,state=current
        row=next((r for r in pending(state) if r["target"]==target),None)
        if row is None:return 409,{"error":"확인할 기록이 없습니다."}
        viewed=row["events"][:500]
        ids=[e["id"] for e in viewed]
        return 200,{"device":device,"name":d["name"],**row,"events":viewed,"event_ids":ids,
                   "remaining":len(row["events"])-len(viewed),
                   "receipt":self._ifnet_receipt(d,registration,target,ids)}

    def _ifnet_ack(self,body):
        from .ifnet_history import acknowledge
        device,target,ids,receipt=(body.get(k) for k in ("device","target","event_ids","receipt"))
        if (type(device) is not str or type(target) is not str or type(ids) is not list
            or not ids or len(ids)>2048 or any(type(i) is not str or not re.fullmatch(r"[a-f0-9]{64}",i) for i in ids)
            or len(set(ids))!=len(ids) or type(receipt) is not str or not re.fullmatch(r"[a-f0-9]{64}",receipt)):
            return 409,{"error":"확인한 IFNET 기록을 다시 여세요."}
        eng=self.engine
        # Bind the registration through the transaction using the same
        # Config→Store order as account reads; never hold Store while
        # waiting for Config (and never acquire the engine lock here).
        with eng.cfg._lock, eng.store.atomic():
            current=self._ifnet_target(device)
            if current is None:return 409,{"error":"장비 등록 또는 기록이 변경되었습니다."}
            d,registration,state=current
            if not hmac.compare_digest(receipt,self._ifnet_receipt(d,registration,target,ids)):
                return 409,{"error":"확인 범위가 변경되었습니다."}
            try:updated=acknowledge(state,target,ids)
            except ValueError:return 409,{"error":"확인할 기록이 변경되었습니다."}
            eng.store.save_ifnet_state(d,registration,updated)
            eng.store.add_events([(time.time(),None,device,"info","IFNET 확인",f"{target}: 확인 {len(ids)}건 (장비 명령 없음)")])
        return 200,{"ok":True,"count":len(ids)}

    # ------------------------------------------------------------- GET
    def state(self) -> dict[str, Any]:
        cfg = self.engine.cfg.get()
        store = self.engine.store
        if callable(getattr(store, "latest_fleet_summary", None)):
            fleet = store.latest_fleet_summary()
            fleet_id = fleet["id"] if fleet else None
        else:
            fleet = None
            fleet_id = (store.latest_fleet_run_id() if callable(getattr(store, "latest_fleet_run_id", None))
                        else (store.list_runs(1) or [{}])[0].get("id"))
        rechecks = getattr(self.engine, "account_recheck_successes", None)
        receipts = getattr(self.engine, "admin_receipts", None)
        return {
            "config": cfg,
            "version": self.version,
            "build_commit": self.build_commit,
            "report_folder": str(self.engine.report_folder(cfg).resolve()),
            "last_report": self.engine.last_report,
            "windows": sys.platform == "win32",
            "background": self.background,
            "web_mode": self.web_mode,
            **({"tray_available": self.tray_available} if self.local_session else {}),
            "config_restored": bool(getattr(self.engine.cfg, "restored", False)),
            **self.engine.cfg.backup_status(),
            "remote": self.remote.status() if self.remote else {},
            "engine": self.engine.status(),
            **self.engine.creds.edit_snapshot(),
            "credential_profiles": CREDENTIAL_PROFILES,
            "keyring": self.engine.creds.keyring_available,
            "baseline_times": self.engine.store.baseline_times(),
            "remote_backbones": _remote_backbones(),
            "fixed_devices": _fixed_devices(),
            "device_images": device_images(self.images_dir),
            "vrrp_unacked": self.engine.store.vrrp_unacked(),
            "ifnet_pending": self._ifnet_pending(cfg),
            "latest_event_id": (self.engine.store.latest_event_id()
                                if callable(getattr(self.engine.store, "latest_event_id", None)) else None),
            "latest_history": (self.engine.store.latest_history()
                               if callable(getattr(self.engine.store, "latest_history", None)) else None),
            "latest_run_id": fleet_id,
            "admin_receipts": {"run_id": fleet_id, "items": receipts(fleet_id) if fleet_id and callable(receipts) else []},
            "latest_fleet_summary": fleet,
            "account_rechecks": rechecks(fleet_id) if fleet_id and callable(rechecks) else {},
        }

    def handle_get(self, path: str, q: dict[str, str]) -> tuple[int, Any]:
        st = self.engine.store
        if path == "/api/state":
            if "request_id" not in q:
                return 200, self.state()
            request_id = q["request_id"]
            if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
                return 400, {"error": "점검 요청 번호를 확인하세요."}
            # Read the receipt before the fleet snapshot so a completed run
            # cannot be paired with a latest ID captured before its commit.
            requested = self.engine.requested_check(request_id)
            return 200, {**self.state(), "requested_check": requested}
        if path == "/api/ifnet/detail":
            return self._ifnet_detail(q.get("device"),q.get("target"))
        if path == "/api/run":
            rid = int(q["id"]) if q.get("id") else None
            run = st.get_run(rid)
            # Keep the default response identical to the persisted recording across upgrades.
            if run and q.get("overview") == "1":
                return 200, {**observation_view(run), "admin_overview": admin_overview(run),
                             "verdict": verdict_overview(run),
                             "cluster_overview": cluster_overview(run)}
            return (200, run) if run else (404, {"error": "점검 기록이 없습니다."})
        if path == "/api/runs":
            filters = {}
            for key in ("before", "run"):
                if key in q:
                    if not re.fullmatch(r"[0-9]+", q[key]):
                        raise ValueError("점검 회차를 확인하세요.")
                    filters[key] = int(q[key])
            for key in ("since", "until"):
                if key in q:
                    filters[key] = float(q[key])
            return 200, st.list_runs(_bounded_limit(q.get("limit"), 72), **filters)
        if path == "/api/raw":
            raw = st.get_raw(int(q["run"]), q["device"], q["cmd"])
            return (200, raw) if raw else (404, {"error": "원본 출력이 없습니다."})
        if path == "/api/trends":
            if "identity" in q:
                if set(q) != {"run", "device", "identity"} or q["identity"] != "1" or not q["device"]:
                    raise ValueError("점검 회차와 장비를 확인하세요.")
                run_id = int(q["run"])
                if not 0 < run_id < 2**63:
                    raise ValueError("점검 회차를 확인하세요.")
                data = st.history_identity(run_id, q["device"])
                return (200, data) if data is not None else (404, {"error": "장비 기록이 없습니다."})
            hours = float(q.get("hours", 24))
            if not math.isfinite(hours) or hours <= 0:
                raise ValueError("추이 조회 시간은 유한한 양수여야 합니다.")
            hours = min(hours, MAX_TREND_HOURS)
            if "run" in q:
                run_id = int(q["run"])
                if not 0 < run_id < 2**63:
                    raise ValueError("점검 회차를 확인하세요.")
                last = min(_bounded_limit(q["last"], 24), 24) if "last" in q else None
                data = st.trends_for_run(run_id, hours, device=q.get("device"), last=last)
                return (200, data) if data is not None else (404, {"error": "점검 기록이 없습니다."})
            if "last" in q or "device" in q:
                raise ValueError("추이 조회 기준 회차를 지정하세요.")
            return 200, st.trends_all(time.time() - hours * 3600)
        if path == "/api/events":
            return 200, st.list_events(_bounded_limit(q.get("limit"), 60))
        if path == "/api/vrrp":
            limit = _bounded_limit(q.get("limit"), 300)
            offset = int(q.get("offset", "0"))
            if not 0 <= offset < 2**63 or q.get("open", "0") not in ("0", "1"):
                raise ValueError("VRRP 조회 범위 또는 미확인 필터를 확인하세요.")
            return 200, st.vrrp_page(limit, offset=offset, unacked_only=q.get("open") == "1")
        return 404, {"error": "없는 경로입니다."}

    # ------------------------------------------------------------- POST
    def handle_switch_registration(self, body, *, owner, authorized):
        """Local explicit identity reads; registration confirmation makes no further I/O."""
        from .switch_registration_review import checked_switch_endpoint
        from .switch_identity import _display_text

        if authorized() is not True:
            return 403, {"status":"local_owner_required"}
        action, window, receipt = (body.get(key) for key in ("action","window","receipt"))
        if type(window) is not str or not re.fullmatch(r"[a-f0-9]{32}",window):
            return 400, {"status":"invalid"}
        owner = owner+":"+window
        if action in ("preview","retry_temporary"):
            fields={"action","window","host","port"}
            temporary={}
            if action=="preview" and "allow_temporary" in body:
                if body["allow_temporary"] is not True:return 400, {"status":"invalid"}
                fields.add("allow_temporary")
                temporary["allow_temporary"]=True
            if action=="retry_temporary":
                fields|={"receipt","username","password"}
                username,password=body.get("username"),body.get("password")
                if (type(receipt) is not str or not re.fullmatch(r"[a-f0-9]{48}",receipt)
                        or type(username) is not str or not 1<=len(username)<=128 or username!=username.strip()
                        or type(password) is not str or not 1<=len(password)<=1024
                        or any(ord(ch)<32 or ord(ch)==127 for ch in username+password)):
                    return 400, {"status":"invalid"}
                temporary={"retry_receipt":receipt,"temporary_account":Credential(username,password)}
            if set(body)!=fields:
                return 400, {"status":"invalid"}
            adapter = self.switch_inspector
            if not callable(adapter):
                return 409, {"status":"unavailable"}
            try:
                endpoint = checked_switch_endpoint(body["host"],body["port"],[])
            except ValueError:
                return 400, {"status":"invalid"}
            if action == "preview" and endpoint.port != 22:
                return 400, {"status":"invalid"}
            status, result = self.engine.preview_switch_registration(endpoint,owner=owner,
                authorized=authorized,inspect=adapter,**temporary)
            code = {"review":200,"invalid":400,"auth_rejected":422,"permission_denied":403,"timeout":504}.get(status,409)
            return code, {"status":status,**result}
        if action == "refresh_display":
            if (set(body) != {"action","window","device_id","host","port"}
                    or type(body["device_id"]) is not str
                    or not 1 <= len(body["device_id"]) <= 40
                    or body["port"] in (None, "")):
                return 400, {"status":"invalid"}
            try:
                endpoint = checked_switch_endpoint(body["host"],body["port"],[])
            except ValueError:
                return 400, {"status":"invalid"}
            adapter = self.switch_inspector
            if not callable(adapter):
                return 409, {"status":"unavailable"}
            status, result = self.engine.refresh_registered_switch_display(
                body["device_id"], endpoint, authorized=authorized, inspect=adapter)
            code = {"updated":200,"invalid":400,"auth_rejected":422,"permission_denied":403,
                    "timeout":504,"storage_failed":500}.get(status,409)
            return code, {"status":status,**result}
        if type(receipt) is not str or not re.fullmatch(r"[a-f0-9]{48}",receipt):
            return 400, {"status":"invalid"}
        if action == "cancel":
            if set(body) != {"action","window","receipt"}:
                return 400, {"status":"invalid"}
            if not self.engine.demo and self.engine._switch_review.cancel(owner,token=receipt):
                return 200, {"status":"cancelled"}
            return 409, {"status":"stale"}
        fields = {"action","window","receipt","host","port"}
        if action != "confirm" or not fields <= body.keys() <= fields|{"label","model_label","group_id"}:
            return 400, {"status":"invalid"}
        try:
            endpoint = checked_switch_endpoint(body["host"],body["port"],[])
            if body["port"] is None or body["port"] == "":
                return 400, {"status":"invalid"}
            label, model = (_display_text(body.get(key)) for key in ("label","model_label"))
        except ValueError:
            return 400, {"status":"invalid"}
        try:
            device = self.engine.confirm_switch_registration(receipt,endpoint,owner=owner,
                authorized=authorized,label=label,model_label=model,group_id=body.get("group_id"))
        except ConfigError:
            return 409, {"status":"stale"}
        return (200,{"status":"registered","device_id":device["id"]}) if device else (409,{"status":"stale"})

    @staticmethod
    def _model_item_allowed(item):
        from .model_command_policy import extra_item_parts
        return type(item) is str and (item in ("cpu","memory","device","power","fan","interface","lagg","ospf","vrrp","log","crc","clock","wlog","port","acl","radius","ap") or extra_item_parts(item) is not None)

    def handle_driver_review(self, body, *, owner, authorized):
        action=body.get("action")
        window=body.get("window")
        if type(window) is not str or not re.fullmatch(r"[a-f0-9]{32}",window) or authorized() is not True:
            return 403,{"status":"local_owner_required"}
        fields={"action","window"}
        if action in ("status","test","save"):fields.add("device_id")
        if action in ("test","save"):fields.update(("platform","device_type"))
        if action=="save":fields.add("receipt")
        if action not in ("status","test","save","cancel") or set(body)!=fields:
            return 400,{"status":"invalid"}
        if any(type(body[k]) is not str or not 0<len(body[k])<=64 for k in fields):
            return 400,{"status":"invalid"}
        status,response=self.engine.driver_review(action,body.get("device_id"),body.get("platform"),
            body.get("device_type"),owner=owner+":"+window,authorized=authorized,receipt=body.get("receipt"))
        return (200 if status in ("status","ready","saved","cancelled") else 409),{"status":status,**response}

    def handle_model_command(self, body, *, owner, authorized):
        """Local exact model/roster review. The HTTP form cannot supply trial evidence."""
        from dataclasses import asdict
        from .model_command_trial import TrialResult

        if authorized() is not True:
            return 403, {"status":"local_owner_required"}
        action, window, receipt = (body.get(key) for key in ("action","window","receipt"))
        if type(window) is not str or not re.fullmatch(r"[a-f0-9]{32}",window):
            return 400, {"status":"invalid"}
        owner = owner+":"+window
        if action in ("status","execution_options"):
            required={"action","window"}
        elif action=="execution_mode_save":
            required={"action","window","model_key","item","mode"}
        elif action=="register_model":
            required={"action","window","manufacturer","model","role","platform","device_id"}
        elif action=="resolve_model_conflict":
            required={"action","window","device_id","presented_scope"}
            if type(body.get("presented_scope")) is not str or not re.fullmatch(r"[a-f0-9]{64}",body["presented_scope"]):return 400,{"status":"invalid"}
        elif action in ("draft_save","draft_delete"):
            required={"action","window","model_key","draft_id","revision"}
            if action=="draft_save":
                required|={"title","command","mode"}
                if "criteria" in body:required.add("criteria")
        elif action in ("cancel","restore_cancel"):
            required = {"action","window","receipt"}
        elif action in ("prepare","trial","commit"):
            required = {"action","window","device_id","item","command"}
            if action != "prepare":
                required.add("receipt")
            elif "presented_scope" in body:
                required.add("presented_scope")
                scope = body["presented_scope"]
                if type(scope) is not str or not re.fullmatch(r"[a-f0-9]{64}",scope):
                    return 400, {"status":"invalid"}
        elif action in ("restore_prepare","restore_confirm"):
            required={"action","window","device_id","item"}
            if action=="restore_confirm":required.add("receipt")
        else:
            return 400, {"status":"invalid"}
        if body.keys()!=required or ("receipt" in required and
                (type(receipt) is not str or not re.fullmatch(r"[a-f0-9]{48}",receipt))):
            return 400, {"status":"invalid"}
        if action!="register_model" and "device_id" in required and (type(body["device_id"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",body["device_id"])
                or ("item" in required and not self._model_item_allowed(body["item"]))):
            return 400, {"status":"invalid"}
        if "command" in required and (type(body["command"]) is not str or not 1<=len(body["command"])<=160):
            return 400, {"status":"invalid"}
        if getattr(self.engine,"demo",None) is not False:
            return 409, {"status":"unavailable"}
        if not self._admin_gate.acquire(blocking=False):
            return 409, {"status":"busy"}
        try:
            if authorized() is not True:
                return 409, {"status":"stale"}
            if action=="execution_options":
                return 200,{"status":"ready","devices":self.engine.execution_choices(authorized=authorized)}
            if action=="execution_mode_save":
                key,item,mode=(body[k] for k in ("model_key","item","mode"))
                if type(key) is not list or len(key)!=4 or any(type(v) is not str or not 1<=len(v)<=120 for v in key) or type(item) is not str or type(mode) is not str:
                    return 400,{"status":"invalid"}
                try:saved=self.engine.save_catalog_execution_mode(key,item,mode,authorized=authorized)
                except ValueError:return 409,{"status":"invalid_mode"}
                except OSError:return 409,{"status":"save_failed"}
                return (200,{"status":"saved"}) if saved else (409,{"status":"stale"})
            if action=="status":
                groups=self.engine.model_command_choices(authorized=authorized,owner=owner)
                catalog=self.engine.model_catalog_choices(authorized=authorized,owner=owner)
                return (200,{"status":"ready","groups":groups,"catalog":catalog}) if groups is not None and catalog is not None else (409,{"status":"busy"})
            if action=="resolve_model_conflict":
                try:saved=self.engine.confirm_model_conflict(body["device_id"],body["presented_scope"],owner=owner,authorized=authorized)
                except (OSError,ValueError):return 409,{"status":"save_failed"}
                return (200,{"status":"resolved"}) if saved else (409,{"status":"stale"})
            if action=="register_model":
                device=body["device_id"]
                if (device is not None and (type(device) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",device))
                        or any(type(body[k]) is not str or not 1<=len(body[k])<=120 for k in ("manufacturer","model","role","platform"))):
                    return 400,{"status":"invalid"}
                try:
                    saved=self.engine.register_catalog_model(body["manufacturer"],body["model"],body["role"],body["platform"],
                        device_id=device,authorized=authorized)
                except ValueError:
                    return 409,{"status":"model_conflict"}
                except OSError:
                    return 409,{"status":"save_failed"}
                return (200,{"status":"registered"}) if saved else (409,{"status":"stale"})
            if action in ("draft_save","draft_delete"):
                key,id_,revision=(body.get(k) for k in ("model_key","draft_id","revision"))
                if (type(key) is not list or len(key)!=4 or any(type(x) is not str or not 1<=len(x)<=120 for x in key)
                        or (id_ is None and (revision is not None or action!="draft_save"))
                        or (id_ is not None and (type(id_) is not str or not re.fullmatch(r"[a-f0-9]{32}",id_)
                            or type(revision) is not int or not 1<=revision<2**31))):
                    return 400,{"status":"invalid"}
                try:result=self.engine.edit_catalog_draft(action,body,authorized=authorized)
                except ValueError:return 409,{"status":"draft_invalid_or_stale"}
                except OSError:return 409,{"status":"save_failed"}
                if result is None:return 409,{"status":"stale"}
                return (200,{"status":"saved","draft":result}) if action=="draft_save" else (200,{"status":"deleted"})
            if action == "cancel":
                if self.engine._model_command_review.cancel(receipt,owner=owner):
                    return 200, {"status":"cancelled"}
                return 409, {"status":"stale"}
            if action=="restore_cancel":
                if self.engine._model_restore_review.cancel(receipt,owner=owner):
                    return 200,{"status":"cancelled"}
                return 409,{"status":"stale"}
            if action=="restore_prepare":
                result=self.engine.prepare_model_restore(body["device_id"],body["item"],owner=owner,authorized=authorized)
                if result:
                    token,device_ids=result
                    return 200,{"status":"ready","receipt":token,"device_ids":list(device_ids)}
                return 409,{"status":"stale"}
            if action=="restore_confirm":
                if self.engine.confirm_model_restore(receipt,body["device_id"],body["item"],owner=owner,authorized=authorized):
                    return 200,{"status":"restored"}
                return 409,{"status":"stale"}
            if not callable(self.switch_inspector):
                return 409, {"status":"unavailable"}
            args = (body["device_id"],body["item"],body["command"])
            if action == "prepare":
                pending = self.engine.prepare_model_command_review(*args,owner=owner,authorized=authorized,
                    presented_scope=body.get("presented_scope"))
                if pending:
                    token, device_ids = pending
                    return 200, {"status":"ready","receipt":token,"device_ids":list(device_ids)}
            elif action == "trial":
                result = self.engine.run_model_command_review(receipt,*args,owner=owner,
                    authorized=authorized,inspect=self.switch_inspector)
                if type(result) is TrialResult:
                    return (200 if result.ready else 422), {"status":"verified" if result.ready else "trial_failed",
                                                             "metric":asdict(result.metric)}
            elif self.engine.commit_model_command_review(receipt,*args,owner=owner,authorized=authorized):
                return 200, {"status":"applied"}
            return 409, {"status":"stale"}
        finally:
            self._admin_gate.release()

    def handle_device_account(self, body, *, owner, authorized):
        """Route the current local owner's explicit action through the admin gate."""
        action = body.get("action")
        if action=="recheck":
            if set(body)!={"action","device_id"} or type(body["device_id"]) is not str:
                return 400,{"status":"invalid"}
            if self.engine.start_device_recheck(body["device_id"],authorized=authorized):
                return 202,{"status":"started"}
            return 409,{"status":"stale"}
        if action == "status":
            readiness = body.get("readiness") is True
            if set(body) != ({"action","readiness"} if readiness else {"action"}):
                return 400, {"status":"invalid"}
            if authorized() is not True:
                return 409, {"status":"stale"}
            targets = self.engine.device_account_actions()
            common_targets = self.engine.common_account_return_targets()
            if authorized() is not True:
                return 409, {"status":"stale"}
            view = self.engine.device_account_readiness()
            result={"status":"ready","targets":targets,"pc_storage":self.engine.creds.device_vault_available,
                    "account_states":view["account_states"]}
            if view["rejected_exceptions"]:
                result["rejected_exceptions"] = view["rejected_exceptions"]
            if readiness:
                result["shared_storage"] = view["shared_storage"]
                result["rejected_shared"] = view["rejected_shared"]
                result["unverified_exceptions"] = view["unverified_exceptions"]
            if common_targets:
                result["common_targets"]=common_targets
            return 200, result
        if action in ("prepare_common","apply_common"):
            apply = action == "apply_common"
            required = {"action","device_id","receipt"} if apply else {"action","device_id"}
            if (body.keys()!=required or type(body["device_id"]) is not str
                    or not 1<=len(body["device_id"])<=40
                    or (apply and type(body["receipt"]) is not str)):
                return 400, {"status":"invalid"}
            if not self._admin_gate.acquire(blocking=False):
                return 409, {"status":"busy"}
            try:
                if not apply:
                    receipt=self.engine.prepare_common_account_return(
                        body["device_id"],owner=owner,authorized=authorized)
                    return ((200,{"status":"ready","receipt":receipt}) if receipt
                            else (409,{"status":"stale"}))
                result=self.engine.apply_common_account_return(
                    body["device_id"],body["receipt"],owner=owner,authorized=authorized)
                return _ACCOUNT_RESULT[result], {"status":result}
            finally:
                self._admin_gate.release()
        if action not in ("prepare", "apply", "prepare_restore", "apply_restore"):
            return 400, {"status": "invalid"}
        restore = action in ("prepare_restore", "apply_restore")
        apply = action in ("apply", "apply_restore")
        required = {"action", "device_id"} if restore else {"action", "run_id", "device_id"}
        if apply:
            required |= {"receipt", "username", "password", "storage"}
        if (body.keys() != required
                or (not restore and (type(body["run_id"]) is not int
                    or not 1 <= body["run_id"] < 2**63))
                or type(body["device_id"]) is not str
                or not 1 <= len(body["device_id"]) <= 128):
            return 400, {"status": "invalid"}
        if apply and (
            body["storage"] not in ("session", "pc") or type(body["receipt"]) is not str
            or type(body["username"]) is not str or type(body["password"]) is not str
        ):
            return 400, {"status": "invalid"}
        if not self._admin_gate.acquire(blocking=False):
            return 409, {"status": "busy"}
        try:
            if not authorized():
                return 409, {"status": "stale"}
            args = (None if restore else body["run_id"]), body["device_id"]
            if not apply:
                with self.engine._lock:
                    if self.engine.running or self.engine._admin_busy:
                        return 409, {"status": "busy"}
                    receipt = self.engine.prepare_exception_account(
                        *args, owner=owner, authorized=authorized)
                return ((200, {"status": "ready", "receipt": receipt}) if receipt
                        else (409, {"status": "stale"}))
            status = self.engine.apply_exception_account(
                *args, body["receipt"], Credential(body["username"], body["password"]),
                owner=owner, authorized=authorized, storage=body["storage"])
            if status not in _ACCOUNT_RESULT:
                status = "unverified"
            return _ACCOUNT_RESULT[status], {"status": status}
        finally:
            self._admin_gate.release()

    def handle_post(self, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        if self.local_session and (path.startswith("/api/remote/") or path in ("/api/focus", "/api/bye")):
            return 404, {"error": "설치판에서는 지원하지 않는 요청입니다."}
        if path in ("/api/credentials", "/api/config", "/api/portable-config"):
            with self._admin_gate:
                return self._post(path, body)
        if path not in ("/api/admin/clear", "/api/admin/clear_all", "/api/vrrp/ack", "/api/baseline/reset", "/api/ifnet/ack"):
            return self._post(path, body)

        # Serialize reviewed commands and acknowledgement writes. Keep the
        # status lock free during device I/O so the dashboard stays responsive.
        eng = self.engine
        with self._admin_gate:
            with eng._lock:
                if eng.running or eng._admin_busy:
                    return 409, {"error": "점검 또는 관리자 작업이 끝난 뒤 다시 시도하세요."}
                eng._admin_busy = True
            try:
                code, result = self._post(path, body)
            finally:
                with eng._lock:
                    eng._admin_busy = False
            if result.pop("_request_recheck", False):
                result["recheck"] = eng.start_check("manual")
            if path == "/api/vrrp/ack":
                result["running"] = eng.running
            return code, result

    def _post(self, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        eng = self.engine
        if path == "/api/portable-config":
            from .portable_config import PortableSettings,decode,MAX_BYTES,invalid,reject_known_account_values
            import time
            try:
                if self._portable_settings is None:self._portable_settings=PortableSettings(eng.cfg)
                portable=self._portable_settings;action=body.get('action')
                if action=='export' and set(body)=={'action','devices','commands','topology','model_keys'}:
                    if any(type(body[k]) is not bool for k in ('devices','commands','topology')):invalid('내보내기 범위')
                    keys=body['model_keys']
                    if keys is not None and (type(keys) is not list or any(type(k) is not list or len(k)!=4 or any(type(v) is not str for v in k) for k in keys)):invalid('내보내기 모델')
                    result=portable.export(devices=body['devices'],commands=body['commands'],topology=body['topology'],model_keys=None if keys is None else {tuple(k) for k in keys})
                    reject_known_account_values(result,eng.creds.get())
                    text=json.dumps(result,ensure_ascii=False,indent=2)
                    if len(text.encode('utf-8'))>MAX_BYTES:invalid('파일 크기')
                    return 200,{'text':text,'accounts':0}
                if action=='preview' and set(body)=={'action','text'}:
                    self._portable_preview=None
                    payload=decode(body['text']);result=portable.compare(payload);reject_known_account_values(result,eng.creds.get());receipt=secrets.token_hex(24)
                    self._portable_preview=(receipt,time.monotonic()+300,payload,result['revision'])
                    return 200,{**result,'receipt':receipt}
                if action=='apply' and set(body)=={'action','receipt','revision','choices'}:
                    with eng._lock,eng.cfg._lock:
                        if eng.running or eng._admin_busy:return 409,{'error':'점검 또는 관리자 작업이 끝난 뒤 다시 시도하세요.'}
                        saved=self._portable_preview;self._portable_preview=None
                        if not saved or type(body['receipt']) is not str or not secrets.compare_digest(body['receipt'],saved[0]) or time.monotonic()>=saved[1] or body['revision']!=saved[3]:invalid('미리보기 만료')
                        result=portable.apply(saved[2],saved[3],body['choices'])
                        # Local token-authorized acknowledgement uses the same
                        # config projection as /api/state, not the account-free
                        # exported .nccfg envelope. Snapshot under the commit lock.
                        return 200,{**result,'config':eng.cfg.get(),**eng.cfg.backup_status()}
                if action=='restore' and set(body)=={'action','revision','confirmed'} and body['confirmed'] is True:
                    with eng._lock,eng.cfg._lock:
                        if eng.running or eng._admin_busy:return 409,{'error':'점검 또는 관리자 작업이 끝난 뒤 다시 시도하세요.'}
                        self._portable_preview=None
                        result=portable.restore(body['revision'])
                        return 200,{**result,'config':eng.cfg.get(),**eng.cfg.backup_status()}
                if action=='status' and set(body)=={'action'}:
                    result=portable.status();reject_known_account_values(result,eng.creds.get());return 200,result
                invalid('파일 관리 요청')
            except (ConfigError,ValueError,TypeError,KeyError,RecursionError):
                return 400,{'error':'설정 파일의 형식·계정 제외·충돌 또는 최신 미리보기를 확인하세요. 변경하지 않았습니다.'}
            except OSError:
                return 409,{'error':'로컬 설정 저장 또는 복원에 실패했습니다. 기존 설정을 유지합니다.'}
        if path == "/api/heartbeat":
            if self.watch:
                self.watch.heartbeat()
            return 200, {"ok": True}
        if path == "/api/quit":
            if self.local_session:
                if not self.local_session.stop_if_idle(eng, from_request=True):
                    return 409, {"error": "점검 또는 저장이 끝나면 다시 종료해 주세요."}
                return 200, {"ok": True}
            if self.on_quit:
                threading.Timer(0.3, self.on_quit).start()
            return 200, {"ok": True}
        if path == "/api/theme" and self.local_session:
            try:
                self.local_session.save_theme(body.get("theme"))
            except (ValueError, OSError):
                return 400, {"error": "화면 밝기 설정을 저장할 수 없습니다."}
            return 200, {"ok": True}
        if path == "/api/focus":
            if self.on_focus:
                self.on_focus()
            return 200, {"ok": True}
        if path in ("/api/excel_open", "/api/excel_save"):
            from .excel import save_report
            cfg = eng.cfg.get()
            snapshot = eng.store.report_snapshot(int(body["id"]) if body.get("id") else None)
            if not snapshot:
                return 404, {"error": "점검 기록이 없습니다."}
            run, raw = snapshot
            try:
                p = save_report(run, cfg.get("site_name", ""), cfg["thresholds"], raw,
                                eng.report_folder(cfg), cfg["retention_days"])
            except PermissionError:
                return 409, {"error": "같은 이름의 엑셀 파일이 열려 있어 저장하지 못했습니다. 엑셀에서 닫고 다시 누르세요."}
            except OSError as exc:
                return 500, {"error": f"보고서 폴더에 저장하지 못했습니다: {exc}"}
            if path == "/api/excel_open":
                _open_path(p)
            return 200, {"ok": True, "path": str(p)}
        if path == "/api/open_reports":
            folder = eng.report_folder()
            folder.mkdir(parents=True, exist_ok=True)
            _open_path(folder)
            return 200, {"ok": True, "path": str(folder.resolve())}
        if path == "/api/test_notify":
            from .notify import show_toast
            ok = show_toast("무선망 통합 점검 알림 테스트", ["점검이 끝나면 이렇게 화면 오른쪽 아래에 알려 드립니다."], wait=True)
            return 200, {"ok": ok, "error": "" if ok else "Windows 알림을 띄우지 못했습니다(알림 설정이나 집중 모드를 확인하세요)."}
        if path == "/api/check":
            if body.keys() - {"selections", "credential_version"}:
                return 400, {"error": "지원하지 않는 점검 요청입니다."}
            request_id = secrets.token_hex(16)
            try:
                # Keep the explicit account choice valid through check admission.
                with eng._lock:
                    if ("credential_version" in body and
                            body["credential_version"] != eng.creds.edit_snapshot()["credential_version"]):
                        return 409, {"status": "credential_changed",
                                     "error": "다른 창에서 공통 계정이 변경됐습니다. 계정을 확인한 뒤 점검하세요."}
                    started = eng.start_check("manual", selections=body.get("selections"), request_id=request_id)
            except ValueError:
                return 409,{"error":"일회성 항목 또는 장비 모델이 변경되었습니다. 점검 선택을 다시 확인하세요."}
            if not started:
                return 409, {"error": "이미 점검이 진행 중입니다."}
            return 202, {"started": True, "request_id": request_id}
        if path == "/api/credentials":
            profile = body.get("profile")
            if profile not in CREDENTIAL_PROFILES and profile not in ("backbone", "aruba"):
                return 400, {"error": "알 수 없는 계정 종류입니다."}
            # Engine._begin_run uses this lock for manual, scheduled and single-device checks.
            # A check arriving during a write must wait for it instead of missing its slot.
            with eng._lock, eng.creds._lock:
                if eng.running:
                    return 409, {"error": "점검이 끝난 뒤 접속 계정을 다시 저장하거나 지워 주세요."}
                if body.get("credential_version") != eng.creds.edit_snapshot()["credential_version"]:
                    return 409, {"status": "credential_changed",
                                 "error": "다른 창에서 공통 계정이 변경됐습니다. 현재 계정을 다시 불러오세요."}
                if body.get("clear"):
                    note = eng.creds.clear(profile)
                else:
                    user = str(body.get("username", "")).strip()
                    pw = str(body.get("password", ""))
                    if not user or not pw:
                        return 400, {"error": "아이디와 비밀번호를 모두 입력하세요."}
                    note = eng.creds.set(profile, Credential(user, pw), bool(body.get("remember")))
                return 200, {"ok": True, "note": note, **eng.creds.edit_snapshot()}
        if path == "/api/config":
            try:
                if body.get("action") == "retry_backup":
                    if set(body) != {"action"}:
                        raise ConfigError("설정 사본 저장 요청을 확인하세요.")
                    status = eng.cfg.retry_backup()
                    return 200, {"ok": not any(status.values()), **status}
                changes = body.get("after") if body.get("action") == "settings_patch" else body
                if (self.local_session and isinstance(changes, dict) and "remote" in changes
                        and changes["remote"] != eng.cfg.get()["remote"]):
                    raise ConfigError("설치판은 현재 PC에서만 열 수 있습니다.")
                schedule = changes.get("schedule") if isinstance(changes, dict) else None
                if (isinstance(schedule, dict) and schedule.get("enabled") and
                        eng.cfg.get().get("onboarding") and not eng.store.latest_fleet_run_id()):
                    raise ConfigError("첫 수동 점검을 마친 뒤 자동 점검을 켤 수 있습니다.")
                if body.get("action") == "topology_save":
                    if set(body)!={"action","topology","expected"}:
                        raise ConfigError("구성도 저장 요청을 확인하세요.")
                    cfg=eng.cfg.save_topology(body["topology"],body["expected"])
                    return 200, {"ok": True, "config": cfg, **eng.cfg.backup_status()}
                elif body.get("action") == "settings_patch":
                    if set(body) != {"action", "before", "after"}:
                        raise ConfigError("설정 값을 확인하세요.")
                    cfg, saved_device_ids = eng.cfg.save_settings_patch(body["before"], body["after"])
                elif body.get("action")=="device_enabled":
                    if set(body)!={"action","row","enabled"} or type(body["row"]) is not dict or type(body["enabled"]) is not bool:
                        raise ConfigError("점검 대상을 확인하세요.")
                    with eng._lock,eng.cfg._lock,eng.creds._lock:
                        if eng.running or eng._admin_busy:return 409,{"error":"진행 중인 점검을 먼저 종료하세요."}
                        cfg=eng.cfg.get()
                        row=next((d for d in cfg["devices"] if d["id"]==body["row"].get("id")),None)
                        if row!=body["row"]:raise ConfigError("장비가 변경되었습니다.")
                        if body["enabled"]:
                            from .driver_review import resolve_driver
                            if not row["host"] or row.get("registration_hold") or row.get("driver_review_required"):
                                raise ConfigError("IP, 장비 모델과 접속 설정을 먼저 확인하세요.")
                            resolve_driver(row)
                            mode,account,_=eng._model_account(row,allow_stopped=True)
                            if mode not in ("shared","exception") or account is None:
                                raise ConfigError("접속 계정을 먼저 확인하세요.")
                        row["enabled"]=body["enabled"]
                        cfg=eng.cfg.save(cfg)
                elif body.get("action") == "delete_devices":
                    if set(body)!={"action","rows","slots"}:
                        raise ConfigError("삭제 대상을 확인하세요.")
                    with eng._lock:
                        if eng.running or eng._admin_busy:
                            return 409, {"error":"점검 또는 관리자 작업이 끝난 뒤 다시 시도하세요."}
                        with eng.cfg._lock:
                            old_rows=eng.cfg.get()["devices"]
                            selected=body["rows"]
                            selected_ids={d.get("id") for d in selected if isinstance(d,dict)} if isinstance(selected,list) else set()
                            attached=[]
                            for row in old_rows:
                                if row["id"] not in selected_ids:
                                    continue
                                target={**row,"enabled":True}
                                registration=eng.cfg.account_target_revision(target)
                                if registration is not None:
                                    attached.append((target,registration,
                                        eng.store.device_account_attachment(target,registration)))
                            cfg=eng.cfg.delete_devices(selected,body["slots"])
                            cleanup_failed=False
                            for target,registration,attachment in attached:
                                eng._session_exceptions.forget_returned(target,registration)
                                eng._account_refusals.pop(target["id"],None)
                                eng._readiness_refusals.pop(target["id"],None)
                                eng._reviewed_models.pop(target["id"],None)
                                if attachment.mode in ("session","vault"):
                                    if not eng.store.restore_shared_device_account(target,registration,attachment):
                                        cleanup_failed=True
                                    elif attachment.mode=="vault" and not eng.creds.discard_device_vault(
                                            attachment.binding,attachment.reference):
                                        cleanup_failed=True
                                elif attachment.mode=="blocked":
                                    cleanup_failed=True
                else:
                    cfg = eng.cfg.save(body)
            except ConfigError as exc:
                return 400, {"error": str(exc)}
            except (TypeError, ValueError) as exc:
                return 400, {"error": f"설정 값을 확인하세요: {exc}"}
            except OSError:
                return 500, {"error": "설정 저장 결과를 확인하지 못했습니다. 저장 공간과 쓰기 권한을 확인하세요.",
                             **eng.cfg.backup_status()}
            eng.reschedule()
            if self.on_config_saved:
                try:
                    self.on_config_saved(cfg)
                except Exception:  # pragma: no cover
                    log.exception("설정 저장 후 처리 실패")
            return 200, {"ok": True, "config": cfg, **eng.cfg.backup_status(),
                **({"saved_device_ids":saved_device_ids} if body.get("action")=="settings_patch" else {}),
                **({"cleanup_warning":"장비는 제거했지만 이전 계정 보관 기록 일부의 정리를 확인하지 못했습니다."}
                   if body.get("action")=="delete_devices" and cleanup_failed else {})}
        if path == "/api/remote/password":
            if not self.remote:
                return 400, {"error": "모바일 보기를 쓸 수 없는 실행 방식입니다."}
            try:
                self.remote.set_password(str(body.get("password", "")))
            except ValueError as exc:
                return 400, {"error": str(exc)}
            self.remote.sync(eng.cfg.get())
            return 200, {"ok": True, "remote": self.remote.status()}
        if path == "/api/remote/firewall":
            from .remote import open_firewall
            ok, msg = open_firewall(int(eng.cfg.get()["remote"]["port"]))
            return (200 if ok else 400), ({"ok": True, "message": msg} if ok else {"error": msg})
        if path in ("/api/admin/clear", "/api/admin/clear_all"):
            run_id = body.get("run_id")
            preview = body.get("preview") is True
            review = body.get("review")
            if type(run_id) is not int or run_id <= 0 or (not preview and not isinstance(review, dict)):
                return 400, {"error": "점검 회차와 확인한 지우기 대상이 필요합니다."}
            options = {"run_id": run_id, "preview": preview, "review": review}
            if path == "/api/admin/clear_all":
                r = eng.admin_clear_all(**options, report_history_failure=True)
                recheck = bool(r.get("commands"))
                completed = recheck
            else:
                if not all(isinstance(body.get(k), str) and body[k] for k in ("device", "key", "target")):
                    return 400, {"error": "지울 장비·종류·대상을 선택하세요."}
                r = eng.admin_clear(body["device"], body["key"], body["target"], **options,
                                    report_history_failure=True)
                recheck = bool(r.get("ok"))
                completed = recheck or bool(r.get("targets"))
            if r.get("conflict"):
                return 409, r
            if preview:
                return (200 if r.get("ok") else 400), r
            if (recheck or r.get("uncertain") or r.get("ran")) and body.get("recheck"):
                r["_request_recheck"] = True
            if r.get("history_failed") or r.get("claim_failed"):
                return 500, r
            return (200 if completed else 400), r
        if path == "/api/ifnet/ack":
            return self._ifnet_ack(body)
        if path == "/api/vrrp/ack":
            # 확인 · 초기화: 미확인 VRRP 변경을 확인 처리하고 그 백본의 VRRP 기준값만 지움 → 다음 점검부터 '역할 변화' 표시 없음
            device, revision = body.get("device"), body.get("revision")
            if device is not None and (not isinstance(device, str) or not device.strip()):
                return 400, {"error": "확인할 백본을 다시 선택하세요."}
            devs = eng.store.ack_vrrp_if_current(device, revision) if isinstance(revision, str) else None
            if devs is None:
                return 409, {"status": "stale_vrrp", "error": "VRRP 미확인 기록을 다시 확인하세요."}
            return 200, {"ok": True, "devices": devs, "recheck": False,
                         "_request_recheck": bool(body.get("recheck"))}
        if path == "/api/baseline/reset":
            eng.store.reset_baseline(body.get("device") or None)
            return 200, {"ok": True}
        if path in ("/api/console", "/api/diagnose") and "expected" in body and not isinstance(body["expected"], dict):
            return 400, {"error": "장비 접속 정보를 확인하세요."}
        if path == "/api/diagnose":
            from .diagnose import diagnose
            cfg = eng.cfg.get()
            dev = next((d for d in cfg["devices"] if d["id"] == body.get("device")), None)
            if dev is None:
                return 404, {"error": "장비를 찾을 수 없습니다."}
            expected = body.get("expected")
            if expected is not None:
                revision = eng.inspection_revision(dev, expected)
                if not revision:
                    return 409, {"error": "장비 접속 정보가 변경되었습니다. 장비를 다시 선택하세요."}
            if eng.demo:
                return 200, {"ok": True, "summary": "데모 모드에서는 실제 장비 진단을 하지 않습니다.", "steps": [], "log": "", "copy_text": ""}
            from .secure import Redactor

            mode, credential, _ = eng.resolve_device_account(dev)
            if mode in ("blocked", "exception_required"):
                return 409, {"error": "이 장비의 접속 계정을 다시 확인하세요."}
            redactors = [Redactor(), Redactor()]
            if credential is not None:
                credential = Credential(credential.username, credential.password, credential.secret)
                redactors[0].set_account(credential.username, credential.password)
                redactors[1].set_account(None, credential.secret)

            def mask(value):
                if isinstance(value, str):
                    for redactor in redactors:
                        value = redactor(value)
                elif isinstance(value, dict):
                    return {key: mask(item) for key, item in value.items()}
                elif isinstance(value, list):
                    return [mask(item) for item in value]
                return value

            try:
                if expected is not None and revision != eng.inspection_revision(dev, expected):
                    return 409, {"error": "장비 접속 정보가 변경되었습니다. 장비를 다시 선택하세요."}
                return 200, mask(diagnose(dev, credential, cfg["ssh"]))
            except Exception as exc:
                error = mask(f"진단 실패: {type(exc).__name__}: {exc}")
                log.error("%s", error)
                return 500, {"error": error}
        if path == "/api/console":
            return 200, eng.console(str(body.get("device", "")), str(body.get("command", "")),
                                    expected=body.get("expected"))
        return 404, {"error": "없는 경로입니다."}


def _open_path(p) -> None:
    """파일·폴더를 Windows 기본 프로그램(엑셀, 탐색기)으로 엽니다."""
    import os
    import subprocess
    try:
        if sys.platform == "win32":
            os.startfile(str(p))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":  # pragma: no cover
            subprocess.Popen(["open", str(p)])
        else:  # pragma: no cover
            subprocess.Popen(["xdg-open", str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        log.warning("열기 실패: %s", p)


def make_handler(app: App):

    class Handler(BaseHTTPRequestHandler):
        server_version = "NetcheckCenter"

        def log_message(self, fmt: str, *args) -> None:  # 조용히
            log.debug("%s %s", self.address_string(), fmt % args)

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost", "[::1]")

        def _send(self, code: int, payload: Any, ctype: str = "application/json; charset=utf-8", extra: dict | None = None) -> None:
            data = payload if isinstance(payload, bytes) else (
                payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _token_ok(self) -> bool:
            return secrets.compare_digest(self.headers.get("X-NC-Token", ""), app.token)

        def do_GET(self) -> None:
            if not self._host_ok():
                return self._send(403, {"error": "로컬에서만 접속할 수 있습니다."})
            url = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=url.path == "/api/runs").items()}
            if url.path == "/api/version":  # 토큰 없이: 새로 실행한 프로그램이 이전 실행본의 버전을 확인
                return self._send(200, {"app": "netcheck", "version": app.version,
                                        "demo": bool(getattr(app.engine, "demo", False)),
                                        "window": bool(app.watch and app.watch.window_open)})
            if url.path in ("/", "/index.html"):
                page = (app.web_dir / "index.html").read_text(encoding="utf-8")
                if app.local_session:
                    # The static shell cannot bootstrap itself without an OS-issued ticket.
                    page = re.sub(r"<script\b[^>]*>.*?</script>", "", page, flags=re.S | re.I)
                    page = page.replace("</body>", '<script src="/static/local-session.js"></script></body>')
                else:
                    page = page.replace("__NC_TOKEN__", app.token).replace("__NC_DESKTOP__", "true" if app.desktop else "false").replace("__NC_REMOTE__", "false")
                return self._send(200, page, "text/html; charset=utf-8")
            if url.path.startswith("/static/"):
                rel = url.path[len("/static/"):]
                target = (app.web_dir / rel).resolve()
                if app.web_dir.resolve() not in target.parents or not target.is_file():
                    return self._send(404, {"error": "없음"})
                ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
                if ctype.startswith("text/") or ctype.endswith("javascript"):
                    ctype += "; charset=utf-8"
                return self._send(200, target.read_bytes(), ctype)
            if url.path.startswith("/device-images/"):
                from urllib.parse import unquote
                name = unquote(url.path[len("/device-images/"):])
                folder = app.images_dir
                target = (folder / name) if folder else None
                if (not target or "/" in name or "\\" in name or target.suffix.lower() not in IMAGE_EXT
                        or not target.is_file() or target.resolve().parent != folder.resolve()):
                    return self._send(404, {"error": "없음"})
                return self._send(200, target.read_bytes(), mimetypes.guess_type(target.name)[0] or "image/png")
            if url.path == "/report.xlsx":
                if not app.local_session and not secrets.compare_digest(q.get("t", ""), app.token):
                    return self._send(403, {"error": "권한 없음"})
                from urllib.parse import quote
                from .excel import build_workbook, report_filename
                snapshot = app.engine.store.report_snapshot(int(q["id"]) if q.get("id") else None)
                if not snapshot:
                    return self._send(404, {"error": "점검 기록이 없습니다."})
                run, raw = snapshot
                cfg = app.engine.cfg.get()
                data = build_workbook(run, cfg.get("site_name", ""), cfg["thresholds"], raw)
                name = report_filename(run)
                return self._send(200, data, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                  {"Content-Disposition": f"attachment; filename=\"netcheck.xlsx\"; filename*=UTF-8''{quote(name)}"})
            if url.path == "/report":
                if not app.local_session and not secrets.compare_digest(q.get("t", ""), app.token):
                    return self._send(403, {"error": "권한 없음"})
                run = app.engine.store.get_run(int(q["id"]) if q.get("id") else None)
                if not run:
                    return self._send(404, {"error": "점검 기록이 없습니다."})
                name = html_filename(run)
                disp = {"Content-Disposition": f'attachment; filename="{name}"'} if q.get("download") else {}
                return self._send(200, render(run), "text/html; charset=utf-8", disp)
            if url.path.startswith("/api/"):
                if not self._token_ok():
                    return self._send(403, {"error": "화면을 새로고침하세요(세션 만료)."})
                try:
                    code, payload = app.handle_get(url.path, q)
                    if (url.path == "/api/state" and code == 200
                            and self.client_address[0] == "127.0.0.1"
                            and self.server.server_address[0] == "127.0.0.1"
                            and callable(app.switch_inspector) and not app.engine.demo):
                        payload = {**payload, "switch_registration_available": True, "model_command_available": True,
                                   "has_once_candidates": app.engine.has_once_candidates(payload["config"]["devices"])}
                except (KeyError, ValueError) as exc:
                    code, payload = 400, {"error": f"요청 값 오류: {exc}"}
                return self._send(code, payload)
            self._send(404, {"error": "없는 경로입니다."})

        def _post_local_review(self, url) -> None:
            # Separate path from the remote listener and ordinary state APIs.
            # Require exact loopback Host/Origin plus the existing local token.
            peer = self.client_address[0]
            bound, port = self.server.server_address[:2]
            host = self.headers.get("Host", "")
            accepted = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if port == 80:
                accepted.update(("127.0.0.1", "localhost"))
            tokens = self.headers.get_all("X-NC-Token") or []
            supplied = tokens[0] if len(tokens) == 1 else ""
            if (peer != "127.0.0.1" or bound != "127.0.0.1" or host not in accepted
                    or self.headers.get_all("Host") != [host]
                    or self.headers.get_all("Origin") != ["http://" + host]
                    or not supplied.isascii() or not secrets.compare_digest(supplied, app.token)):
                return self._send(403, {"status": "local_owner_required"})
            lengths = self.headers.get_all("Content-Length") or []
            if (url.query or url.fragment or url.netloc or self.headers.get_all("Transfer-Encoding")
                    or len(self.headers.get_all("Content-Type") or []) != 1
                    or self.headers.get_content_type() != "application/json"
                    or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,8}", lengths[0])):
                return self._send(400, {"status": "invalid"})
            length = int(lengths[0])
            if not 0 < length <= _ACCOUNT_BODY_LIMIT:
                return self._send(413, {"status": "invalid"})
            try:
                self.connection.settimeout(5)
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError()
                body = json.loads(raw.decode("utf-8"), object_pairs_hook=_account_json_pairs)
                if type(body) is not dict:
                    raise ValueError()
            except (TimeoutError, ValueError, RecursionError):
                return self._send(400, {"status": "invalid"})
            finally:
                self.connection.settimeout(None)
            try:
                handler = {_ACCOUNT_ROUTE:app.handle_device_account,
                           _SWITCH_REGISTRATION_ROUTE:app.handle_switch_registration,
                           _MODEL_COMMAND_ROUTE:app.handle_model_command,
                           _DRIVER_REVIEW_ROUTE:app.handle_driver_review}[url.path]
                status, payload = handler(
                    body, owner=supplied,
                    authorized=lambda: secrets.compare_digest(supplied, app.token))
            except Exception:
                # Never serialize a driver/storage exception or a request value.
                log.warning("로컬 장비 확인을 완료하지 못했습니다.")
                status, payload = 500, {"status": "unverified"}
            return self._send(status, payload)

        def do_POST(self) -> None:
            url0 = urlparse(self.path)
            if url0.path in (_ACCOUNT_ROUTE,_SWITCH_REGISTRATION_ROUTE,_MODEL_COMMAND_ROUTE,_DRIVER_REVIEW_ROUTE):
                return self._post_local_review(url0)
            if url0.path == "/api/bye":  # 창을 닫을 때 화면이 보내는 신호(sendBeacon은 헤더를 못 붙여 주소에 토큰)
                q0 = {k: v[0] for k, v in parse_qs(url0.query).items()}
                if self._host_ok() and secrets.compare_digest(q0.get("t", ""), app.token) and app.watch:
                    app.watch.bye()
                return self._send(204, b"", "text/plain")
            if not self._host_ok() or not self._token_ok():
                return self._send(403, {"error": "화면을 새로고침하세요(세션 만료)."})
            length = int(self.headers.get("Content-Length") or 0)
            if length > (4 * 1024 * 1024 + 1024 if url0.path == "/api/portable-config" else MAX_BODY):
                return self._send(413, {"error": "요청이 너무 큽니다."})
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._send(400, {"error": "JSON 형식이 아닙니다."})
            url = urlparse(self.path)
            try:
                code, payload = app.handle_post(url.path, body)
            except Exception as exc:  # pragma: no cover
                log.exception("POST 처리 실패")
                code, payload = 500, {"error": f"처리 중 오류: {type(exc).__name__}"}
            self._send(code, payload)

    if app.local_session:
        from .local_session import installed_handler
        return installed_handler(Handler, app)
    return Handler


class _Server(ThreadingHTTPServer):
    """Windows에서는 포트를 독점(SO_EXCLUSIVEADDRUSE)으로 엽니다.
    기본값(SO_REUSEADDR)은 Windows에서 같은 포트를 두 프로그램이 동시에 열 수 있게 해,
    새 버전을 실행해도 이전 버전 화면이 보이는 문제가 생깁니다."""

    allow_reuse_address = sys.platform != "win32"

    def server_bind(self) -> None:
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def serve(app: App, host: str, port: int) -> ThreadingHTTPServer:
    if app.local_session and host != "127.0.0.1":
        raise ValueError("설치형 화면은 이 PC에서만 열 수 있습니다.")
    httpd = _Server((host, port), make_handler(app))
    httpd.daemon_threads = True
    return httpd
