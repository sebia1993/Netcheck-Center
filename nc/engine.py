"""점검 실행·자동 주기 스케줄러."""

from __future__ import annotations

import hmac
import hashlib
import json
import logging
import secrets
import threading
import os
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .collector import CmdResult, DeviceCollection, collect_device, run_spec
from .commands import CLUSTER_COMMANDS, check_console_command, commands_for
from .config import ConfigStore, ssh_for
from .credentials import Credential, CredentialStore
from .device_account_scope import SessionReentryReview, _target, review_common_refusal
from .device_account_session import SessionExceptions
from .evaluate import evaluate_run
from .store import Store
from .switch_identity import SwitchDisplay
from .switch_registration_review import SwitchEndpoint, SwitchRegistrationReview

log = logging.getLogger("netcheck")
MANUAL_REQUEST_LIMIT = 128
MODEL_REVIEW_TTL = 900


@dataclass
class _ManualCheck:
    request_id: str
    status: str = "running"
    run_id: int | None = None


@dataclass
class _AccountRecheck:
    """Session-only link between one fleet refusal and a corrected login."""
    fleet_id: int
    registration: str
    result: tuple[int, float] | None = None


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
    holder["cancelled"] = True
    sess = holder.get("session")
    if sess is None:
        return
    fn = getattr(sess, "abort", None) or getattr(sess, "close", None)
    if fn:
        threading.Thread(target=fn, name="netcheck-abort", daemon=True).start()


def _bounded_admin_call(seconds, operation, late=None):
    """Keep device-library nonreturn out of the administrator lock lifetime.

    The calling thread alone consumes the result; a late open is disposed of,
    and a late command completion cannot acknowledge a counter or send another
    command. No device-library retry is introduced.
    """
    if seconds <= 0:
        raise TimeoutError()
    done = threading.Event()
    lock = threading.Lock()
    state = {"expired": False}
    def worker():
        with lock:
            if state["expired"]:
                return
        try:
            value = operation()
            error = None
        except Exception as exc:
            value, error = None, exc
        with lock:
            expired = state["expired"]
            if not expired:
                state.update(value=value, error=error)
                done.set()
        if expired and error is None and late is not None:
            late(value)
    threading.Thread(target=worker, name="netcheck-admin-io", daemon=True).start()
    done.wait(seconds)
    with lock:
        if not done.is_set():
            state["expired"] = True
            raise TimeoutError()
        if state["error"] is not None:
            raise state["error"]
        return state["value"]


class _AdminTransport:
    def __init__(self, device, ssh):
        self.deadline = time.monotonic() + device_time_limit(device, ssh)
        self.session = None
        self.abandoned = False

    def remaining(self):
        return max(0.0, self.deadline - time.monotonic())

    def open(self, operation):
        self.session = _bounded_admin_call(self.remaining(), operation,
                            late=lambda session: _abort_session({"session": session}))
        return self.session

    def command(self, operation):
        try:
            # Existing administrator command timeout, also bounded by the
            # existing per-device total budget.
            return _bounded_admin_call(min(30.0, self.remaining()), operation)
        except TimeoutError:
            self.abandoned = True
            _abort_session({"session": self.session})
            return "", "TimeoutError", True

    def close(self):
        if self.session is not None and not self.abandoned:
            if self.remaining() <= 0:
                _abort_session({"session": self.session})
                raise TimeoutError()
            try:
                _bounded_admin_call(self.remaining(), self.session.close)
            except TimeoutError:
                # close is already running; use a distinct abort if available,
                # never start a second close on the same session.
                if callable(getattr(self.session, "abort", None)):
                    _abort_session({"session": self.session})
                raise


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


def _same_monitored_device(previous, current):
    # Old recordings may lack platform or port. Reject known mismatches,
    # including a fixed slot or ID reused for another management address.
    return all(previous.get(k) is None or current.get(k) is None or previous[k] == current[k]
               for k in ("host", "role", "platform", "port", "protocol"))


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
        self._admin_reviews = {}
        self._offline_receipts = {}  # Only for offline stores without SQLite.
        self._session_exceptions = SessionExceptions()
        self._switch_review = SwitchRegistrationReview()
        from .driver_review import DriverReview
        self._driver_review=DriverReview()
        self._run_mode_selection = ()  # exact run-local one-shot selection
        self._run_device_target=None
        self._reviewed_models = {}  # ephemeral; no model evidence in config or API
        from .model_command_review import ModelCommandReview, ModelRestoreReview
        self._model_command_review = ModelCommandReview()
        self._model_presentation_key = secrets.token_bytes(32)
        self._model_restore_review = ModelRestoreReview()
        self._exception_attempt = None
        self._account_refusals = {}  # local only, never included in status/SQLite
        # Display only. Rechecking one device invalidates run-scoped approval
        # proofs, but says nothing about authentication on other devices.
        self._readiness_refusals: dict[str, tuple[str, int | None]] = {}
        self._account_rechecks: dict[str, _AccountRecheck] = {}
        self._committed: tuple[int, int] | None = None  # generation, run ID
        self._manual_checks: dict[int, _ManualCheck] = {}  # accepted UI requests by generation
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
    def requested_check(self, request_id: str) -> dict:
        """Return only the requested receipt; never infer it from the latest run."""
        with self._lock:
            for check in reversed(self._manual_checks.values()):
                if check.request_id == request_id:
                    status = "running" if check.status == "saving" else check.status
                    return {"request_id": request_id, "status": status, "run_id": check.run_id}
        return {"request_id": request_id, "status": "unknown", "run_id": None}

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "admin_busy": self._admin_busy,
                "run_started": self.run_started,
                "run_trigger": self.run_trigger,
                "progress": dict(self.progress),
                "next_run": None if self.schedule_paused_reason else self.next_run,
                "last_error": self.last_error,
                "demo": self.demo,
                "now": time.time(),
            }

    def preview_switch_registration(self, endpoint, *, owner, authorized, inspect, retry_receipt=None, temporary_account=None, allow_temporary=False):
        """Bind one trusted local inspection adapter to one reviewed endpoint.

        No bundled adapter or HTTP entry point is enabled by this method.
        The adapter must implement trusted-host, read-only, bounded inspection.
        """
        from .switch_identity import SwitchIdentity, _display_text
        from .switch_registration_review import checked_switch_endpoint

        if type(endpoint) is not SwitchEndpoint or not callable(inspect):
            return "invalid", {}
        with self._lock, self.cfg._lock, self.creds._lock:
            if self.demo or authorized() is not True:
                return "stale", {}
            if self.running or self._admin_busy:
                return "busy", {}
            config, config_revision = self.cfg.review_snapshot()
            account, account_revision = self.creds.review_shared()
            if account is None:
                return "account_required", {}
            versions = dict(owner=owner,config_revision=config_revision,account_revision=account_revision)
            try:
                if checked_switch_endpoint(endpoint.host,endpoint.port,config["devices"]) != endpoint:
                    return "invalid", {}
                if temporary_account is None:
                    if retry_receipt is not None:return "invalid", {}
                    token=self._switch_review.begin(endpoint,**versions)
                else:
                    from .credentials import Credential
                    if (type(temporary_account) is not Credential
                            or temporary_account.username.casefold()==account.username.casefold()):
                        return "invalid", {}
                    token=self._switch_review.retry(retry_receipt,endpoint,**versions)
                    if token is None:return "stale", {}
                    account=temporary_account
            except ValueError:
                return "invalid", {}
            self._admin_busy = True
        published = False
        try:
            try:
                from .switch_inspector import TrustedSwitchInspector
                def gate():
                    return (authorized() is True and not self.running
                            and self.cfg.review_snapshot()[1]==config_revision
                            and self.creds.review_shared()[1]==account_revision)
                result = (inspect(endpoint,account,config["ssh"],authorized=gate)
                          if type(inspect) is TrustedSwitchInspector else inspect(endpoint,account,config["ssh"]))
                if type(result) is SwitchIdentity:
                    hostname, model = (_display_text(getattr(result,key)) for key in ("hostname","model_name"))
            except Exception:
                return "unverified", {}
            with self._lock, self.cfg._lock, self.creds._lock:
                if (authorized() is not True or self.running
                        or self.cfg.review_snapshot()[1] != config_revision
                        or self.creds.review_shared()[1] != account_revision):
                    return "stale", {}
                if type(result) is str and result in ("trust_required","auth_rejected","permission_denied","timeout","unverified"):
                    if (result=="auth_rejected" and allow_temporary is True and temporary_account is None
                            and self._switch_review.offer_retry(token,endpoint,**versions)):
                        published=True
                        return result, {"retry_receipt":token}
                    return result, {}
                if (type(result) is not SwitchIdentity or result.status not in ("verified","partial")
                        or (result.role,result.platform) not in (("BB","comware"),("BB","aos-s"),("WLC","aos8"),("MM","aos8")) or not (hostname or model)):
                    return "unverified", {}
                if not self._switch_review.complete(token,endpoint,result,**versions):
                    return "stale", {}
                published = True
                recommendation={}
                if result.status=="verified":
                    from .model_command_policy import bind_verified_model,editable_model_items
                    from .model_registry import observed_identity
                    proof=bind_verified_model("preview","0"*32,role=result.role,platform=result.platform,
                           observed_model=result.model_name,firmware=result.version,evidence_complete=True)
                    if proof and (result.platform!="aos-s" or proof.key.model==result.product_code):
                        key=observed_identity(proof)
                        if any(saved==key for saved,_ in self.cfg._model_registry.models):
                            names=[row["label"] for row in editable_model_items(proof.key)]
                            names.extend(row[2] for row in self.cfg._model_registry.drafts if row[0]==key)
                            recommendation={"recommended_commands":names[:64]}
                return "review", {"receipt":token,"host":endpoint.host,"port":endpoint.port,
                                  "detected_hostname":hostname,"detected_model_label":model,
                                  "identity_status":result.status,**({"detected_role":result.role} if result.role!="BB" else {}),
                                  **({"detected_os":result.platform,"detected_version":result.version} if result.version else {}),
                                  **recommendation}
        finally:
            with self._lock:
                if not published:
                    self._switch_review.cancel(owner,token=token)
                self._admin_busy = False

    def confirm_switch_registration(self, token, endpoint, *, owner, authorized, label=None, model_label=None, group_id=None):
        """Commit a local single-device preview; perform no device or command I/O."""
        if self.demo or type(endpoint) is not SwitchEndpoint:
            return None
        with self._lock, self.cfg._lock, self.creds._lock:
            if self.running or self._admin_busy or authorized() is not True:
                return None
            _, config_revision = self.cfg.review_snapshot()
            shared, account_revision = self.creds.review_shared()
            if shared is None:
                return None
            claimed = self._switch_review.claim(token, endpoint, owner=owner,
                config_revision=config_revision, account_revision=account_revision,with_source=True)
            if claimed is None:
                return None
            observed,alternate=claimed
            display = SwitchDisplay(observed).edit(label=label, model_label=model_label)
            saved = self.cfg.add_reviewed_switch(endpoint, display, expected_revision=config_revision, alternate=alternate, group_id=group_id)
            if alternate:
                # Do not retain temporary credentials. Establish a re-entry
                # requirement only for the newly allocated physical registration.
                target={**saved,"enabled":True}
                registration=self.cfg.account_target_revision(target)
                if self.store is not None and registration:
                    self.store.require_session_device_account(target,registration)
            else:
                self._remember_switch_model(saved, observed, account_revision)
            return saved

    def _remember_switch_model(self, device, observed, account_revision):
        """Only call under review locks after a trusted, validated exact read."""
        from .model_command_policy import bind_verified_model,model_identity_platform

        id_ = device["id"]
        self._reviewed_models.pop(id_, None)
        registration = self.cfg.account_target_revision(device, require_enabled=True)
        if (not registration or observed.status != "verified" or device["role"] != observed.role
                or device["protocol"] != "ssh" or model_identity_platform(device) != observed.platform):
            return
        proof = bind_verified_model(id_, registration, role=device["role"], platform=observed.platform,
                                    observed_model=observed.model_name, firmware=observed.version,
                                    evidence_complete=True)
        if proof is None or (observed.platform == "aos-s" and observed.product_code != proof.key.model):
            return
        try:
            if not self.cfg.remember_model(proof):return
        except OSError:
            return  # no persisted model proof; normal collection remains available
        if len(self._reviewed_models) >= 2048:
            self._reviewed_models.pop(next(iter(self._reviewed_models)))
        self._reviewed_models[id_] = proof, account_revision, time.monotonic()

    def _model_account(self, device, *, allow_stopped=False):
        """Current exact read-only account plus its private review generation."""
        mode, account, revision = self.resolve_device_account(device,allow_stopped=allow_stopped)
        if allow_stopped:device={**device,"enabled":True}
        if mode != "exception":
            return mode, account, revision
        registration = self.cfg.account_target_revision(device, require_enabled=not allow_stopped)
        attached = self.store.device_account_attachment(device, registration)
        if attached.mode == "session":
            current, bound, epoch = self._session_exceptions.bound_snapshot(device, registration)
            if current != "exception" or bound != account:
                return "blocked",None,None
        elif attached.mode == "vault":
            bound=self.creds.read_device_vault(attached.binding, attached.reference)
            if bound is None or bound != account:
                return "blocked",None,None
            epoch=attached.reference
        else:
            return "blocked",None,None
        if (not epoch or self.store.device_account_attachment(device, registration)!=attached
                or self.cfg.account_target_revision(device, require_enabled=not allow_stopped)!=registration):
            return "blocked",None,None
        # Neither credentials nor the Slot Manager reference enter a review
        # token or logs. The high bit keeps this stamp distinct from simple
        # monotonic shared-account generations accepted by older callers.
        basis=("model-device-account-v1",device["id"],registration,attached.mode,epoch)
        stamp=int.from_bytes(hmac.digest(self._model_presentation_key,json.dumps(basis).encode(),"sha256"),"big")+(1<<256)
        return "exception",bound,stamp

    def _model_approval_mark(self, device):
        # Stable only for the exact account generation. Session-only marks
        # deliberately change on restart; vault slots change on replacement.
        with self._lock,self.cfg._lock,self.creds._lock:
            mode,account,_=self._model_account(device)
            if not account:return None
            registration=self.cfg.account_target_revision(device,require_enabled=True)
            if not registration:return None
            if mode=="shared":
                epoch=self.creds.model_approval_epoch()
                kind="shared"
            elif mode=="exception":
                attached=self.store.device_account_attachment(device,registration)
                kind=attached.mode
                if kind=="session":
                    current,bound,epoch=self._session_exceptions.bound_snapshot(device,registration)
                    if current!="exception" or bound!=account:return None
                elif kind=="vault":
                    if self.creds.read_device_vault(attached.binding,attached.reference)!=account:return None
                    epoch=attached.reference
                else:return None
            else:return None
            if not epoch:return None
            # Never persist a credential, secret, or vault reference itself.
            return hashlib.sha256(json.dumps(("model-approval-v1",device["id"],registration,kind,epoch)).encode()).hexdigest()

    def _model_cohort_account_stamp(self, peers):
        stamps=[(p.device_id, self._reviewed_models[p.device_id][1]) for p in peers]
        shared=stamps[0][1]
        if type(shared) is int and shared < (1<<256) and all(item[1]==shared for item in stamps):
            return shared
        basis=("model-account-cohort-v1",sorted(stamps))
        return int.from_bytes(hmac.digest(self._model_presentation_key,json.dumps(basis).encode(),"sha256"),"big")+(1<<256)

    def reviewed_command_model(self, device_id, *, conflict=False):
        """Return fresh private scope evidence or no model; does not run commands."""
        if self.demo or type(device_id) is not str:
            return None
        with self._lock, self.cfg._lock, self.creds._lock:
            entry = self._reviewed_models.get(device_id)
            if entry is None:
                return None
            proof, revision, acquired, *generation = entry
            live = [d for d in self.cfg.get()["devices"] if d["id"] == device_id]
            mode, account, current_revision = self._model_account(live[0]) if len(live)==1 else (None,None,None)
            if (generation and generation[0]!=self._gen or mode not in ("shared","exception") or account is None
                    or current_revision!=revision
                    or not 0 <= time.monotonic()-acquired <= MODEL_REVIEW_TTL
                    or self.cfg.account_target_revision(live[0],require_enabled=True)!=proof.registration):
                self._reviewed_models.pop(device_id, None)
                return None
            if self.cfg.model_catalog_compatible(proof):
                return None if conflict else proof
            if self.cfg.model_catalog_conflict(proof):
                return proof if conflict else None
            self._reviewed_models.pop(device_id,None)
            return None

    def _collection_model_specs(self, session, specs, device, account_revision, config_revision, gen, *, observed_mode="shared", after_version=False):
        """Use a fresh, exact model proof supplied by the current session only.

        An unknown key/firmware, unverified transport, changed registration or
        account, or expired run keeps the default compiled-in command set.
        """
        from .model_command_policy import VerifiedModel,with_model_override,editable_model_items
        def current():
            if gen!=self._gen or self.cfg.review_snapshot()[1]!=config_revision:
                return False
            mode,account,rev=self._model_account(device)
            return mode==observed_mode and account is not None and rev==account_revision
        if self.demo or device.get("protocol")!="ssh" or not current():
            return specs
        observer=getattr(session,"observe_collection_model",None)
        registration=self.cfg.account_target_revision(device,require_enabled=True)
        if callable(observer) and registration and not after_version:
            def remember(proof):
                with self._lock,self.cfg._lock,self.creds._lock:
                    if (type(proof) is not VerifiedModel or not current()
                            or proof.device_id!=device["id"] or proof.registration!=registration
                            or self.cfg.account_target_revision(device,require_enabled=True)!=registration):
                        return
                    try:
                        if not self.cfg.remember_model(proof) and not self.cfg.model_catalog_conflict(proof):
                            self._reviewed_models.pop(device["id"],None)
                            return
                    except OSError:
                        self._reviewed_models.pop(device["id"],None)
                        return
                    if len(self._reviewed_models)>=2048:
                        self._reviewed_models.pop(next(iter(self._reviewed_models)))
                    self._reviewed_models[device["id"]]=(proof,account_revision,time.monotonic(),gen)
            observer(device,registration,authorized=current,observed=remember)
        if not self.cfg.has_model_command_candidate(device):
            return specs
        if observed_mode=="exception" or device.get("platform")=="aos-s":
            if not after_version:
                return specs
            if device.get("platform")=="aos-s":
                finish=getattr(session,"complete_model_observation",None)
                if callable(finish):finish()
            reader=getattr(session,"passive_collection_model",None)
        else:
            reader=getattr(session,"verify_collection_model",None)
        if not callable(reader):
            return specs
        registration=self.cfg.account_target_revision(device,require_enabled=True)
        if not registration:
            return specs
        try:
            proof=reader(device,registration,authorized=current)
            if (type(proof) is not VerifiedModel or proof.device_id!=device["id"]
                    or proof.registration!=registration or not current()):
                return specs
            result=specs
            for item in (row["item"] for row in editable_model_items(proof.key)):
                command=self.cfg.model_command_for(proof,item,account_mark=self._model_approval_mark(device),require_account=True)
                if command and any(x.id==item for x in result):
                    def admitted(item=item,command=command):
                        return current() and self.cfg.model_command_for(proof,item,account_mark=self._model_approval_mark(device),require_account=True)==command
                    result=with_model_override(result,proof.key,proof.key,item,command,
                          authorized=admitted,thresholds=self.cfg.get()["thresholds"])
            return result if current() else specs
        except (OSError,ValueError,TypeError,RuntimeError):
            return specs

    def _collection_execution_modes(self,session,specs,device,account_revision,config_revision,gen,
                                     observed_mode,hint,selected,version_ok):
        from .model_command_policy import VerifiedModel,CollectionOverride,extra_item_parts
        from .model_registry import observed_identity
        from .model_execution_modes import select_specs
        def current():
            if gen!=self._gen or self.cfg.review_snapshot()[1]!=config_revision:return False
            mode,account,revision=self._model_account(device)
            return mode==observed_mode and account is not None and revision==account_revision
        key,modes=hint
        if not modes:return specs,{}
        proof=None
        if version_ok and current():
            registration=self.cfg.account_target_revision(device,require_enabled=True)
            reader=getattr(session,"passive_collection_model",None)
            if callable(reader):proof=reader(device,registration,authorized=current)
            if proof is None and device.get("platform")=="aos-s":
                finish=getattr(session,"complete_model_observation",None)
                if callable(finish):finish()
                if callable(reader):proof=reader(device,registration,authorized=current)
        # Separate the exact current model/classification from the per-item
        # extra-command approval. A stale firmware-bound extra is not proof
        # that the built-in modes for the same observed model are invalid.
        base_modes=lambda entries:tuple((item,mode) for item,mode in entries if not extra_item_parts(item))
        exact=(type(proof) is VerifiedModel and proof.device_id==device["id"]
               and proof.registration==self.cfg.account_target_revision(device,require_enabled=True)
               and observed_identity(proof)==key and self.cfg.model_catalog_compatible(proof)
               and base_modes(self.cfg.model_execution_modes(proof))==base_modes(modes) and current())
        requested=()
        withheld_account=set()
        withheld_model=set()
        if exact:
            # Approved extra specs are created only after current model proof,
            # never from role-wide extras, draft text, or a browser selection.
            existing={command for spec in specs for command in spec.commands}
            dynamic=[]
            approved=self.cfg.model_extra_commands(proof,account_mark=self._model_approval_mark(device),require_account=True)
            model_items={item for item,_ in self.cfg.model_extra_commands(proof)}
            withheld_model={item for item,_ in modes if extra_item_parts(item)}-model_items
            withheld_account=model_items-{item for item,_ in approved}
            for item,command in sorted(approved,key=lambda row:self.cfg.model_command_rank(key,row[0])):
                if command in existing:continue
                def admitted(item=item,command=command):
                    return current() and self.cfg.model_command_for(proof,item,account_mark=self._model_approval_mark(device),require_account=True)==command
                dynamic.append(CollectionOverride(id=item,label=command,commands=(command,),optional=True,
                    model_key=proof.key,authorized=admitted,thresholds=self.cfg.get()["thresholds"],criteria=self.cfg.model_metric_rule(item)))
                existing.add(command)
            specs=[*specs,*dynamic]
        if exact and selected is not None:
            prior,items=selected
            if prior==proof:requested=items
        # Withhold previously classified conditional checks if current proof
        # is missing instead of blindly executing an excluded item.
        excluded={item:"점검 제외 · 모델 재확인 필요" for item,mode in modes
                  if extra_item_parts(item) and not exact}
        excluded.update({item:"점검 제외 · 모델 또는 펌웨어 승인 재확인 필요" for item in withheld_model})
        excluded.update({item:"점검 제외 · 계정 변경 또는 승인 재확인 필요" for item in withheld_account})
        effective=tuple((item,mode if exact else "unused" if mode!="required" else mode) for item,mode in modes)
        logical=dict(effective)
        memory=logical.get("memory") if device.get("platform")=="aos-s" else None
        selectable={s.id for s in specs}
        chosen=tuple(i for i in requested if i in selectable)
        included,omitted=select_specs(specs,effective,selected=chosen,manual=bool(chosen))
        def exclusion_reason(item):
            if not exact:
                return "점검 제외 · 모델 재확인 필요"
            return "점검 제외 · 이번 점검 미선택" if logical.get(item) == "once" else "점검 제외 · 미사용"

        for spec in omitted:
            excluded[spec.id] = exclusion_reason(spec.id)
        if memory=="unused" or memory=="once" and "memory" not in requested:
            excluded["memory"] = exclusion_reason("memory")
        return included,excluded

    def _review_model_scope(self, device_id, authorized):
        """Caller holds the existing engine/config/account locks.

        Unknown, stale or blocked registration is not model evidence.
        No connection, trial or configured command is executed here.
        """
        if self.demo or self.running or self._admin_busy or authorized() is not True:
            return None
        from .model_command_policy import exact_model_group
        cfg, version = self.cfg.review_snapshot()
        tested = self.reviewed_command_model(device_id)
        if tested is None:
            return None
        registrations = {row["id"]:self.cfg.account_target_revision(row,require_enabled=True)
                         for row in cfg["devices"]}
        observations = [proof for target in registrations
                        if (proof := self.reviewed_command_model(target)) is not None]
        peers = exact_model_group(observations,tested=tested,current_registrations=registrations)
        return (tested,peers,version,self._model_cohort_account_stamp(peers)) if peers else None

    def _model_presented_scope(self, owner, peers, version, account_version):
        """Opaque equality marker for the authorized window's exact displayed scope."""
        bound = [owner, version, account_version, [
            [p.device_id, p.registration, p.key.role, p.key.platform, p.key.model, p.firmware]
            for p in peers
        ]]
        return hmac.digest(self._model_presentation_key, json.dumps(bound).encode(), "sha256").hex()

    def model_command_choices(self, *, authorized, owner=None):
        """Local, read-only presentation of currently verified selectable cohorts."""
        from .model_command_policy import editable_model_items
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.demo or self.running or self._admin_busy or authorized() is not True:
                return None
            cfg,version=self.cfg.review_snapshot()
            records={}
            proofs={}
            for d in cfg["devices"]:
                proof=self.reviewed_command_model(d["id"])
                if proof is None:
                    continue
                items=(*editable_model_items(proof.key),*self.cfg.model_extra_proposals(proof))
                if not items:continue
                key=proof.key
                proofs.setdefault(key,[]).append(proof)
                group=records.setdefault(key,{"model":key.model,"role":key.role,"platform":key.platform,
                                                "items":list(items),"devices":[]})
                overrides={item["item"]:cmd for item in items
                           if (cmd:=self.cfg.model_command_for(proof,item["item"])) is not None}
                inactive=[item for item in overrides
                          if self.cfg.model_command_for(proof,item,account_mark=self._model_approval_mark(d),require_account=True) is None]
                group["devices"].append({"id":d["id"],"name":d.get("name") or d["id"],
                    "site":d.get("site") or "", "firmware":proof.firmware,"overrides":overrides,"inactive_overrides":inactive})
            if authorized() is not True:return None
            for key,group in records.items():
                group["devices"].sort(key=lambda d:d["id"])
                if owner is not None:
                    group["presented_scope"] = self._model_presented_scope(owner,
                        sorted(proofs[key],key=lambda p:p.device_id),version,
                        self._model_cohort_account_stamp(proofs[key]))
            return sorted(records.values(),key=lambda group:(group["role"],group["platform"],group["model"]))

    def _model_conflict_scope(self, device_id, owner):
        proof=self.reviewed_command_model(device_id,conflict=True)
        if proof is None:return None
        record=self.cfg.model_catalog_conflict(proof)
        _,version=self.cfg.review_snapshot()
        revision=self._reviewed_models[device_id][1]
        basis=("resolve-model-conflict-v1",owner,record,proof.firmware,version,revision)
        marker=hmac.digest(self._model_presentation_key,json.dumps(basis).encode(),"sha256").hex()
        return proof,version,marker

    def confirm_model_conflict(self,device_id,marker,*,owner,authorized):
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.demo or self.running or self._admin_busy or authorized() is not True:return False
            scope=self._model_conflict_scope(device_id,owner)
            if not scope or not hmac.compare_digest(scope[2],marker):return False
            return self.cfg.confirm_model_catalog_conflict(scope[0],expected_revision=scope[1])

    def model_catalog_choices(self, *, authorized,owner=None):
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.demo or self.running or self._admin_busy or authorized() is not True:return None
            proofs={d["id"]:proof for d in self.cfg.get()["devices"]
                    if (proof:=self.reviewed_command_model(d["id"])) is not None}
            catalog=self.cfg.model_catalog(proofs)
            if owner is not None:
                for model in catalog["models"]:
                    for device in model["devices"]:
                        if device["state"]!="conflict":continue
                        scope=self._model_conflict_scope(device["id"],owner)
                        if scope:
                            device.update(observed_model=scope[0].key.model,observed_firmware=scope[0].firmware,conflict_review=scope[2])
            return catalog if authorized() is True else None

    def register_catalog_model(self, manufacturer, model, role, platform, *, device_id, authorized):
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.demo or self.running or self._admin_busy or authorized() is not True:return False
            if device_id is not None and self.reviewed_command_model(device_id) is not None:return False
            return self.cfg.register_model(manufacturer,model,role,platform,device_id=device_id)

    def save_catalog_execution_mode(self, key,item,mode,*,authorized):
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.demo or self.running or self._admin_busy or authorized() is not True:return False
            return self.cfg.save_model_execution_mode(key,item,mode)

    def has_once_candidates(self, devices) -> bool:
        """Local toolbar hint only. Polls never read the credential vault or issue commands."""
        with self._lock:
            now = time.monotonic()
            for device in devices:
                entry = self._reviewed_models.get(device["id"])
                if not entry or not device.get("enabled") or not device.get("host"):
                    continue
                proof, _, acquired, *generation = entry
                if (generation and generation[0] != self._gen) or not 0 <= now - acquired <= MODEL_REVIEW_TTL:
                    continue
                _, modes = self.cfg.model_mode_hint(device)
                skip = device.get("skip") or ()
                if any(mode == "once" and item not in skip for item, mode in modes):
                    if self.cfg.model_catalog_compatible(proof):
                        return True
            return False

    def execution_choices(self,*,authorized):
        from .model_execution_modes import items_for
        from .model_registry import observed_identity
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.demo or self.running or self._admin_busy or authorized() is not True:return []
            rows=[]
            for d in self.cfg.get()["devices"]:
                proof=self.reviewed_command_model(d["id"])
                if proof is None:continue
                modes=dict(self.cfg.model_execution_modes(proof,account_mark=self._model_approval_mark(d),require_account=True))
                if not modes:continue
                from .commands import CommandSpec
                specs=(*items_for(observed_identity(proof)),*(CommandSpec(item,command,(command,),optional=True)
                       for item,command in self.cfg.model_extra_commands(proof,account_mark=self._model_approval_mark(d),require_account=True)))
                items=[s for s in specs if s.id not in (d.get("skip") or [])]
                rows.append(dict(id=d["id"],name=d["name"],
                    required=sum(modes.get(s.id,"required")=="required" for s in items),
                    once=[dict(id=s.id,label=s.label) for s in items if modes.get(s.id)=="once"]))
            return rows

    def edit_catalog_draft(self, action, fields, *, authorized):
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.demo or self.running or self._admin_busy or authorized() is not True:return None
            args=fields["model_key"],fields["draft_id"],fields["revision"]
            if action=="draft_save":
                return self.cfg.save_model_draft(*args,fields["title"],fields["command"],fields["mode"],criteria=fields.get("criteria"))
            if action=="draft_delete":
                return self.cfg.delete_model_draft(*args)
            return None

    def prepare_model_command_review(self, device_id, item, command, *, owner, authorized, presented_scope=None):
        """Create a one-shot preview only for already verified model members."""
        with self._lock,self.cfg._lock,self.creds._lock:
            scope = self._review_model_scope(device_id,authorized)
            if not scope:
                return None
            tested,peers,version,account = scope
            from .model_command_policy import extra_item_parts
            if extra_item_parts(item) and not self.cfg.model_extra_proposal(tested,item,command):
                return None
            if presented_scope is not None and not hmac.compare_digest(
                    presented_scope,self._model_presented_scope(owner,peers,version,account)):
                return None
            try:
                token = self._model_command_review.begin(tested,peers,item,command,
                        owner=owner,config_revision=version,account_revision=account)
            except ValueError:
                return None
            return token,tuple(p.device_id for p in peers)

    def run_model_command_review(self, token, device_id, item, command, *, owner, authorized, inspect):
        """Run only a separately authorized one-shot, trusted read adapter.

        This is an internal boundary; no HTTP payload can supply the adapter,
        raw observation, parser result or authority. It does not enable a new
        live command route by itself.
        """
        from .model_command_trial import TrialObservation, finish_model_command_trial

        if not callable(authorized) or not callable(inspect):
            return None
        with self._lock,self.cfg._lock,self.creds._lock:
            scope = self._review_model_scope(device_id,authorized)
            if not scope:
                return None
            tested,peers,version,account_revision = scope
            configuration, current_version = self.cfg.review_snapshot()
            targets = [d for d in configuration["devices"] if d["id"] == device_id]
            if len(targets)!=1:
                return None
            mode, account, selected_revision = self._model_account(targets[0])
            if (mode not in ("shared","exception") or account is None or current_version!=version
                    or selected_revision != self._reviewed_models[tested.device_id][1]):
                return None
            from .model_command_policy import extra_item_parts
            if extra_item_parts(item) and not self.cfg.model_extra_proposal(tested,item,command):
                self._model_command_review.cancel(token,owner=owner)
                return None
            normalized = self._model_command_review.start_trial(token,tested,peers,item,command,
                     owner=owner,config_revision=version,account_revision=account_revision)
            if normalized is None:
                return None
            self._admin_busy = True
        observed = None
        try:
            if authorized() is True:
                try:
                    from .switch_inspector import TrustedSwitchInspector
                    def gate():
                        return (authorized() is True and not self.running
                                and self.cfg.review_snapshot()[1]==version
                                and self._model_account(targets[0])[:3] == (mode,account,selected_revision)
                                and self.reviewed_command_model(tested.device_id)==tested)
                    observed = (inspect.trial(tested,targets[0],account,normalized,configuration["ssh"],item=item,authorized=gate)
                                if type(inspect) is TrustedSwitchInspector else
                                inspect(tested,targets[0],account,normalized,configuration["ssh"]))
                except Exception:
                    pass
        except BaseException:
            with self._lock:
                self._model_command_review.cancel(token,owner=owner)
                self._admin_busy = False
            raise
        with self._lock,self.cfg._lock,self.creds._lock:
            self._admin_busy = False
            try:
                current = self._review_model_scope(device_id,authorized)
                if current != scope or type(observed) is not TrialObservation:
                    self._model_command_review.cancel(token,owner=owner)
                    return None
                return finish_model_command_trial(self._model_command_review,token,tested,peers,item,normalized,
                        observed_device=observed.device, observed_command=observed.command,
                        output=observed.output,complete=observed.complete,transport_status=observed.status,
                        thresholds=configuration["thresholds"],criteria=self.cfg.model_metric_rule(item),owner=owner,
                        config_revision=version,account_revision=account_revision)
            except BaseException:
                self._model_command_review.cancel(token,owner=owner)
                raise

    def commit_model_command_review(self, token, device_id, item, command, *, owner, authorized):
        """Save only the current exact scope, after a separate verified trial."""
        with self._lock,self.cfg._lock,self.creds._lock:
            scope = self._review_model_scope(device_id,authorized)
            if not scope:
                return False
            tested,peers,version,account = scope
            by_id={d["id"]:d for d in self.cfg.get()["devices"]}
            marks=tuple((p.device_id,self._model_approval_mark(by_id[p.device_id])) for p in peers)
            if any(mark is None for _,mark in marks):return False
            return self.cfg.apply_reviewed_model_command(self._model_command_review,token,tested,peers,
                   item,command,owner=owner,config_revision=version,account_revision=account,account_marks=marks)

    def _model_restore_scope(self,device_id,item,authorized):
        scope=self._review_model_scope(device_id,authorized)
        if not scope:
            return None
        tested,_,version,account=scope
        stored=self.cfg.model_command_restore_binding(tested,item)
        if stored is None:
            return None
        command,peers=stored
        return tested,item,command,tuple(peers),version,account

    def prepare_model_restore(self,device_id,item,*,owner,authorized):
        with self._lock,self.cfg._lock,self.creds._lock:
            binding=self._model_restore_scope(device_id,item,authorized)
            if binding is None:
                return None
            receipt=self._model_restore_review.begin_restore(binding,owner=owner)
            return (receipt,tuple(p.device_id for p in binding[3])) if receipt else None

    def confirm_model_restore(self,receipt,device_id,item,*,owner,authorized):
        with self._lock,self.cfg._lock,self.creds._lock:
            binding=self._model_restore_scope(device_id,item,authorized)
            if binding is None or not self._model_restore_review.claim_restore(receipt,binding,owner=owner):
                return False
            if authorized() is not True:
                return False
            return self.cfg.restore_model_command(binding[0].key,item,expected_revision=binding[4])

    def refresh_registered_switch_display(self, device_id, endpoint, *, authorized, inspect):
        """Apply cosmetic fields from a separately authorized exact read adapter.

        No route enables this adapter by default. No reconnect, endpoint
        discovery, exception-account retries, or custom commands are added.
        """
        from .config import ConfigError
        from .switch_identity import SwitchIdentity
        from .switch_registration_review import checked_switch_endpoint

        if (self.demo or type(device_id) is not str or not 1 <= len(device_id) <= 40
                or type(endpoint) is not SwitchEndpoint or not callable(authorized)
                or not callable(inspect) or authorized() is not True):
            return "invalid", {}
        try:
            if checked_switch_endpoint(endpoint.host,endpoint.port,()) != endpoint:
                return "invalid", {}
        except ValueError:
            return "invalid", {}
        with self._lock, self.cfg._lock, self.creds._lock:
            if self.running or self._admin_busy:
                return "busy", {}
            if authorized() is not True:
                return "stale", {}
            config, config_revision = self.cfg.review_snapshot()
            targets = [d for d in config["devices"] if d["id"] == device_id]
            if len(targets) != 1:
                return "stale", {}
            device = targets[0]
            if (device["role"] not in ("BB","WLC","MM") or device["slot"] or device["protocol"] != "ssh"
                    or (device["host"],device["port"]) != (endpoint.host,endpoint.port)
                    or (not device.get("detected_model_label") and device.get("registration_hold")!="model")):
                return "stale", {}
            account_mode, account, account_revision = self._model_account(device,allow_stopped=True)
            if account_mode not in ("shared","exception") or device.get("registration_hold")=="account":
                return "account_review_required", {}
            if account is None:
                return "account_required", {}
            if account_mode=="shared" and self._committed and self.current_common_refusal(self._committed[1],device_id):
                return "account_review_required", {}
            self._reviewed_models.pop(device_id,None)
            self._admin_busy = True
        try:
            try:
                from .switch_inspector import TrustedSwitchInspector
                def gate():
                    mode,current,rev=self._model_account(device,allow_stopped=True)
                    return (authorized() is True and not self.running and mode==account_mode and current is not None
                            and rev==account_revision and self.cfg.review_snapshot()[1]==config_revision)
                observed = (inspect(endpoint,account,config["ssh"],authorized=gate)
                            if type(inspect) is TrustedSwitchInspector else inspect(endpoint,account,config["ssh"]))
            except Exception:
                return "unverified", {}
            with self._lock, self.cfg._lock, self.creds._lock:
                mode, current, current_revision = self._model_account(device,allow_stopped=True)
                if (authorized() is not True or self.running
                        or self.cfg.review_snapshot()[1] != config_revision
                        or mode != account_mode or current is None or current_revision != account_revision):
                    return "stale", {}
                if type(observed) is str and observed in (
                        "trust_required","auth_rejected","permission_denied","timeout","unverified"):
                    return observed, {}
                if type(observed) is not SwitchIdentity or observed.status != "verified":
                    return "unverified", {}
                try:
                    saved = self.cfg.refresh_reviewed_switch_display(
                        device_id,endpoint,observed,expected_revision=config_revision)
                except ConfigError:
                    return "recheck_required", {}
                except OSError:
                    return "storage_failed", {}
                self._remember_switch_model(saved, observed, account_revision)
                return "updated", {"device_id":saved["id"],"detected_hostname":saved["detected_hostname"],
                                   "detected_model_label":saved["detected_model_label"]}
        finally:
            with self._lock:
                self._admin_busy = False

    def driver_review(self, action, device_id, platform=None, device_type=None, *, owner, authorized, receipt=None):
        """Only exact selected read-only driver test results may change a device."""
        from .driver_review import DriverTestResult,resolve_driver
        from .config import ConfigError
        if self.demo or authorized() is not True:return "stale",{}
        if action=="cancel":
            self._driver_review.cancel(owner)
            return "cancelled",{}
        test=getattr(self.driver,"test_candidate",None)
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.running or self._admin_busy:return "busy",{}
            def scope():
                config,rev=self.cfg.review_snapshot()
                original=next((row for row in config["devices"] if row["id"]==device_id),None)
                if not original or original["role"] not in ("BB","WLC","MM") or original["protocol"]!="ssh":
                    return None
                mode,account,epoch=self._model_account(original,allow_stopped=True)
                registration=self.cfg.account_target_revision(original)
                if (not account or registration is None or epoch is None or original.get("registration_hold")=="account"):
                    return None
                current={**original,"enabled":True}
                candidate={**current,"platform":platform,"device_type":device_type}
                review=dict(owner=owner,config_revision=rev,registration=registration,account_epoch=str(epoch))
                return current,candidate,review,mode,account,config["ssh"]
            cfg_rows=self.cfg.get()["devices"]
            row=next((row for row in cfg_rows if row["id"]==device_id),None)
            if not row:return "stale",{}
            if row["protocol"]!="ssh":return "unsupported_transport",{}
            if action=="status":
                try:choice=resolve_driver(row)
                except ValueError:choice=None
                proof=self.reviewed_command_model(device_id)
                recommended=None
                if proof and proof.key.role==row["role"]:
                    try:
                        proposed=resolve_driver({**row,"platform":proof.key.platform,"device_type":""})
                        recommended={"platform":proposed.platform,"device_type":proposed.device_type}
                    except ValueError:pass
                pending=self.cfg.get().get("portable_pending_devices",{}).get(device_id)
                pending_choice=None
                if pending:
                    try:
                        desired=pending.get("desired",{})
                        desired_choice=resolve_driver({**row,**{k:desired[k] for k in ("platform","device_type") if k in desired}})
                        pending_choice={"platform":desired_choice.platform,"device_type":desired_choice.device_type}
                    except ValueError:pass
                return "status",{"platform":choice.platform if choice else row["platform"],"device_type":row["device_type"],
                    "selected_driver":choice.device_type if choice else None,"recommended":recommended,"pending_choice":pending_choice,
                    "steps":{k:"unknown" for k in ("tcp","ssh","login","initialization","identity")}}
            active=scope()
            if active is None:return "account_review_required",{}
            current,candidate,review,mode,account,ssh=active
            if action=="save":
                try:
                    result=self._driver_review.consume(receipt,current,candidate,with_result=True,**review)
                    if result is None:return "stale",{}
                    approved,identity=result
                    changed=(current["platform"],current["device_type"])!=(approved["platform"],approved["device_type"])
                    reentry=mode=="exception" and changed
                    prior=self.store.device_account_attachment(current,review["registration"]) if reentry else None
                    saved=self.cfg.commit_driver_review(device_id,approved,
                        expected_revision=review["config_revision"],exception_reentry=reentry)
                    if reentry and prior is not None:
                        # Retire only exact old exception, preserving a fail-closed
                        # hold if the credential store cannot confirm cleanup.
                        target={**saved,"enabled":True}
                        reg=self.cfg.account_target_revision(target)
                        detached=self.store.restore_shared_device_account(current,review["registration"],prior)
                        if detached:
                            self._session_exceptions.forget_returned(current,review["registration"])
                            marked=reg and self.store.require_session_device_account(target,reg)
                            if prior.mode=="vault":
                                self.creds.discard_device_vault(prior.binding,prior.reference)
                            if not marked:return "saved",{"device":saved,"account_reentry":"unconfirmed"}
                        else:return "saved",{"device":saved,"account_reentry":"unconfirmed"}
                    self._reviewed_models.pop(device_id,None)
                    if saved["enabled"]:
                        current_mode,_,current_epoch=self._model_account(saved)
                        if current_mode in ("shared","exception"):
                            self._remember_switch_model(saved,identity,current_epoch)
                    return "saved",{"device":saved}
                except (OSError,ConfigError,ValueError):return "storage_failed",{}
            if action!="test" or not callable(test):return "unavailable",{}
            try:token=self._driver_review.begin(current,candidate,**review)
            except ValueError:return "invalid",{}
            self._admin_busy=True
        def gate():
            with self._lock,self.cfg._lock,self.creds._lock:
                fresh=scope()
                return authorized() is True and fresh is not None and fresh[:4]==active[:4]
        try:
            result=test(candidate,account,ssh,authorized=gate)
            if not isinstance(result,DriverTestResult):return "unverified",{}
            steps=dict(result.steps)
            with self._lock,self.cfg._lock,self.creds._lock:
                if not gate():return "stale",{}
                if (result.status=="success" and current.get("detected_model_label")
                        and (result.identity is None or result.identity.model_name != current["detected_model_label"])):
                    self._driver_review.cancel(owner)
                    return "model_mismatch",{"steps":steps}
                if not self._driver_review.complete(token,result,current,candidate,**review):
                    return result.status if result.status!="success" else "unverified",{"steps":steps}
                identity=result.identity
                return "ready",{"receipt":token,"steps":steps,
                    "identity":{"hostname":identity.hostname,"model_name":identity.model_name,
                                "platform":identity.platform,"version":identity.version}}
        finally:
            with self._lock:self._admin_busy=False

    def _account_target(self, run_id, device_id):
        cfg, config_revision = self.cfg.review_snapshot()
        shared, account_revision = self.creds.review_shared()
        devices = [device for device in cfg["devices"] if device["id"] == device_id]
        device = devices[0] if len(devices) == 1 and (run_id is None or shared is not None) else None
        # Explicit local account verification may target a stopped registration;
        # current-run enrollment still requires the original enabled target.
        if run_id is None and device:
            device={**device,"enabled":True}
        versions = dict(run_id=run_id, config_revision=config_revision,
                        account_revision=account_revision)
        return device, versions, cfg["ssh"]

    def current_common_refusal(self, run_id: int, device_id: str):
        """Return a local scope proof, never a permission to initiate login."""
        if (self.demo or type(run_id) is not int or not isinstance(device_id, str)
                or not device_id or len(device_id)>40):
            return None
        with self._lock:
            if self.running or self._admin_busy or self._committed != (self._gen, run_id):
                return None
            review = self._account_refusals.get(device_id)
            if review is None:
                return None
            device, versions, _ = self._account_target(run_id, device_id)
            return review if review.matches(device, **versions) else None

    def resolve_device_account(self, device, *, readonly=True, allow_stopped=False):
        """Resolve against the actual selected registered target, never the cluster primary."""
        if (not isinstance(device,dict)
                or (not device.get("enabled", True) and not (readonly and allow_stopped))
                or (not allow_stopped and (device.get("registration_hold") or device.get("driver_review_required")))):
            return "blocked", None, None
        if allow_stopped:device={**device,"enabled":True}
        marker = getattr(self.store, "device_account_requirement", None)
        with self.cfg._lock:
            registration = self.cfg.account_target_revision(device,require_enabled=not allow_stopped)
            if registration is None:
                return "blocked", None, None
            requirement = marker(device,registration) if callable(marker) else "shared"
            if requirement == "vault_required":
                read_attachment=getattr(self.store,"device_account_attachment",None)
                read_vault=getattr(self.creds,"read_device_vault",None)
                if not readonly:
                    return "blocked",None,None
                attachment=read_attachment(device,registration) if callable(read_attachment) else None
                credential=(read_vault(attachment.binding,attachment.reference)
                            if getattr(attachment,"mode",None)=="vault" and callable(read_vault) else None)
                if credential is not None:
                    # An attachment could be detached while the user vault
                    # was being read; do not return a retired credential.
                    if read_attachment(device,registration)==attachment:
                        return "exception",credential,None
                return "exception_required",None,None
            if requirement == "session_required":
                mode, credential = self._session_exceptions.resolve(device,registration)
                if mode == "exception" and readonly:
                    return mode, credential, None
                # A verified query-only login carries no new administrative permission.
                return ("exception_required" if readonly else "blocked"), None, None
            if requirement != "shared":
                return "blocked", None, None
            read_shared = getattr(self.creds, "review_shared", None)
            if callable(read_shared):
                credential, revision = read_shared()
                return "shared", credential, revision
            return "shared", self.creds.get("shared"), None

    def _session_reentry_review(self, device_id):
        if (self.demo or not isinstance(device_id, str) or not 1 <= len(device_id) <= 40):
            return None
        device, versions, _ = self._account_target(None, device_id)
        target = _target(device)
        registration=self.cfg.account_target_revision(device)
        if target is None or registration is None:
            return None
        attachment=self.store.device_account_attachment(device,registration)
        if attachment.mode not in ("session","vault"):
            return None
        mode,_,epoch=self._session_exceptions.bound_snapshot(device,registration)
        if mode=="blocked":
            return None
        return SessionReentryReview(target, (versions["config_revision"],
                                             versions["account_revision"]),attachment,epoch)

    def device_account_states(self):
        return self.device_account_overview()[0]

    def device_account_overview(self):
        view = self.device_account_readiness()
        return view["account_states"], view["rejected_exceptions"]

    def device_account_readiness(self):
        """Display-only local per-registration account classifications; no secret data."""
        result={}
        rejected=[]
        rejected_shared=[]
        unverified=[]
        with self._lock,self.cfg._lock,self.creds._lock:
            view = {"account_states": result, "rejected_exceptions": rejected,
                    "rejected_shared": rejected_shared, "unverified_exceptions": unverified,
                    "shared_storage": "unknown"}
            if self.demo:
                return view
            shared, revision = self.creds.review_shared()
            view["shared_storage"] = self.creds.shared_storage()
            for row in self.cfg.get()["devices"]:
                target={**row,"enabled":True}
                registration=self.cfg.account_target_revision(target)
                state="needs_account"
                if registration is not None and row.get("registration_hold")!="account":
                    requirement=self.store.device_account_requirement(target,registration)
                    refusal = self._readiness_refusals.get(row["id"])
                    if requirement=="vault_required":
                        attachment=self.store.device_account_attachment(target,registration)
                        if self.creds.read_device_vault(attachment.binding,attachment.reference) is not None:
                            state="exception_pc"
                        else:
                            unverified.append(row["id"])
                    elif requirement=="session_required":
                        state="exception_session" if self._session_exceptions.resolve(target,registration)[0]=="exception" else "needs_account"
                    elif requirement=="shared" and shared is not None:
                        if refusal == (registration, revision):
                            rejected_shared.append(row["id"])
                        else:
                            state = "common"
                    if state.startswith("exception_") and refusal == (registration, None):
                        rejected.append(row["id"])
                result[row["id"]]=state
        return view

    def device_account_actions(self):
        """Local review hints, not receipts or account material."""
        with self._lock:
            if self.demo or self.running or self._admin_busy:
                return []
            cfg, _ = self.cfg.review_snapshot()
            run_id = self._committed[1] if self._committed else None
            actions = []
            marker = getattr(self.store, "device_account_requirement", None)
            if not callable(marker):
                return actions
            for device in cfg["devices"]:
                identifier = device["id"]
                device={**device,"enabled":True}
                registration=self.cfg.account_target_revision(device)
                if registration is None:
                    continue
                requirement = marker(device,registration)
                if device.get("registration_hold")=="account" and requirement=="shared":
                    actions.append({"id":identifier,"action":"restore"})
                elif (requirement in ("session_required","vault_required")
                        and self._session_reentry_review(identifier) is not None):
                    attachment=self.store.device_account_attachment(device,registration)
                    bound=(self._session_exceptions.resolve(device,registration)[0]=="exception"
                           if attachment.mode=="session" else
                           self.creds.read_device_vault(attachment.binding,attachment.reference) is not None)
                    actions.append({"id":identifier,"action":"replace" if bound else "restore"})
                elif (requirement == "shared" and run_id is not None
                        and self.current_common_refusal(run_id, identifier) is not None):
                    actions.append({"id":identifier,"action":"enroll","run_id":run_id})
            return actions

    def common_account_return_targets(self):
        """Local-only IDs; an actionable view does not authorize verification."""
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.demo or self.running or self._admin_busy or self.creds.review_shared()[0] is None:
                return []
            cfg, _ = self.cfg.review_snapshot()
            targets=[]
            for device in cfg["devices"]:
                if device.get("registration_hold")=="account":continue
                device={**device,"enabled":True}
                registration=self.cfg.account_target_revision(device)
                if registration is None or _target(device) is None:
                    continue
                attachment=self.store.device_account_attachment(device,registration)
                if attachment.mode in ("session","vault"):
                    targets.append(device["id"])
            return targets

    def _exception_review(self, run_id, device_id):
        return (self._session_reentry_review(device_id) if run_id is None
                else self.current_common_refusal(run_id, device_id))

    def prepare_exception_account(self, run_id, device_id, *, owner, authorized):
        """Lock one explicit local device-review intent to one short-lived receipt."""
        if (not isinstance(owner, str) or not 1 <= len(owner) <= 256
                or authorized() is not True):
            return None
        with self._lock:
            if self.running or self._admin_busy:
                return None
            if run_id is None:
                device,_,_=self._account_target(None,device_id)
                if device and device.get("registration_hold")=="account":
                    registration=self.cfg.account_target_revision(device)
                    if registration and self.store.device_account_requirement(device,registration)=="shared":
                        if not self.store.require_session_device_account(device,registration):return None
            review = self._exception_review(run_id, device_id)
            if review is None:
                return None
            token = secrets.token_urlsafe(32)
            self._exception_attempt = (owner, token, review, time.monotonic() + 120)
            return token

    def apply_exception_account(self, run_id, device_id, receipt, candidate, *, owner, authorized, storage="session"):
        """Use one receipt; the local HTTP caller must hold its normal mutation gate.

        No existing diagnostics/probe fallback is called here. Only a dedicated
        auth-only driver that guarantees one attempt and transport close may
        be supplied. The outcome never changes a historical observation.
        """
        if storage not in ("session", "pc"):
            return "invalid"
        verify = getattr(self.driver, "verify_account_only", None)
        if not callable(verify):
            return "unverified"
        if (not isinstance(receipt, str) or len(receipt) != 43 or not receipt.isascii()
                or authorized() is not True):
            return "stale"
        with self._lock:
            if self.running or self._admin_busy:
                return "busy"
            intent = self._exception_attempt
            if (intent is None or intent[0] != owner
                    or not secrets.compare_digest(intent[1], receipt)):
                return "stale"
            self._exception_attempt = None
            review = self._exception_review(run_id, device_id)
            if review is None or review != intent[2] or time.monotonic() >= intent[3]:
                return "stale"
            device, _, ssh = self._account_target(run_id, device_id)
            registration=self.cfg.account_target_revision(device,require_enabled=run_id is not None)
            if device is None or registration is None:
                return "stale"
            attachment = self.store.device_account_attachment(device, registration)
            if attachment.mode not in (("session","vault") if run_id is None else ("shared",)):
                return "stale"
            if storage == "pc" and not self.creds.device_vault_available:
                return "storage_unavailable"
            self._admin_busy = True
        try:
            def current():
                with self._lock:
                    current_device, versions, _ = self._account_target(run_id, device_id)
                    if (time.monotonic() >= intent[3]
                            or self.cfg.account_target_revision(current_device,require_enabled=run_id is not None) != registration
                            or (run_id is not None and self._committed != (self._gen, run_id))
                            or (run_id is None and self._session_reentry_review(device_id) != review)):
                        current_device = None
                    return current_device, versions

            def once(target, credential):
                options = {**ssh_for(target, ssh), "retries": 0}
                options["connect_timeout"] = min(options["connect_timeout"], 15)
                return verify(target, credential, options)

            def persist():
                # Revalidate and commit while config/account changes are serialized.
                # Do not save login material. The local Store only retains the
                # fact that this target requires a separately supplied account.
                with self._lock, self.cfg._lock, self.creds._lock:
                    target, versions = current()
                    if authorized() is not True or not review.matches(target, **versions):
                        return "stale"
                    return ("saved" if self.store.replace_device_account_attachment(
                        target,registration,attachment,None) else "storage_failed")

            def persist_pc():
                def target_now():
                    target, versions = current()
                    if (authorized() is not True or not review.matches(target, **versions)
                            or self.store.device_account_attachment(target, registration) != attachment):
                        return None
                    return target

                with self._lock, self.cfg._lock, self.creds._lock:
                    if target_now() is None:
                        return "stale"
                # Windows vault work must not hold a SQLite write transaction
                # or freeze config/owner reads. Never activate an unchecked slot.
                status, reference = self.creds.stage_device_vault(attachment.binding, candidate)
                if status != "saved":
                    return "storage_unavailable" if status == "unavailable" else status
                result = "stale"
                with self._lock, self.cfg._lock, self.creds._lock:
                    target = target_now()
                    if target is not None:
                        if self.store.replace_device_account_attachment(
                                target, registration, attachment, reference):
                            return "saved"
                        result = "storage_failed"
                    observed = self.store.device_account_attachment(device, registration)
                    if observed.mode == "blocked" or observed.reference == reference:
                        # If the registry cannot show detachment, retain the
                        # protected slot instead of possibly deleting a live one.
                        return "cleanup_failed"
                return result if self.creds.discard_device_vault(
                    attachment.binding, reference) else "cleanup_failed"

            result = self._session_exceptions.verify_and_apply(
                review, device, candidate, verify=once, authorized=authorized, current=current,
                persist=persist if storage=="session" else persist_pc, registration=registration,
                keep_session=storage=="session")
            if result == "applied":
                with self._lock,self.cfg._lock:
                    refusal = self._readiness_refusals.pop(device_id, None)
                    previous = self._account_rechecks.pop(device_id, None)
                    if run_id is not None:self._account_refusals.pop(device_id,None)
                    elif device.get("registration_hold")=="account":
                        try:self.cfg.clear_account_hold(device_id,registration)
                        except (ConfigError,OSError):return "storage_failed"
                    if self._committed and ((refusal and refusal[0] == registration)
                                            or (previous and previous.registration == registration)):
                        self._account_rechecks[device_id] = _AccountRecheck(self._committed[1], registration)
                if attachment.mode=="vault" and not self.creds.discard_device_vault(attachment.binding,attachment.reference):
                    return "applied_cleanup_failed"
            return result
        finally:
            with self._lock:
                self._admin_busy = False

    def _common_account_return(self, device_id):
        if self.demo or type(device_id) is not str or not 1 <= len(device_id) <= 40:
            return None
        device, versions, ssh = self._account_target(None,device_id)
        target = _target(device)
        registration = self.cfg.account_target_revision(device)
        if device and device.get("registration_hold")=="account":return None
        shared, account_version = self.creds.review_shared()
        if (target is None or registration is None or shared is None
                or account_version != versions["account_revision"]):
            return None
        attachment = self.store.device_account_attachment(device,registration)
        if attachment.mode not in ("session","vault"):
            return None
        binding = ("common-return", target, registration, versions["config_revision"],
                   account_version, attachment)
        return device,shared,ssh,binding

    def prepare_common_account_return(self, device_id, *, owner, authorized):
        """Bind a short-lived local intent to the exact current exception."""
        if not isinstance(owner,str) or not 1 <= len(owner) <= 256 or authorized() is not True:
            return None
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.running or self._admin_busy:
                return None
            current = self._common_account_return(device_id)
            if current is None or authorized() is not True:
                return None
            receipt=secrets.token_urlsafe(32)
            self._exception_attempt=(owner,receipt,current[3],time.monotonic()+120)
            return receipt

    def apply_common_account_return(self, device_id, receipt, *, owner, authorized):
        verify=getattr(self.driver,"verify_account_only",None)
        if not callable(verify):
            return "unverified"
        if (not isinstance(receipt,str) or len(receipt)!=43 or not receipt.isascii()
                or authorized() is not True):
            return "stale"
        with self._lock,self.cfg._lock,self.creds._lock:
            if self.running or self._admin_busy:
                return "busy"
            intent=self._exception_attempt
            if intent is None or intent[0]!=owner or not secrets.compare_digest(intent[1],receipt):
                return "stale"
            self._exception_attempt=None
            current=self._common_account_return(device_id)
            if current is None or current[3]!=intent[2] or time.monotonic()>=intent[3]:
                return "stale"
            device, credential, ssh, binding=current
            self._admin_busy=True
        try:
            if authorized() is not True:
                return "stale"
            options={**ssh_for(device,ssh),"retries":0}
            options["connect_timeout"]=min(options["connect_timeout"],15)
            reply=verify(device,Credential(credential.username,credential.password,""),options)
            if reply!="success":
                return reply if reply in ("rejected","timeout","trust_required","unverified","cancelled") else "unverified"
            attachment=binding[-1]
            registration=binding[2]
            with self._lock,self.cfg._lock,self.creds._lock:
                current=self._common_account_return(device_id)
                if (authorized() is not True or time.monotonic()>=intent[3]
                        or current is None or current[3]!=binding):
                    return "stale"
                if not self.store.restore_shared_device_account(current[0],registration,attachment):
                    return "storage_failed"
                self._session_exceptions.forget_returned(device,registration)
                self._account_rechecks.pop(device_id, None)
                self._account_refusals.pop(device_id,None)
                self._readiness_refusals.pop(device_id, None)
            if (attachment.mode=="vault"
                    and not self.creds.discard_device_vault(attachment.binding,attachment.reference)):
                # The shared mode is already committed. Never present a
                # cleanup failure as a failed commit or silently reactivate it.
                return "applied_cleanup_failed"
            return "applied"
        finally:
            with self._lock:
                self._admin_busy=False

    def _set_progress(self, gen: int, did: str, message: str) -> None:
        with self._lock:
            if gen == self._gen and self.running and self.progress.get(did) != "응답 없음":
                self.progress[did] = message

    # ------------------------------------------------------------- 점검
    def _begin_run(self, trigger: str, now: float | None = None, *, selections=None,
                   request_id: str | None = None) -> int | None:
        with self._lock:
            if self._stop.is_set() or self.running or self._admin_busy:
                return None
            if trigger == "auto" and self.schedule_paused_reason:
                return None
            # Authorize IDs against the prior exact, live model proof BEFORE
            # incrementing the generation. Never carry fields into another run.
            selections={} if selections is None else selections
            if type(selections) is not dict or len(selections)>2048 or selections and trigger!="manual":
                raise ValueError("이번 수동 점검 선택을 확인하세요.")
            admitted=[]
            for device,items in selections.items():
                if type(device) is not str or type(items) is not list or not items or len(items)>100 or any(type(i) is not str for i in items) or len(set(items))!=len(items):
                    raise ValueError("장비별 일회성 항목을 확인하세요.")
                proof=self.reviewed_command_model(device)
                if proof is None:raise ValueError("현재 확인된 모델이 아닙니다.")
                row=next(d for d in self.cfg.get()["devices"] if d["id"]==device)
                modes=dict(self.cfg.model_execution_modes(proof,account_mark=self._model_approval_mark(row),require_account=True))
                if any(modes.get(i)!="once" or i in (row.get("skip") or []) for i in items):
                    raise ValueError("해당 장비에서 선택할 수 없는 항목입니다.")
                admitted.append((device,proof,tuple(items)))
            self._run_mode_selection=tuple(admitted)
            self._run_device_target=None
            self.running = True
            self.run_started = now or time.time()
            # Keep the wall-clock timestamp for reports, but use monotonic
            # time for deadlines (clock adjustments and historic demo runs).
            self._run_started_mono = time.monotonic()
            self.run_trigger = trigger
            self.progress = {}
            self.last_error = ""
            self._gen += 1
            if request_id is not None:
                self._manual_checks[self._gen] = _ManualCheck(request_id)
                if len(self._manual_checks) > MANUAL_REQUEST_LIMIT:
                    del self._manual_checks[next(iter(self._manual_checks))]
            self._account_refusals.clear()
            self._exception_attempt = None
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

    def start_check(self, trigger: str = "manual", *, selections=None,
                    request_id: str | None = None) -> bool:
        gen = self._begin_run(trigger, selections=selections, request_id=request_id)
        if gen is None:
            return False
        done = threading.Event()
        threading.Thread(target=self._run_safe, args=(trigger, None, gen, done),
                         name="netcheck-run", daemon=True).start()
        # Independent of the periodic scheduler, including when it is disabled.
        self._arm_watchdog(gen, done)
        return True

    def account_recheck_successes(self, fleet_id):
        """Only public run references. The fleet verdict and history remain unchanged."""
        with self._lock:
            if not self._account_rechecks or not self._committed or fleet_id != self._committed[1]:
                return {}
            devices = {d["id"]: d for d in self.cfg.get()["devices"]}
            successes = {}
            for did, entry in list(self._account_rechecks.items()):
                device = devices.get(did)
                if (entry.fleet_id != fleet_id or not device
                        or self.cfg.account_target_revision(device, require_enabled=True) != entry.registration):
                    del self._account_rechecks[did]
                elif entry.result:
                    run_id, started = entry.result
                    successes[did] = {"id": run_id, "started": started}
            return successes

    def start_device_recheck(self, device_id, *, authorized):
        """Separate one-target observation; never replace fleet result or incidents."""
        if self.demo or authorized() is not True:return False
        with self._lock,self.cfg._lock,self.creds._lock:
            row=next((d for d in self.cfg.get()["devices"] if d["id"]==device_id),None)
            if not row or not row["enabled"] or row.get("registration_hold") or row.get("driver_review_required"):
                return False
            mode,account,epoch=self._model_account(row)
            registration=self.cfg.account_target_revision(row,require_enabled=True)
            if mode not in ("shared","exception") or not account or not registration:return False
            gen=self._begin_run("device-recheck")
            if gen is None:return False
            self._run_device_target=(device_id,registration,mode,epoch)
            if device_id in self._account_rechecks:
                self._account_rechecks[device_id].result = None
        done=threading.Event()
        threading.Thread(target=self._run_safe,args=("device-recheck",None,gen,done),
                         name="netcheck-device-recheck",daemon=True).start()
        self._arm_watchdog(gen,done)
        return True

    def run_blocking(self, trigger: str = "manual", now: float | None = None, *, selections=None) -> int | None:
        gen = self._begin_run(trigger, now,selections=selections)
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
                check = self._manual_checks.get(gen)
                if check is not None and check.run_id is None:
                    check.status = "failed"
                if gen == self._gen:
                    self.running = False
                    self._run_started_mono = None
                    self._holders = {}
                    self._run_mode_selection=()
                    self._wake.set()
            if done is not None:
                done.set()

    def abandon_stuck_run(self, force: bool = False, expected_gen: int | None = None, *, shutdown: bool = False) -> bool:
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
            check = self._manual_checks.get(self._gen)
            if check is not None and check.status == "running":
                # Once saving starts, only the SQLite transaction can tell
                # whether an interruption at the commit boundary lost the run.
                check.status = "failed"
            self._gen += 1
            self._run_mode_selection=()
            self.running = False
            self._run_started_mono = None
            holders = list(self._holders.values())
            for holder in holders:holder["cancelled"]=True
            self._holders = {}
            if shutdown:
                self.last_error = ("점검 결과 저장 후 종료했습니다." if committed else "종료 요청으로 점검을 중단했습니다.")
            elif committed:
                self.last_error = f"점검 결과는 저장했으나 보고서·알림 처리가 제한시간을 초과해 중단했습니다({elapsed:.1f}초 경과)."
            else:
                self.last_error = f"이전 점검이 제한시간을 초과해 중단 처리했습니다({elapsed:.1f}초 경과). 장비 응답과 DB 상태를 확인하세요."
            message = self.last_error
            self._wake.set()
        for holder in holders:
            _abort_session(holder)
        log.warning(message)
        return True

    @staticmethod
    def _has_targets(cfg: dict) -> bool:
        return any(d.get("enabled", True) and d.get("host") for d in cfg["devices"])

    def _run(self, trigger: str, now: float | None, gen: int = 0) -> int | None:
        snapshot = getattr(self.cfg,"review_snapshot",None)
        cfg, config_revision = snapshot() if callable(snapshot) else (self.cfg.get(),None)
        # The last target can be excluded between scheduler wake-up and start.
        if trigger == "auto" and not self._has_targets(cfg):
            log.info("자동 점검 대상이 없어 기존 점검 결과를 유지합니다")
            return None
        with self._lock:
            selected_modes={d:(p,items) for d,p,items in self._run_mode_selection} if gen==self._gen else {}
        refusals: dict[str, tuple[str, int | None]] = {}
        started = now or time.time()
        hook = getattr(self.driver, "begin_run", None)
        if hook:
            hook(started)
        ssh = cfg["ssh"]
        devices = [d for d in cfg["devices"] if d["enabled"]]
        recheck=None
        if trigger=="device-recheck":
            with self._lock:recheck=self._run_device_target
            if not recheck:raise _Abandoned()
            devices=[d for d in devices if d["id"]==recheck[0]]
            if len(devices)!=1 or self.cfg.account_target_revision(devices[0],require_enabled=True)!=recheck[1]:
                raise _Abandoned()
            cfg={**cfg,"devices":devices}
        ifnet_registrations={d["id"]:self.cfg.account_target_revision(d,require_enabled=True)
                             for d in devices if d["role"]=="BB" and d.get("platform")=="comware"}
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
            specs = commands_for(d["role"], platform=d.get("platform", ""))
            specs = [x for x in specs if x.id not in set(d.get("skip") or [])]   # 장비별로 빼는 점검(개발망 백본 OSPF 등)
            if d["id"] in primary_ids:
                specs += list(CLUSTER_COMMANDS)
            self._set_progress(gen, d["id"], "접속 중")

            def prog(msg: str, did=d["id"], name=d["name"]) -> None:
                if not holders[did].get("cancelled"):
                    self._set_progress(gen, did, msg[len(name):].strip() if msg.startswith(name) else msg)

            account_mode, credential, account_revision = self.resolve_device_account(d)
            if recheck is not None:
                mode,current,epoch=self._model_account(d)
                if (mode,current,epoch)!=(recheck[2],credential,recheck[3]) or current is None or self.cfg.account_target_revision(d,require_enabled=True)!=recheck[1]:
                    raise _Abandoned()
            if account_mode in ("blocked", "exception_required"):
                message = ("이 장비의 별도 접속 계정을 다시 확인하세요."
                           if account_mode == "exception_required"
                           else "접속 대상 또는 저장된 계정 지정을 확인하세요.")
                self._set_progress(gen, d["id"], "계정 확인 필요")
                return DeviceCollection(device_id=d["id"], connected=False,
                    started=started_at[d["id"]], finished=time.time(), error=message,
                    error_kind=account_mode)
            extra_options={}
            if account_mode=="exception":
                observed_mode, observed_account, account_revision_for_model=self._model_account(d)
                if observed_mode!="exception" or observed_account!=credential:
                    account_revision_for_model=None
            else:
                account_revision_for_model=account_revision
            from .model_command_policy import model_identity_platform
            identity_platform = model_identity_platform(d)
            candidate=getattr(self.cfg,"has_model_command_candidate",None)
            if (account_mode in ("shared","exception") and type(account_revision_for_model) is int
                    and type(config_revision) is int
                    and callable(candidate) and (candidate(d) is True or
                         (d.get("protocol")=="ssh" and identity_platform in ("aos8","comware","aos-s")))):
                extra_options["model_selector"]=lambda session,current_specs:self._collection_model_specs(
                    session,current_specs,d,account_revision_for_model,config_revision,gen,observed_mode=account_mode)
                if (account_mode=="exception" and identity_platform in ("aos8","comware") or identity_platform=="aos-s") and candidate(d) is True:
                    # Read the ordinary first version command, then use only
                    # its authenticated proof before selecting later commands.
                    extra_options["after_version_model_selector"]=lambda session,current_specs:self._collection_model_specs(
                        session,current_specs,d,account_revision_for_model,config_revision,gen,
                        observed_mode=account_mode,after_version=True)
            hint=getattr(self.cfg,"model_mode_hint",lambda _:(None,()))(d)
            if hint[1] and not self.demo:
                extra_options["mode_selector"]=lambda session,current_specs,version_ok:self._collection_execution_modes(
                    session,current_specs,d,account_revision_for_model,config_revision,gen,account_mode,hint,
                    selected_modes.get(d["id"]),version_ok)
            registration = self.cfg.account_target_revision(d)
            dc = collect_device(self.driver, d, specs, credential, ssh, prog,
                                deadline=started_at[d["id"]] + limits[d["id"]], holder=holders[d["id"]],**extra_options)
            if account_mode == "exception" and dc.error_kind == "auth":
                dc.error_kind = "exception_auth"
                dc.error = "이 장비의 별도 계정 인증에 실패했습니다. 공통 계정으로 자동 전환하지 않습니다."
            if (registration is not None and credential is not None and not dc.connected
                    and dc.error_kind in ("auth", "exception_auth")):
                with self._lock:
                    if gen == self._gen:
                        refusals[d["id"]] = (registration, account_revision)
            if not holders[d["id"]].get("cancelled"):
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
                            self._set_progress(gen, d["id"], "실패")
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
                            extra = collect_device(self.driver, w, retry, self.resolve_device_account(w)[1], ssh,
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
        finished = time.time() if now is None else started + 40
        # Never hold the engine lock while waiting on a competing SQLite
        # writer. The watchdog can invalidate this generation during I/O.
        with self._lock:
            if gen != self._gen:
                raise _Abandoned()
            check = self._manual_checks.get(gen)
            if check is not None:
                check.status = "saving"
        with self.store.atomic(deadline=deadline):
            if gen != self._gen:
                raise _Abandoned()
            prev_run = self.store.get_run()
            base=self.store.baselines()
            for d in devices:
                did=d["id"]
                if did not in ifnet_registrations:
                    continue
                registration=ifnet_registrations[did]
                baseline=base.setdefault(did,{})
                baseline.pop("ifnet",None)  # do not reuse an unbound legacy baseline
                if registration is not None:
                    prior=self.store.ifnet_state(d,registration)
                    if prior is not None:baseline["ifnet"]=prior
            evaluation,new_base=evaluate_run(cfg,collections,clusters,base,
                                              self.store.previous_metrics(latest_run=prev_run),now=started,
                                              device_recheck=trigger=="device-recheck")
            if trigger=="device-recheck":
                # Only this result is appended. Do not evaluate absent peers,
                # reset their alarms/baselines or publish a fleet report.
                # Project unresolved targets onto this observation, discarding
                # transitions. Only fleet runs advance the incident history.
                self._check_changes(prev_run, evaluation, started)
                evaluation["summary"]["scope"]="device-recheck"
                run_id = self.store.save_run(started,finished,trigger,evaluation,collections,clusters)
            else:
                for d in devices:
                    did=d["id"]
                    updated=new_base.get(did)
                    if updated is None:continue
                    state=updated.pop("ifnet",None)
                    registration=ifnet_registrations.get(did)
                    if state is not None and registration is not None:
                        self.store.save_ifnet_state(d,registration,state)
                vrrp=self._vrrp_rows(prev_run,evaluation,0,started,finished)
                changes=self._check_changes(prev_run,evaluation,started)
                run_id = self.store.save_run(started, finished, trigger, evaluation, collections, clusters)
                self.store.save_baselines(new_base)
                self.store.add_events([(started, run_id, *change) for change in changes])
                self.store.add_vrrp([{**row, "run_id": run_id} for row in vrrp])
                self.store.prune(cfg["retention_days"])
            if gen != self._gen:
                raise _Abandoned()
        with self._lock:
            # A successful transaction exit proves the run was saved, even
            # if shutdown intervened or the later Excel export fails.
            if recheck is not None:
                did, registration, mode, _ = recheck
                entry = self._account_rechecks.get(did)
                previous = (prev_run or {}).get("devices", {}).get(did)
                measured = evaluation["devices"][did]
                # Update only the local readiness hint. A timeout cannot confirm
                # or clear an authentication refusal, and grants no new approval.
                if gen == self._gen and mode == "exception":
                    if collections[did].error_kind == "exception_auth" and did in refusals:
                        self._readiness_refusals[did] = refusals[did]
                    elif measured["connected"] is True:
                        self._readiness_refusals.pop(did, None)
                if (gen == self._gen and entry and entry.registration == registration
                        and mode == "exception" and previous and prev_run["id"] == entry.fleet_id
                        and run_id > entry.fleet_id and previous.get("connected") is False
                        and _same_monitored_device(previous, measured) and measured["connected"] is True
                        and any(c["key"] == "ssh" and c.get("source") in ("auth", "exception_auth")
                                for c in previous["checks"])):
                    entry.result = (run_id, started)
                return run_id
            if check is not None:
                check.run_id = run_id
                check.status = "completed"
            if gen == self._gen:
                self._committed = (gen, run_id)
                self._account_rechecks.clear()
                self._account_refusals = {}
                # A single device recheck has no evidence about other registrations.
                if trigger != "device-recheck":
                    self._readiness_refusals.clear()
                for did, collection in collections.items():
                    self._readiness_refusals.pop(did, None)
                    if collection.error_kind == "exception_auth" and did in refusals:
                        self._readiness_refusals[did] = refusals[did]
                if not self.demo:
                    for device in devices:
                        refusal = refusals.get(device["id"])
                        if refusal is None or refusal[1] is None:
                            continue
                        review = review_common_refusal(device,evaluation["devices"].get(device["id"]),
                            run_id=run_id,config_revision=config_revision,account_revision=refusal[1],
                            used_shared=True)
                        if review is not None:
                            self._account_refusals[device["id"]] = review
                            self._readiness_refusals[device["id"]] = refusal
            elif self._stop.is_set() and self._gen == gen + 1 and not self.running:
                # Shutdown may arrive between the last generation check and
                # SQLite COMMIT. Only a successful transaction exit proves the
                # DB result survived. Do not restore an abandoned generation's
                # account approvals or run any of its report/notification work.
                self.last_error = "점검 결과 저장 후 종료했습니다."
                log.warning(self.last_error)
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
        rep = cfg["report"]
        run = None
        saved = ""
        if rep.get("excel_auto"):
            try:
                from .excel import save_report

                snapshot = self.store.report_snapshot(run_id)
                if snapshot is None:
                    return
                run, raw = snapshot
                path = save_report(run, cfg.get("site_name", ""), cfg["thresholds"], raw,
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

                if run is None:
                    run = self.store.get_run(run_id)
                if run is None:
                    return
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
        from .parsers import vrrp_group_key, VRRP_ROLES

        rows: list[dict] = []
        prev_devs = (prev or {}).get("devices", {})
        def norm(key: str) -> str:
            return vrrp_group_key(*key.rsplit("/", 1)) if "/" in key else key

        for dev_id, res in cur["devices"].items():
            m = res.get("metrics") or {}
            logs = list(m.get("vrrp_logs") or [])
            used: set[int] = set()

            def matching_log(group, before, after, start, end):
                if start is None or end is None:
                    return None
                candidates = ((x["ts"], i) for i, x in enumerate(logs)
                              if i not in used and norm(x["group"]) == group
                              and x["old"] == before and x["new"] == after
                              and x.get("ts") is not None and start < x["ts"] <= end)
                return max(candidates, default=None)

            previous = prev_devs.get(dev_id) or {}
            if not _same_monitored_device(previous, res):
                previous = {}
            pending = previous.get("unobserved_vrrp") or {}
            # Each group can disappear on a different run. Older snapshots have
            # one timestamp for an outage of the entire table.
            old_n = {norm(k): v for k, v in pending.get("roles", {}).items() if v in VRRP_ROLES}
            prior_windows = {**pending.get("windows", {}), **previous.get("vrrp_windows", {})}
            times = {g: pending.get("times", {}).get(g, pending.get("observed")) for g in old_n}
            for k, v in ((previous.get("metrics") or {}).get("vrrp") or {}).items():
                if v not in VRRP_ROLES:
                    continue
                old_n[norm(k)] = v
                times[norm(k)] = (prev or {}).get("started")
            current = {norm(k): v for k, v in (m.get("vrrp") or {}).items() if v in VRRP_ROLES}
            # A device can change several groups in different observation
            # windows. Preserve each interval for the saved report separately.
            windows = {}
            vrrp_check = next((c for c in res.get("checks", []) if c["key"] == "vrrp"), {})
            for key, baseline in vrrp_check.get("baseline_roles", {}).items():
                group = norm(key)
                role = current.get(group)
                if not role or role == baseline:
                    continue
                prior_window = prior_windows.get(key, {})
                if old_n.get(group) == baseline and times.get(group) is not None:
                    window = dict(old=baseline, new=role, start=times[group], end=ts)
                    if group in pending.get("roles", {}):
                        window["missed"] = (prev or {}).get("started")
                elif prior_window.get("old") == baseline and prior_window.get("new") == role:
                    window = dict(prior_window)
                else:
                    continue
                match = matching_log(group, baseline, role, window["start"],
                                     (finished or ts) if window["end"] == ts else window["end"])
                if match:
                    window["log"] = logs[match[1]]
                windows[key] = window
            if windows:
                res["vrrp_windows"] = windows
            # A missing group and its subsequent role change are distinct events.
            # Use a shared time only when the alert concerns a single transition.
            detail = next((c for c in res.get("checks", []) if c.get("role_changes")), None)
            if detail:
                detail.pop("logs", None)
                if len(detail["role_changes"]) == 1:
                    key, baseline = next(iter(detail["role_changes"].items()))
                    group = norm(key)
                    prior = next((c for c in previous.get("checks", [])
                                  if c.get("role_changes") == detail["role_changes"]), {})
                    if old_n.get(group) == baseline:
                        detail.update(since=ts, last_ok=times[group])
                    elif key in windows:
                        detail.update(since=windows[key]["end"], last_ok=windows[key]["start"])
                        if windows[key].get("log"):
                            detail["logs"] = [windows[key]["log"]]
                    elif prior:
                        detail.update({k: prior[k] for k in ("since", "last_ok", "logs") if k in prior})
                    end = (finished or ts) if detail.get("since") == ts else detail.get("since")
                    match = matching_log(group, baseline, current.get(group), detail.get("last_ok"), end)
                    if match:
                        detail["logs"] = [logs[match[1]]]
            missing = {g: v for g, v in old_n.items() if g not in current}
            if missing and not any(c["key"] == "vrrp" and c.get("not_applicable")
                                   for c in res.get("checks", [])):
                res["unobserved_vrrp"] = {"roles": missing, "times": {g: times[g] for g in missing},
                                          "windows": {k: v for k, v in prior_windows.items() if norm(k) in missing}}
            for g, v in current.items():
                if g not in old_n or old_n[g] == v:
                    continue
                prev_ts = times[g]
                row = {"device_id": dev_id, "device_name": res["name"], "grp": g, "old": old_n[g], "new": v,
                       "detected": ts, "prev_check": prev_ts, "run_id": run_id, "source": "check"}
                # Reused VRIDs on different VLANs and stale logbuffer entries
                # must not cause a fresh observation to be deduplicated away.
                match = matching_log(g, old_n[g], v, prev_ts, finished or ts)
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
                             "prev_check": times.get(norm(x["group"]), (prev or {}).get("started")),
                             "run_id": run_id, "source": "log", "text": x["text"]})
        return rows

    @staticmethod
    def _check_changes(prev: dict | None, cur: dict, ts: float) -> list[tuple]:
        """실제 관측으로만 장애를 닫고, 미수집 동안에는 마지막 이상 판정을 이어갑니다."""
        from .evaluate import check
        from .parsers import interface_event_time, recovery_log
        from .target_history import update_targets

        events = []
        newly_unknown = 0
        prev_devs = (prev or {}).get("devices", {})
        prev_ts = (prev or {}).get("started")
        for dev_id, res in cur["devices"].items():
            previous = prev_devs.get(dev_id, {})
            device_prev = prev
            if not _same_monitored_device(previous, res):
                previous = {}
                device_prev = None
            previous_checks = {c["key"]: c for c in previous.get("checks", [])}
            unresolved = {k: c for k, c in previous_checks.items()
                          if c["level"] in ("warn", "crit", "unknown") and c.get("source") != "credential"
                          and not c.get("unassessed") and not (c.get("partial") and c["level"] == "unknown")}
            # An unknown observation can coexist with an earlier measured alarm.
            unresolved.update(previous.get("unobserved_issues", {}))
            unresolved.update(previous.get("excluded_history", {}))
            current = {c["key"]: c for c in res["checks"]}
            # Connectivity and Connection-Type have different evidence. Only
            # a matching observer/peer reading can settle a type warning. The
            # synthetic OK is local to history, never an extra visible check.
            for checks in (previous_checks, current):
                observed_type = checks.get("cluster", {}).get("observed_type")
                if observed_type:
                    checks[observed_type] = {"level": "ok"}
            legacy = unresolved.get("cluster", {})
            if legacy.get("summary", "").startswith("Connection-Type 변화:"):
                # Older warnings had no reliable observer for the baseline.
                # Retire this comparison without claiming a link recovery.
                del unresolved["cluster"]
                res["checks"].append(check("legacy_cluster_type", "이전 연결 방식", "info",
                                           "이전 비교 기준의 수집 장비를 알 수 없어 복구 미확인",
                                           [legacy["summary"]]))
            handled = update_targets(device_prev, cur, dev_id, previous_checks, current, ts, events)
            # The single wlog command supplies multiple derived evaluation
            # keys. A deliberately excluded command excludes those historical
            # measurements too; do not invent recovery or surface stale alarms.
            wlog=current.get("wlog")
            if wlog and wlog.get("excluded") and wlog.get("not_applicable"):
                from .parsers import ARUBA_LOG_GROUPS
                for derived,*_ in ARUBA_LOG_GROUPS:
                    current.setdefault(derived,wlog)
            logs = (res.get("metrics") or {}).get("log") or []
            for key in dict.fromkeys([*current, *unresolved]):
                if key in handled:
                    continue
                c = current.get(key)
                if c and c.get("not_applicable"):
                    if c.get("excluded") and key in unresolved:
                        # Preserve continuity without treating excluded measurements
                        # as this run's unresolved current issue or as recovery.
                        old=unresolved[key]
                        fields=("level","label","summary","evidence","since","last_ok")
                        res.setdefault("excluded_history",{})[key]={k:old[k] for k in fields if k in old}
                    continue  # 명시적으로 판정 대상에서 빠진 항목은 정상 복귀로 기록하지 않음.
                old = unresolved.get(key)
                if key == "ifnet" and c and res.get("metrics", {}).get("ifnet", {}).get("pending_ports") == 0:
                    # An operator reviewed these logs. That says nothing about
                    # the link's physical recovery, even after a readable poll.
                    continue
                level = c["level"] if c and c.get("source") != "credential" else None
                if key == "uptime" and c:
                    if c.get("identity_changed"):
                        old = None
                        previous_checks.pop(key, None)
                    elif c.get("comparison_skipped") and old and old["level"] in ("warn", "crit"):
                        c["level"] = "unknown"
                        c["summary"] += " · 복구 미확인 · " + c["comparison_skipped"]
                        level = "info"  # Carry the alarm without adding an incident.
                    elif level == "warn" and c.get("interval_start") is not None:
                        # A fresh drop in a new interval is a separate reboot, even at the same severity.
                        old = None
                        c["last_ok"] = c["interval_start"]
                if level == "unknown" and c.get("partial"):
                    # A partial read is visible, but not a new incident or recovery.
                    level = "info"
                    if old and old["level"] in ("warn", "crit") and not c.get("recovery_pending"):
                        c["summary"] += " · 복구 미확인"
                if c and c.get("unassessed"):
                    # Registration alone does not confirm that a link recovered.
                    level = "info"
                    if old and old["level"] in ("warn", "crit"):
                        c["level"] = "unknown"
                        c["summary"] += " · 복구 미확인"
                if key == "ssh" and res["connected"]:
                    level = "ok"  # Successful connections have no separate SSH check.
                if key == "ospf" and level == "info" and c.get("resolved_links"):
                    level = "ok"
                if level == "ok":
                    if old:
                        evidence = old.get("evidence") or []
                        if key != "interface":
                            evidence = evidence + [old["summary"]]
                        rec = recovery_log(key, evidence, logs, start=prev_ts, end=ts) if logs else None
                        events.append((dev_id, "ok", "recovered", f"{res['name']} · {old['label']} 정상 복귀",
                                       rec["ts"] if rec else None, None))
                    continue

                prior = previous_checks.get(key, {})
                old_level = old["level"] if old else None
                if level in ("warn", "crit") and not c.get("role_changes"):
                    # A different set of down ports is not evidence of the
                    # same onset, even if the overall severity is unchanged.
                    same_targets = key != "interface" or (old or {}).get("evidence") == c.get("evidence")
                    if old_level in ("warn", "crit") and same_targets:
                        c["since"] = old.get("since") or prev_ts
                        if old.get("last_ok") is not None:
                            c["last_ok"] = old["last_ok"]
                    else:
                        c["since"] = ts
                        if "last_ok" not in c and prior.get("level") == "ok" and not prior.get("unassessed"):
                            c["last_ok"] = prev_ts

                if key == "interface" and c:
                    for entry in c.get("logs") or []:
                        entry["ts"] = interface_event_time(
                            c.get("evidence") or [], entry, c.get("last_ok"), c.get("since"))

                if old and (level in (None, "info") or (level == "unknown" and old_level in ("warn", "crit"))):
                    if key.startswith("cluster_type:") and not c:
                        pending_check = check(key, old["label"], "unknown",
                                              "같은 수집 장비의 측정값이 없어 복구 미확인", [old["summary"]])
                        res["checks"].append({**pending_check, "partial": True})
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
            bl.pop("port_last", None)
            bl.pop("port_uncertain", None)
            ports = {**(bl.get("port_ack") or {}), **(metrics.get("port_events") or {})}
            previous = bl.get("port_ack") or {}
            bl["port_ack"] = {k: [0] * max(len(v), len(previous.get(k, []))) for k, v in ports.items()}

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

    def _admin_account_snapshot(self, dev):
        """Bind reviews to current authority without exposing any secret."""
        mode, credential, revision = self.resolve_device_account(dev, readonly=False)
        # Never include a name/password or a reusable grant. The marker
        # identifies only this engine's current account/registration epoch.
        registration = self.cfg.account_target_revision(dev, require_enabled=True)
        basis = ("admin-account-v1", dev["id"], registration, mode, revision)
        marker = hmac.digest(self._model_presentation_key, json.dumps(basis).encode(), "sha256").hex()
        return marker, credential

    def _admin_device_scope(self, dev: dict, commands: list[str]) -> dict:
        # Include the actual transport endpoint even if the display name and logical ID stay the same.
        scope = {k: dev.get(k, "") for k in ("id", "name", "site", "host", "role", "platform", "device_type", "credential")}
        protocol = dev.get("protocol", "ssh")
        return {**scope, "protocol": protocol, "port": dev.get("port", 23 if protocol == "telnet" else 22),
                "account_scope": self._admin_account_snapshot(dev)[0], "commands": commands}

    @staticmethod
    def _admin_conflict() -> dict:
        return {"ok": False, "conflict": True,
                "error": "점검 회차 또는 지우기 대상이 변경되었습니다. 최신 점검 결과에서 다시 확인하세요."}

    def _check_admin_review(self, run: dict, run_id: int | None, devices: list[dict],
                            preview: bool, review: dict | None, *, exclusions=None) -> dict | None:
        scope = {"run_id": run["id"], "devices": devices}
        if exclusions:
            scope["exclusions"] = exclusions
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
        if run_id is not None and run_id != run["id"]:
            return self._admin_conflict()
        with self._lock:
            # Old run approvals can never be executed against a new run.
            self._admin_reviews = {token: saved for token, saved in self._admin_reviews.items()
                                   if saved["run_id"] == run["id"]}
            if preview:
                import copy
                token = secrets.token_hex(24)
                grant = {**scope, "approval": token}
                self._admin_reviews[token] = copy.deepcopy(grant)
                return {"ok": True, "review": grant}
            if run_id is not None:
                token = review.get("approval") if isinstance(review, dict) else None
                if not isinstance(token, str):
                    return self._admin_conflict()
                saved = self._admin_reviews.pop(token, None)
                if saved is None or review != saved or saved != {**scope, "approval": token}:
                    return self._admin_conflict()
                # Other tabs may have confirmed the same plan. Individual
                # scopes include key and targets, distinct from bulk plans.
                self._admin_reviews = {key: grant for key, grant in self._admin_reviews.items()
                                       if grant["devices"] != devices}
        return None

    def admin_receipts(self, run_id: int) -> list[dict]:
        read = getattr(self.store, "admin_receipts", None)
        return read(run_id) if read else self._offline_receipts.get(run_id, [])

    @staticmethod
    def _clear_conflict() -> dict:
        return {"ok": False, "conflict": True,
                "error": "이미 처리했거나 결과를 확인 중인 항목입니다. 초기화를 반복하지 말고 다시 점검하세요."}

    def _clear_overlaps(self, run_id, device_id, key, scope):
        return any(item["device"] == device_id and item["key"] == key
                   and (None in scope or item["target"] is None or item["target"] in scope)
                   for item in self.admin_receipts(run_id))

    def _save_clear_outcomes(self, run_id, device_id, key, scope, outcomes):
        items = [item for item in self.admin_receipts(run_id)
                 if (item["device"], item["key"]) != (device_id, key) or item["target"] not in scope]
        items.extend({"device": device_id, "key": key, "target": target, "status": status}
                     for target, status in outcomes.items())
        self._write_receipts(run_id, items)

    def _write_receipts(self, run_id, items):
        save = getattr(self.store, "save_admin_receipts", None)
        if save:
            save(run_id, items)
        else:
            self._offline_receipts = {run_id: items}

    def _claim_clear(self, run_id, device_id, key, scope):
        # This commit must survive a crash or rollback of baseline + event
        # history. Release the SQLite write lock before doing device I/O.
        atomic = getattr(self.store, "atomic", None)
        try:
            with atomic() if atomic else self._lock:
                if self._clear_overlaps(run_id, device_id, key, scope):
                    return self._clear_conflict()
                self._save_clear_outcomes(run_id, device_id, key, scope, dict.fromkeys(scope, "uncertain"))
        except Exception:
            return {"ok": False, "claim_failed": True, "commands": 0,
                    "error": "초기화 요청을 저장하지 못해 장비에 명령을 보내지 않았습니다."}
        return None

    def admin_clear(self, device_id: str, key: str, target: str | None = None, *,
                    run_id: int | None = None, preview: bool = False, review: dict | None = None,
                    report_history_failure: bool = False) -> dict[str, Any]:
        """관리자 확인 목록의 항목을 지웁니다.
        1) 설정 → 관리자 확인 지우기 명령이 있으면 장비에서 실행(예: Comware 'reset counters interface <포트>')
        2) 프로그램 기준(확인 시점의 카운터)을 지금 값으로 저장 → 이후 늘어난 것만 다시 목록에 오름"""
        from .config import ConfigError, check_clear_command, check_clear_template, duplicate_device_ids, ssh_for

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
        if device_id in duplicate_device_ids(cfg["devices"]):
            return {"ok": False, "conflict": True,
                    "error": f"중복 IP 또는 호스트명 · {dev['host']} · 설정에서 중복을 해소한 뒤 초기화하세요."}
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
        receipt_scope = {None} if global_scope else set(targets)
        if self._clear_overlaps(run["id"], device_id, key, receipt_scope):
            return self._clear_conflict()
        check = self._check_admin_review(run, run_id, [device], preview, review)
        if check is not None:
            return check
        ran, errors = [], []
        success_targets: set[str] = set()
        outcomes = {}
        uncertain = False
        if tmpl:
            observed, cred = self._admin_account_snapshot(dev)
            if observed != device["account_scope"]:
                return self._admin_conflict()
            if cred is None:
                return {"ok": False, "error": "접속 계정이 없어 장비에서 지울 수 없습니다."}
            mask = _credential_mask(cred)
            transport = _AdminTransport(dev, cfg["ssh"])
            try:
                session = transport.open(lambda: self.driver.open(dev, cred, ssh_for(dev, cfg["ssh"])))
            except Exception as exc:
                return {"ok": False, "error": mask(f"장비 접속 실패: {exc}")}
            try:
                # A single global command may cover multiple target rows. Track
                # acknowledgement per successful command rather than per batch.
                for index, (cmd, covered_targets) in enumerate(command_targets.items()):
                    if self._admin_account_snapshot(dev)[0] != device["account_scope"]:
                        errors.append("접속 계정이 바뀌었습니다. 다시 확인하세요.")
                        if not index:
                            return self._admin_conflict()
                        break
                    if not index:
                        conflict = self._claim_clear(run["id"], device_id, key, receipt_scope)
                        if conflict:
                            return conflict
                    out, error, uncertain = transport.command(lambda: self._run_clear(session, cmd))
                    if not error or uncertain:
                        affected = [None] if global_scope else covered_targets
                        outcomes.update(dict.fromkeys(affected, "uncertain" if uncertain else "done"))
                    if error:
                        errors.append(f"{cmd}: {error}")
                        if uncertain:
                            break  # do not send a command into a pending confirmation prompt
                        continue
                    ran.append({"command": mask(cmd), "output": mask(out or "")[:400]})
                    success_targets.update(covered_targets)
            finally:
                try:
                    transport.close()
                except Exception as exc:
                    # Keep successful device resets even if socket cleanup fails.
                    errors.append(f"세션 종료 실패: {type(exc).__name__}")
        label = self.ADMIN_KEYS[key]
        how = (f"장비 명령 성공 {len(ran)}개 · 실패 {len(errors)}개"
               if tmpl else "프로그램 기준만 초기화(장비 명령 미설정)")
        scope = "장비 전체" if global_scope else ", ".join(targets[:4]) + (" 외" if len(targets) > 4 else "")
        if uncertain:
            how += " · 응답 미확정"
        result = {"ok": not errors, "targets": targets, "ran": ran, "commands": len(ran), "errors": errors,
                  "device_command": bool(tmpl), "global_scope": global_scope, "uncertain": uncertain,
                  "error": "; ".join(errors)}
        try:
            with self._admin_transaction():
                if not tmpl:
                    if self._clear_overlaps(run["id"], device_id, key, receipt_scope):
                        return self._clear_conflict()
                    outcomes = dict.fromkeys(receipt_scope, "done")
                before = self.store.baselines().get(device_id) or {}
                bl = dict(before)
                if global_scope and ran:
                    self._reset_admin_category(bl, metrics, key)
                elif not tmpl or success_targets:
                    ak = f"{key}_ack"
                    ack = dict(bl.get(ak) or {})
                    if not tmpl:
                        for t in targets:
                            if key == "port":
                                old = ack.get(t, [])
                                row = old + [None] * max(0, len(src[t]) - len(old))
                                for i, value in enumerate(src[t]):
                                    if value is not None:
                                        row[i] = value
                                ack[t] = row
                            else:
                                ack[t] = src[t]
                    elif key == "crc":
                        ack.update({t: 0 for t in success_targets})
                    elif key == "port":
                        ack.update({t: [0] * max(len(src.get(t) or [0]), len(ack.get(t, []))) for t in success_targets})
                    else:
                        for t in success_targets:
                            ack.pop(t, None)
                    bl[ak] = ack
                    if key == "port":
                        for name in ("port_last", "port_uncertain"):
                            if name not in bl:
                                continue
                            updated = dict(bl[name])
                            for port in (success_targets if tmpl else targets):
                                prior = updated.pop(port, [])
                                if tmpl:
                                    continue
                                # Only the measured columns were acknowledged. An
                                # absent counter keeps its last value and gap anchor.
                                row = [v if i >= len(src[port]) or src[port][i] is None
                                       else src[port][i] if name == "port_last" else None
                                       for i, v in enumerate(prior)]
                                if any(v is not None for v in row):
                                    updated[port] = row
                            bl[name] = updated
                if bl != before:
                    self.store.save_baselines({device_id: bl})
                self.store.add_events([(time.time(), run["id"], device_id, "warn" if errors else "ok", "admin",
                                        f"{res['name']} · {label} 관리자 확인: {scope} ({how})")])
                self._save_clear_outcomes(run["id"], device_id, key, receipt_scope, outcomes)
        except Exception:
            if tmpl:
                # If storage is still unavailable the original 'uncertain'
                # reservation remains durable and prevents another dispatch.
                failed = {t: "history_failed" if status == "done" else status for t, status in outcomes.items()}
                try:
                    atomic = getattr(self.store, "atomic", None)
                    with atomic() if atomic else self._lock:
                        self._save_clear_outcomes(run["id"], device_id, key, receipt_scope, failed)
                except Exception:
                    log.error("개별 초기화 결과 기록 실패 · 재점검 필요")
            if not report_history_failure:
                raise
            log.error("개별 초기화 이력 저장 실패 (장비 명령 성공 %d건)", len(ran))
            message = (f"장비 명령 성공 {len(ran)}건. 이력과 기준값을 저장하지 못했습니다. "
                       "초기화를 반복하지 말고 장비를 다시 점검하세요." if tmpl else
                       "앱 비교 기준과 이력을 저장하지 못했습니다. 장비에 명령을 보내지 않았습니다.")
            result.update(ok=False, history_failed=True, error=message)
            return result
        log.info("관리자 확인 %s %s %s (%s)", res["name"], label, scope, how)
        return result

    def admin_clear_all(self, *, run_id: int | None = None, preview: bool = False,
                        review: dict | None = None, report_history_failure: bool = False) -> dict[str, Any]:
        """일괄 작업에서 경고 유무와 상관없이 지난 점검에서 접속된
        모든 컨트롤러(RADIUS 통계·포트 링크 이벤트)와 모든 백본(인터페이스 카운터·CRC)을 장비에서 지움.
        장비마다 동시에, 장비 안에서는 명령을 차례로. 지운 뒤 프로그램 기준도 0부터 다시 셈."""
        from concurrent.futures import ThreadPoolExecutor

        from .config import ConfigError, DEFAULTS, check_clear_template, duplicate_device_ids, ssh_for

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

        # Even one previously cleared interface overlaps a whole-category reset.
        reserved = {(r["device"], r["key"]) for r in self.admin_receipts(run["id"])} if run else set()
        blocked = []
        plan: dict[str, tuple[dict, list[tuple[str, str]]]] = {}
        skipped: list[str] = []
        exclusions = []

        def exclude(device, reason, *, partial=False):
            exclusions.append({"id": device["id"], "name": device["name"], "reason": reason, "partial": partial})

        conflicts = duplicate_device_ids(cfg["devices"])
        for d in cfg["devices"]:
            res = results.get(d["id"])
            if not d.get("enabled", True) or d["role"] not in ("BB", "WLC"):
                continue
            if d["id"] in conflicts:
                exclude(d, f"중복 IP 또는 호스트명 · {d['host']} · 설정에서 중복을 해소하세요.")
                skipped.append(d["name"])
                continue
            if not res or not res.get("connected"):
                exclude(d, "접속 실패" if res else "점검 결과 없음")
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
            excluded = [self.ADMIN_KEYS[k] for k, _ in cmds if (d["id"], k) in reserved]
            if excluded:
                reason = f"{', '.join(excluded)} · 이미 처리했거나 결과 미확인, 재점검 필요"
                blocked.append(f"{d['name']} ({d['id']}) · {reason}")
                cmds = [(k, cmd) for k, cmd in cmds if (d["id"], k) not in reserved]
                exclude(d, reason, partial=bool(cmds))
            if cmds:
                plan[d["id"]] = (d, cmds)
            elif not excluded:
                exclude(d, "초기화 명령 미설정")
                skipped.append(d["name"])
        skipped.extend(blocked)
        if blocked and not plan:
            return {"ok": False, "conflict": True, "error": "일괄 초기화 제외 · " + " / ".join(blocked),
                    "skipped": skipped, "devices": 0, "commands": 0, "cleared": []}
        if not plan:
            if review is not None:
                return self._admin_conflict()
            reasons = " / ".join(f"{row['name']} · {row['reason']}" for row in exclusions)
            return {"ok": False, "error": "초기화할 장비가 없습니다. " + (reasons or "최근 점검 결과와 초기화 명령을 확인하세요."),
                    "devices": 0, "controllers": 0, "backbones": 0, "commands": 0, "cleared": [],
                    "skipped": skipped, "errors": [], "uncertain": False}

        devices = [self._admin_device_scope(dev, [cmd for _, cmd in cmds]) for dev, cmds in plan.values()]
        check = self._check_admin_review(run, run_id, devices, preview, review, exclusions=exclusions)
        if check is not None:
            if skipped:
                check["skipped"] = skipped
                if blocked and check.get("conflict"):
                    check["error"] += " 일괄 초기화 제외 · " + " / ".join(blocked)
            return check

        account_scopes = {device["id"]:device["account_scope"] for device in devices}

        def one(did: str) -> dict[str, Any]:
            dev, cmds = plan[did]
            out = {"device": did, "name": dev["name"], "role": dev["role"], "ran": [], "errors": [], "done": [],
                   "outcomes": {}}
            observed, cred = self._admin_account_snapshot(dev)
            if observed != account_scopes[did]:
                out["errors"].append("접속 계정이 바뀌었습니다. 다시 확인하세요.")
                out["account_changed"] = True
                return out
            if cred is None:
                out["errors"].append("접속 계정 없음")
                return out
            transport = _AdminTransport(dev, cfg["ssh"])
            try:
                session = transport.open(lambda: self.driver.open(dev, cred, ssh_for(dev, cfg["ssh"])))
            except Exception as exc:
                out["errors"].append(f"접속 실패: {type(exc).__name__}")
                return out
            try:
                for key, cmd in cmds:
                    if self._admin_account_snapshot(dev)[0] != account_scopes[did]:
                        out["errors"].append("접속 계정이 바뀌었습니다. 다시 확인하세요.")
                        out["account_changed"] = True
                        break
                    # Reserve one command at a time, durably and outside device I/O.
                    # A timeout must not reserve the remaining, unsent commands.
                    conflict = self._claim_clear(run["id"], did, key, {None})
                    if conflict:
                        if conflict.get("claim_failed"):
                            out["claim_failed"] = True
                            out["errors"].append(conflict["error"])
                            break
                        out["errors"].append(f"{self.ADMIN_KEYS[key]} 제외 · 이미 처리했거나 결과 미확인, 재점검 필요")
                        continue
                    _, error, uncertain = transport.command(lambda: self._run_clear(session, cmd))
                    out["outcomes"][key] = "uncertain" if uncertain else None if error else "done"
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
                    transport.close()
                except Exception as exc:
                    out["errors"].append(f"세션 종료 실패: {type(exc).__name__}")
            return out

        with ThreadPoolExecutor(max_workers=min(16, len(plan))) as ex:
            parts = list(ex.map(one, list(plan)))
        if any(part.get("account_changed") for part in parts) and not any(part["done"] or part.get("uncertain") for part in parts):
            return self._admin_conflict()
        # Device-side changes survive a failed SQLite transaction. Keep the
        # wire outcome separate so the UI can report it without retrying.
        errors = [f"{p['name']}: {'; '.join(p['errors'])}" for p in parts if p["errors"]]
        messages = errors[:4]
        if skipped:
            messages.append(f"전체 또는 일부 명령 제외 {len(exclusions)}대")
        commands = sum(len(p["ran"]) for p in parts)
        result = {
            "ok": not errors and not skipped, "devices": len(parts),
            "uncertain": any(p.get("uncertain") for p in parts),
            "controllers": sum(1 for p in parts if p["role"] == "WLC" and p["done"]),
            "backbones": sum(1 for p in parts if p["role"] == "BB" and p["done"]),
            "commands": commands,
            "cleared": [{"device": p["device"], "keys": list(dict.fromkeys(p["done"]))}
                        for p in parts if p["done"]],
            "skipped": skipped, "exclusions": exclusions, "errors": errors, "error": "; ".join(messages),
        }
        if any(p.get("claim_failed") for p in parts):
            result["claim_failed"] = True
        try:
            self._save_bulk_history(run, parts)
        except Exception:
            # Confirmed successes must remain blocked even if the event transaction
            # rolls back. A second storage failure leaves the original reservation.
            try:
                atomic = getattr(self.store, "atomic", None)
                with atomic() if atomic else self._lock:
                    self._finish_bulk_receipts(run["id"], parts, history_failed=True)
            except Exception:
                log.error("일괄 초기화 결과 저장 실패 · 재점검 필요")
            if not report_history_failure:
                raise
            log.error("일괄 초기화 이력 저장 실패 (장비 명령 성공 %d건)", commands)
            result.update(ok=False, history_failed=True,
                          error=f"장비 명령 성공 {commands}건. 이력과 기준값을 저장하지 못했습니다. "
                                "초기화를 반복하지 말고 장비를 다시 점검하세요.")
        else:
            log.info("일괄 초기화 장비 %d대, 명령 %d개, 실패 %d대, 제외 %d대",
                     len(parts), commands, len(errors), len(skipped))
        return result

    def _finish_bulk_receipts(self, run_id, parts, *, history_failed=False):
        """Finalize just our claims in the caller's transaction, retaining other windows' work."""
        outcomes = {(p["device"], key): status for p in parts for key, status in p["outcomes"].items()}
        if not outcomes:
            return
        items = []
        for item in self.admin_receipts(run_id):
            scope = (item["device"], item["key"])
            if item["target"] is None and scope in outcomes:
                status = outcomes[scope]
                if status is None:  # explicit rejection, no device change
                    continue
                item = dict(item, status="history_failed" if history_failed and status == "done" else status)
            items.append(item)
        self._write_receipts(run_id, items)

    def _save_bulk_history(self, run: dict, parts: list[dict]) -> None:
        """Persist confirmed categories and their history together."""
        with self._admin_transaction():
            bls = self.store.baselines()
            updates: dict[str, dict] = {}
            events = []
            for p in parts:
                did = p["device"]
                if p["done"]:
                    metrics = run["devices"][did].get("metrics") or {}
                    bl = dict(bls.get(did) or {})
                    for key in p["done"]:
                        self._reset_admin_category(bl, metrics, key)
                    updates[did] = bl
                details = ", ".join(p["ran"]) or "성공이 확인된 명령 없음"
                if p["errors"]:
                    details += f" · 오류 {len(p['errors'])}건"
                if p.get("uncertain"):
                    details += " · 응답 미확정"
                events.append((time.time(), run["id"], did, "warn" if p["errors"] else "ok", "admin",
                               f"{p['name']} · 일괄 작업 · 카운터 초기화 · {details}"))
            if updates:
                self.store.save_baselines(updates)
            self.store.add_events(events)
            self._finish_bulk_receipts(run["id"], parts)

    # ------------------------------------------------------------- 직접 확인
    def inspection_revision(self, device: dict, expected: dict) -> str | None:
        """Bind the visible endpoint to its private, enabled registration."""
        fields = ("host", "role", "port", "protocol", "platform", "device_type")
        if (type(expected) is not dict or type(expected.get("port")) is not int
                or expected != {key: device[key] for key in fields}
                or device.get("registration_hold") or device.get("driver_review_required")):
            return None
        return self.cfg.account_target_revision(device, require_enabled=True)

    def console(self, device_id: str, command: str, *, expected: dict | None = None) -> dict[str, Any]:
        reason = check_console_command(command)
        if reason:
            return {"ok": False, "error": reason}
        cfg = self.cfg.get()
        dev = next((d for d in cfg["devices"] if d["id"] == device_id), None)
        if dev is None:
            return {"ok": False, "error": "장비를 찾을 수 없습니다."}
        if expected is not None:
            revision = self.inspection_revision(dev, expected)
            if not revision:
                return {"ok": False, "error": "장비 접속 정보가 변경되었습니다. 장비를 다시 선택하세요."}
        cred = self.resolve_device_account(dev)[1]
        if cred is None:
            return {"ok": False, "error": "이 장비의 접속 계정을 먼저 입력하세요."}
        from .commands import CommandSpec
        mask = _credential_mask(cred)
        t0 = time.time()
        try:
            from .config import ssh_for

            dssh = ssh_for(dev, cfg["ssh"])
            if expected is not None and revision != self.inspection_revision(dev, expected):
                return {"ok": False, "error": "장비 접속 정보가 변경되었습니다. 장비를 다시 선택하세요."}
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
        # The first settings save can precede the worker's first iteration,
        # especially while Windows task ownership is still being verified.
        cfg = self.cfg.get()
        sched = cfg["schedule"]
        if not sched["enabled"] or not self._has_targets(cfg):
            self._sched_sig = (False, int(sched["interval_minutes"]), bool(sched["align_to_clock"]))
        threading.Thread(target=self._scheduler_loop, name="netcheck-scheduler", daemon=True).start()

    def set_schedule_pause(self, reason: str) -> None:
        """Pause only automatic admission. Keep the user's stored schedule intact."""
        with self._lock:
            if self.schedule_paused_reason != reason:
                self.schedule_paused_reason = reason
                self._wake.set()

    def reschedule(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self.abandon_stuck_run(force=True, shutdown=True)
        self._wake.set()

    def stop_if_idle(self) -> bool:
        """Reserve the idle engine for shutdown without interrupting a commit."""
        with self._lock:
            if self.running or self._admin_busy:
                return False
            self._stop.set()
            self._wake.set()
            return True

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
        if self.schedule_paused_reason:
            self.next_run = None
            self._wake.wait(30)
            self._wake.clear()
            return
        if not sched["enabled"] or not self._has_targets(cfg):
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
            # Re-read targets and schedule together on the next loop.
            return
        self._last_auto_start = time.time()
        self.next_run = None
        self.abandon_stuck_run()
        if not self.start_check("auto"):
            log.info("이전 점검이 진행 중이라 이번 자동 점검은 건너뜁니다")
        time.sleep(1)
