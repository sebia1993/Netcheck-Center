/* 무선망 통합 점검 — 화면 스크립트 (외부 라이브러리 없음, 사내망 오프라인 동작) */
(() => {
  "use strict";

  const DESKTOP = window.NC_DESKTOP === true;
  const LOCAL = window.NC_LOCAL;
  const pv = () => (window.pywebview && window.pywebview.api) || null;
  const LV = { ok: "정상", info: "참고", excluded: "점검 제외", unknown: "확인 불가", warn: "주의", crit: "장애" };
  const RANK = { ok: 0, info: 0, excluded: 0, unknown: 1, warn: 2, crit: 3 };
  const ROLE = { BB: "백본", MM: "Mobility Master", WLC: "WLC" };
  const ROLE_HINT = {
    BB: "Comware: CPU·메모리·전원·팬·인터페이스·LACP·OSPF·VRRP",
    MM: "ArubaOS: CPU·메모리·가동시간·관리 컨트롤러 상태",
    WLC: "ArubaOS: CPU·메모리·MM 보고 상태·클러스터 연결·Client 분배",
  };
  const QUICK = {
    BB: ["display interface brief", "display ospf peer", "display vrrp", "display link-aggregation summary", "display cpu-usage", "display memory", "display power", "display fan", "display alarm", "display irf", "display logbuffer reverse"],
    MM: ["show switches", "show cpuload", "show memory", "show version", "show master-redundancy", "show database synchronize", "show log system 50"],
    WLC: ["show lc-cluster group-membership", "show lc-cluster load distribution client", "show cpuload", "show memory", "show version", "show ap active", "show log system 50"],
  };

  const S = {
    st: null, run: null, latestId: null, viewing: null, trends: {}, events: [], tab: "devices",
    drawer: null, dtab: "checks", rawCmd: null, rawCache: {}, trendHours: 24, trendCache: null, recentTrends: null,
    lastNotified: 0, consoleOut: null, settingsDirty: false, vrrp: null, vrrpFilter: "all",
  };

  // ------------------------------------------------------------------ 유틸
  const REMOTE = !!window.NC_REMOTE;   // 휴대폰·다른 PC에서 접속
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const pad = (n) => String(n).padStart(2, "0");
  const hm = (ts) => { const d = new Date(ts * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
  const md = (ts) => { const d = new Date(ts * 1000); return `${d.getMonth() + 1}/${d.getDate()}`; };
  const full = (ts) => { const d = new Date(ts * 1000); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hm(ts)}`; };
  const rel = (sec) => { sec = Math.max(0, Math.round(sec)); if (sec < 60) return `${sec}초`; const m = Math.round(sec / 60); if (m < 60) return `${m}분`; const h = Math.floor(m / 60); return `${h}시간${m % 60 ? ` ${m % 60}분` : ""}`; };
  const fmtUp = (s) => { if (s == null) return "-"; const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return d ? `${d}일 ${h}시간` : h ? `${h}시간 ${m}분` : `${m}분`; };
  const hms = (ts) => `${hm(ts)}:${pad(new Date(ts * 1000).getSeconds())}`;
  const dayHms = (ts) => { const d = new Date(ts * 1000), n = new Date(); return (d.toDateString() === n.toDateString() ? "" : `${md(ts)} `) + hms(ts); };
  // 장애가 '언제' 일어났는지: 장비 로그 시각이 있으면 그것, 없으면 '직전 정상 점검 ~ 처음 발견 점검' 사이
  function whenHtml(occ, lastOk, found, kind, restart = false) {
    if (occ) return `<span class="when log">🕒 ${kind === "recovered" ? "복구" : "발생"} <b>${dayHms(occ)}</b> <small>장비 로그</small></span>`;
    if (kind === "recovered") return "";
    if (lastOk && found && Math.floor(lastOk) < Math.floor(found)) {
      const time = Math.floor(lastOk / 60) === Math.floor(found / 60) ? hms : hm;
      const stamp = md(lastOk) === md(found) ? time : ts => `${md(ts)} ${time(ts)}`;
      return `<span class="when">🕒 ${stamp(lastOk)} ~ ${stamp(found)} ${restart ? "사이 재시작 추정" : "점검 사이 발생"} <small>장비 로그 없음</small></span>`;
    }
    if (found) return `<span class="when">🕒 ${md(found)} ${lastOk ? hms(found) : hm(found)} 점검에서 처음 발견${restart ? " · 재시작 추정" : ""}</span>`;
    return "";
  }
  const num = (v) => (v == null ? "-" : Number(v).toLocaleString("ko-KR"));
  const worst = (arr) => arr.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), "ok");

  async function api(path, body) {
    if (S.closed) throw new Error("프로그램을 종료했습니다.");
    const opt = { headers: { "X-NC-Token": window.NC_TOKEN } };
    if (body !== undefined) { opt.method = "POST"; opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
    if (LOCAL) opt.redirect = "error";
    const r = await fetch(path, opt);
    let data = null;
    try { data = await r.json(); } catch { data = null; }
    if (!r.ok) {
      const error = new Error((data && data.error) || `요청 실패 (${r.status})`);
      error.statusCode = data?.status;
      error.httpStatus = r.status;
      if (path === "/api/admin/clear" && (data?.history_failed || data?.uncertain)) error.clearResult = data;
      if (path === "/api/admin/clear_all" && (data?.history_failed || data?.uncertain || data?.errors?.length))
        error.bulkResult = data;
      if (path === "/api/switch-registration" && error.statusCode === "auth_rejected"
          && /^[a-f0-9]{48}$/.test(data?.retry_receipt||"")) error.switchRetryReceipt=data.retry_receipt;
      if (path === "/api/model-command") error.modelMetric = data?.metric;
      if (path === "/api/driver-review") error.driverSteps=data?.steps;
      throw error;
    }
    if ((path === "/api/config" || path === "/api/portable-config") && S.st && typeof data?.backup_write_failed === "boolean") {
      S.st.backup_write_failed = data.backup_write_failed;
      S.st.backup_protected = data.backup_protected;
      renderBackupStatus();
    }
    if (LOCAL && data?.device_images) await LOCAL.images(data.device_images);
    return data;
  }

  let toastTimer;
  function toast(msg, duration = 3200) {
    if (S.closed) return;
    const t = $("#toast"); t.textContent = msg; t.classList.add("show");
    clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("show"), duration);
  }

  // 기본 사업장: MM·WLC가 있는 사업장(가장 많은 것), 없으면 첫 백본의 사업장
  function mainSiteOf(devs) {
    const ctrl = devs.filter((d) => d.role !== "BB" && d.site).map((d) => d.site);
    if (ctrl.length) return ctrl.sort((a, b) => ctrl.filter((x) => x === b).length - ctrl.filter((x) => x === a).length)[0];
    return (devs.find((d) => d.role === "BB") || {}).site || "";
  }

  const historicalRun = () => !!(S.run && (S.viewing || (S.latestId && S.run.id !== S.latestId)));
  const reportReady = id => !!id && S.run?.id === id && !S.runSelection && !S.runError && !S.failCount;
  const canExport = id => reportReady(id) && !S.manualCheck && !S.loadingCheck;
  const reportState = () => S.failCount ? "offline" : canExport(S.run?.id) ? "ready" : "locked";
  const sameEndpoint = (a, b) => !!a && !!b && ["host", "role", "port", "protocol", "platform"].every(
    key => a[key] == null || b[key] == null || a[key] === b[key]);
  function devicesOrdered(snapshot = historicalRun()) {
    const devices = snapshot ? Object.values(S.run.devices) : (S.st?.config?.devices || []).filter((d) => d.enabled);
    const order = { BB: 0, MM: 1, WLC: 2 };
    return devices.sort((a, b) => order[a.role] - order[b.role]);
  }
  function devResult(id) {
    const r = S.run?.devices?.[id];
    if (!r || historicalRun()) return r;
    return sameEndpoint(r, S.st?.config?.devices?.find((d) => d.id === id)) ? r : null;
  }
  function accountReadiness() {
    const st = S.st;
    const targets = (st?.config.devices || []).filter(d => d.enabled && d.host);
    const current = currentAccounts();
    const missing = [], review = [];
    for (const d of targets) {
      const info = deviceReadiness(d, current);
      if (info.missing) missing.push(d);
      if (info.review) review.push(d);
    }
    // Leave manual retry available when credentials are present but rejected.
    return {active: targets.length, missing, review, needsSetup: !!targets.length && targets.length === missing.length};
  }
  function renderCredBanner() {
    const {active, missing, review} = accountReadiness();
    const b = $("#credBanner");
    b.hidden = !missing.length;
    if (!b.hidden) $("#credBannerText").textContent =
      `준비 ${active - review.length}대 · 계정 필요 ${missing.length}대` +
      (review.length > missing.length ? ` · 추가 확인 ${review.length - missing.length}대` : "") +
      ". 접속 계정을 저장한 뒤 점검하세요.";
  }
  function gotoCredentials() {
    if (S.tab !== "settings") switchTab("settings");
    setTimeout(() => {
      const miss = [...new Set(accountReadiness().missing.map(d => d.credential))];
      const first = $(`.cred[data-profile="${miss[0] || "shared"}"]`);
      miss.forEach((p) => $(`.cred[data-profile="${p}"]`)?.classList.add("need"));
      first?.scrollIntoView({ behavior: "smooth", block: "center" });
      $('input[name="username"]', first)?.focus();
    }, 50);
  }
  $("#credBannerBtn").addEventListener("click", gotoCredentials);

  // One explicitly selected local device. The backend revalidates admission
  // for every attempt; the projection response is not a receipt.
  const accountPath = "/api/device-account";
  const accountDialog = $("#deviceAccountDialog"), accountTarget = $("#deviceAccountTarget");
  const accountUser = $("#deviceAccountUser"), accountPassword = $("#deviceAccountPassword");
  const accountStorage = $("#deviceAccountStorage"), accountStorageNote = $("#deviceAccountStorageNote");
  const accountOpen = $("#deviceAccountOpen"), accountApply = $("#deviceAccountApply");
  const accountCancel = $("#deviceAccountCancel"), accountFeedback = $("#deviceAccountFeedback");
  const accountCommon = $("#deviceAccountCommon"), accountEntry = $("#deviceAccountEntry");
  let accountTargets = [], accountDialogTargets = [], accountStates={}, accountRead = 0, accountReadAt = 0;
  let accountStateKey = "", accountBusy = false, accountOpening = false, accountPcStorage = false;
  let rejectedExceptions = new Set(), rejectedShared = new Set(), unverifiedExceptions = new Set();
  let sharedStorage = "unknown";
  const currentAccounts = () => !S.offlineMessage && accountStateKey === accountRosterKey();
  function clearAccountReadiness() {
    accountTargets = []; accountStates = {}; sharedStorage = "unknown";
    rejectedShared.clear(); rejectedExceptions.clear(); unverifiedExceptions.clear();
  }
  function deviceReadiness(d, current) {
    if (REMOTE || S.st?.engine?.demo) return {label:"점검 대상", storage:"unknown"};
    const state = current ? accountStates[d.id] : null;
    const unverified = current && unverifiedExceptions.has(d.id);
    const rejected = current && (rejectedShared.has(d.id) || rejectedExceptions.has(d.id));
    const exception = unverified || state === "exception_session" || state === "exception_pc";
    const common = state === "common" || (current && rejectedShared.has(d.id));
    const missing = !exception && !S.st?.credentials?.[d.credential];
    const review = !!(missing || rejected || state === "needs_account" || d.registration_hold === "account");
    const storage = state === "exception_session" ? "session" : state === "exception_pc" ? "saved"
      : unverified ? "unknown" : common ? sharedStorage : state === "needs_account" && sharedStorage !== "unknown" ? "missing" : "unknown";
    const kind = exception ? "예외" : common ? "공통 계정" : "";
    const stored = {saved:"PC 저장", session:"이번 실행", unknown:"저장 상태 확인 필요"};
    const label = kind ? [kind, stored[storage], rejected && "인증 실패"].filter(Boolean).join(" · ")
      : review ? "계정 확인 필요" : "계정 상태 미확인";
    return {common, exception, missing, review, storage, label, rejected, ready:!!kind && !review};
  }
  const accountStatusText = {
    rejected: "새 계정이 거부됐습니다. 기존 계정과 설정은 그대로입니다.",
    timeout: "접속 시간이 초과됐습니다. 장비 네트워크를 확인하세요.",
    trust_required: "저장된 SSH 호스트 키로 장비를 확인할 수 없어 중단했습니다.",
    busy: "현재 점검이 끝난 뒤 다시 시도하세요.",
    stale: "점검 결과나 장비 설정이 바뀌었습니다. 창을 닫고 다시 확인하세요.",
    storage_failed: "장비 계정 상태를 저장하지 못했습니다. 기존 계정은 그대로입니다.",
    storage_unavailable: "현재 Windows 사용자 보관함을 사용할 수 없습니다. 이번 실행에만 적용하는 옵션을 선택할 수 있습니다.",
    cleanup_failed: "저장 결과나 임시 보관 항목의 정리를 확인하지 못했습니다. 다시 저장하기 전에 장비 계정 상태를 확인하세요.",
    invalid: "사용자 이름과 비밀번호를 확인하세요.",
  };
  const fleetAdvice = "상단 ‘지금 점검’으로 전체를 다시 점검하세요. 공통 계정 인증이 다시 실패하면 해당 장비에 예외 계정을 지정할 수 있습니다.";
  function needsFleetReview(id) {
    return !REMOTE && !historicalRun() && !S.runSelection && !S.runError && currentAccounts() &&
      rejectedShared.has(id) && !accountTargets.some(row => row.id === id && row.action === "enroll");
  }
  function renderAccountBanner() {
    const banner = $("#deviceAccountBanner");
    const active = !historicalRun() && !S.runSelection && !S.runError && !S.offlineMessage && !S.st?.engine?.demo && !S.st?.engine?.running;
    // The account review can finish after the device drawer has already opened.
    const review = S.drawer && $("#drawerContent [data-goaccount]");
    if (review) review.hidden = !canReviewFailure(review.dataset.goaccount);
    const advice = S.drawer && $("#drawerContent [data-auth-advice]");
    if (advice) advice.textContent = drawerDevice() && needsFleetReview(S.drawer) ? fleetAdvice : failureAdvice.auth[1];
    const pending = active ? (S.st?.config?.devices || []).filter(d => d.enabled && d.host && needsFleetReview(d.id)).length : 0;
    const remoteNeedsHelp = REMOTE && active && Object.values(S.run?.devices || {}).some(d =>
      d.connected === false && d.checks?.some(c => c.key === "ssh" && ["auth", "exception_auth"].includes(c.source)));
    banner.hidden = !active || (REMOTE ? !remoteNeedsHelp : !accountTargets.length && !pending);
    accountOpen.hidden = REMOTE || !accountTargets.length;
    if (banner.hidden) return;
    const infoOnly = !REMOTE && !pending && currentAccounts() && accountTargets.every(({id, action}) =>
      action === "replace" && ["exception_pc", "exception_session"].includes(accountStates[id]) &&
      !rejectedExceptions.has(id) && !unverifiedExceptions.has(id) && !rejectedShared.has(id));
    banner.dataset.mode = infoOnly ? "info" : "review";
    $("#deviceAccountHeading").textContent = pending ? `공통 계정 인증 실패 ${pending}대`
      : infoOnly ? "장비별 계정 사용 중" : "장비별 계정 확인";
    const restoreOnly = accountTargets.every(row => row.action === "restore");
    accountOpen.textContent = restoreOnly ? "재입력할 장비 보기"
      : accountTargets.every(row => row.action === "enroll") ? "인증 실패 장비 계정 확인" : "장비 계정 관리";
    $("#deviceAccountMessage").textContent = REMOTE
      ? "인증이 거부된 장비는 점검 PC에서 계정을 확인하세요."
      : pending ? fleetAdvice
      : infoOnly ? `장비 ${accountTargets.length}대에 공통 계정과 다른 계정을 사용합니다.`
      : `장비 ${accountTargets.length}대의 계정을 확인할 수 있습니다. 새 예외 계정은 인증 거부 장비에만 지정합니다.`;
  }
  const accountRosterKey = () => JSON.stringify([S.latestId,S.st?.latest_history?.id,(S.st?.config?.devices || []).map(d =>
    [d.id,d.host,d.port,d.role,d.protocol,d.platform,d.credential,d.enabled,d.registration_hold,d.driver_review_required])]);
  async function refreshAccountReview(force = false) {
    if (REMOTE || S.st?.engine?.demo || S.st?.engine?.running || S.offlineMessage) {
      accountRead += 1; accountReadAt = 0; accountTargets = []; accountPcStorage = false; renderAccountBanner(); return;
    }
    const key = accountRosterKey();
    if (!force && key === accountStateKey && Date.now() - accountReadAt < 15000) return;
    if (key !== accountStateKey) clearAccountReadiness();
    accountStateKey = key; accountReadAt = Date.now();
    const request = ++accountRead;
    try {
      const status = await api(accountPath, {action:"status", readiness:true});
      if (request !== accountRead || key !== accountRosterKey()) return;
      accountPcStorage = status?.pc_storage === true;
      accountStates=status?.account_states||{};
      rejectedExceptions = new Set(status?.rejected_exceptions || []);
      rejectedShared = new Set(status?.rejected_shared || []);
      unverifiedExceptions = new Set(status?.unverified_exceptions || []);
      sharedStorage = status?.shared_storage || "unknown";
      const known = new Map((S.st?.config?.devices || []).map(d => [d.id,d]));
      accountTargets = Array.isArray(status?.targets) ? status.targets.filter(row =>
        known.has(row?.id) &&
        (["restore","replace"].includes(row.action) || row.action === "enroll" && known.get(row.id)?.enabled === true && row.run_id === S.latestId)) : [];
      for (const id of Array.isArray(status?.common_targets) ? status.common_targets : []) {
        if(!known.has(id))continue;
        const existing=accountTargets.find(row=>row.id===id);
        if(existing)existing.common=true;
        else accountTargets.push({id,action:"common",common:true});
      }
    } catch {
      if (request !== accountRead) return;
      accountPcStorage = false; clearAccountReadiness();
    }
    renderAccountBanner();renderDeviceAccountStates();
    renderBar();
    if (!S.run && S.tab) renderVerdict();
  }
  function displayAccountStorage() {
    accountStorage.options[1].disabled = !accountPcStorage;
    accountStorageNote.textContent = !accountPcStorage
      ? "Windows 사용자 보관함을 사용할 수 없어 이번 실행에만 적용할 수 있습니다."
      : accountStorage.value === "pc"
        ? "접속 확인에 성공하면 이 PC의 현재 Windows 사용자 보관함에 저장합니다."
        : "프로그램이 종료되면 다시 입력해야 합니다.";
  }
  function displayAccountTarget() {
    const row = accountDialogTargets[accountTarget.selectedIndex];
    const cfg = row?.config;
    $("#deviceAccountEndpoint").textContent = cfg ? `${cfg.host}:${cfg.port} · ${cfg.protocol.toUpperCase()}` : "";
    accountEntry.hidden = accountApply.hidden = row?.action==="common";
    accountCommon.hidden = row?.common!==true;
    accountCommon.disabled = accountBusy || !cfg || !row?.common;
    accountApply.disabled = accountBusy || !cfg || row?.action==="common" || !accountUser.value.trim() || !accountPassword.value;
  }
  async function openAccountReview(targetId=null) {
    if (REMOTE || historicalRun() || accountDialog.open || accountOpening) return;
    accountOpening = true;
    try {
      await refreshAccountReview(true);
      if (historicalRun() || S.st?.engine?.running || accountDialog.open) return;
      const known = new Map((S.st?.config?.devices || []).map(d => [d.id,d]));
      accountDialogTargets = accountTargets.filter(row => known.has(row.id)&&(!targetId||row.id===targetId))
        .map(row => ({...row,config:known.get(row.id)}));
      if (!accountDialogTargets.length) return;
      accountTarget.replaceChildren(...accountDialogTargets.map(row => {
        const option = document.createElement("option");
        option.textContent = row.config.name || row.config.host;
        return option;
      }));
      $("#deviceAccountSelection").hidden = accountDialogTargets.length === 1;
      accountFeedback.textContent = "";
      accountStorage.value = "session"; displayAccountStorage();
      accountDialog.showModal();
      displayAccountTarget();
      (accountDialogTargets.length === 1
        ? ["common","replace"].includes(accountDialogTargets[0].action) && accountDialogTargets[0].common ? accountCommon : accountUser
        : accountTarget).focus();
    } finally {
      accountOpening = false;
    }
  }
  accountOpen.addEventListener("click",()=>openAccountReview());
  accountTarget.addEventListener("change",() => {
    accountUser.value = accountPassword.value = "";
    accountFeedback.textContent = "";
    displayAccountTarget();
  });
  accountStorage.addEventListener("change",displayAccountStorage);
  accountUser.addEventListener("input",displayAccountTarget);
  accountPassword.addEventListener("input",displayAccountTarget);
  accountDialog.addEventListener("cancel", e => {if (accountBusy) e.preventDefault();});
  accountCancel.addEventListener("click", () => {if (!accountBusy) accountDialog.close();});
  accountDialog.addEventListener("close",() => {
    accountUser.value = accountPassword.value = "";
    accountTarget.replaceChildren(); accountDialogTargets = []; accountFeedback.textContent = "";
    (accountOpen.closest("[hidden]") ? $("#runBtn") : accountOpen).focus();
  });
  accountCommon.addEventListener("click", async () => {
    const row=accountDialogTargets[accountTarget.selectedIndex];
    if(REMOTE || historicalRun() || accountBusy || !row?.common || !accountDialog.open) return;
    if(!window.confirm("선택한 장비 한 대에서만 공통 계정을 확인할까요? 접속에 성공할 때만 기존 개별 계정을 해제합니다."))return;
    accountBusy=true;
    accountCancel.disabled=accountTarget.disabled=accountUser.disabled=accountPassword.disabled=accountStorage.disabled=true;
    accountPassword.value="";
    displayAccountTarget();
    accountFeedback.textContent="선택한 장비 한 대의 공통 계정을 확인 중입니다.";
    try {
      const prepared=await api(accountPath,{action:"prepare_common",device_id:row.id});
      if(prepared?.status!=="ready" || !accountDialog.open)throw new Error("prepare failed");
      const result=await api(accountPath,{action:"apply_common",device_id:row.id,receipt:prepared.receipt});
      if(!["applied","applied_cleanup_failed"].includes(result?.status))throw new Error("application unconfirmed");
      accountDialog.close();
      toast(result.status==="applied_cleanup_failed"
        ? "공통 계정으로 복귀했습니다. 이전 PC 저장 항목의 정리는 확인하지 못했습니다."
        : "이 장비만 공통 계정으로 복귀했습니다. 지난 점검 결과는 그대로입니다.");
      void refreshAccountReview(true);
    } catch(error) {
      accountFeedback.textContent=error.statusCode==="rejected"
        ? "공통 계정이 거부됐습니다. 기존 개별 계정은 그대로입니다."
        : accountStatusText[error.statusCode] || "공통 계정 복귀를 확인할 수 없습니다. 기존 점검은 바뀌지 않습니다.";
    } finally {
      accountBusy=false;
      accountCancel.disabled=accountTarget.disabled=accountUser.disabled=accountPassword.disabled=accountStorage.disabled=false;
      displayAccountTarget();
      if(accountDialog.open)accountCommon.focus();
    }
  });
  $("#deviceAccountForm").addEventListener("submit",async e => {
    e.preventDefault();
    const row = accountDialogTargets[accountTarget.selectedIndex];
    if (REMOTE || historicalRun() || accountBusy || accountApply.disabled || !row) return;
    const storage = accountStorage.value;
    if (storage !== "session" && (storage !== "pc" || !accountPcStorage)) return;
    accountBusy = true; accountCancel.disabled = accountTarget.disabled = accountUser.disabled = accountPassword.disabled = accountStorage.disabled = true;
    const username = accountUser.value.trim(), password = accountPassword.value;
    accountPassword.value = "";
    displayAccountTarget();
    accountFeedback.textContent = "선택한 장비의 로그인만 확인 중입니다.";
    const restore = ["restore","replace"].includes(row.action);
    const scope = restore ? {device_id:row.id} : {device_id:row.id,run_id:row.run_id};
    try {
      const prepared = await api(accountPath,{...scope,action:restore ? "prepare_restore" : "prepare"});
      if (prepared?.status !== "ready" || !accountDialog.open) throw new Error("prepare failed");
      const applied = await api(accountPath,{...scope,action:restore ? "apply_restore" : "apply",
                                   receipt:prepared.receipt,username,password,storage});
      if (!["applied","applied_cleanup_failed"].includes(applied?.status)) throw new Error("application unconfirmed");
      accountDialog.close();
      const configured=S.st.config.devices.find(d=>d.id===row.id);
      const saved = storage === "pc" ? "이 장비의 계정을 이 PC에 저장했습니다." : "이 장비의 계정을 이번 실행에만 적용했습니다.";
      let outcome = "지난 점검 결과는 그대로입니다.";
      if (configured?.enabled && window.confirm("이 장비만 다시 점검할까요? 기존 전체 점검 결과는 유지됩니다.")) {
        const uncertain = "재점검 시작 여부를 확인하지 못했습니다. 점검 이력을 확인하세요.";
        try {
          const result = await api(accountPath, {action:"recheck", device_id:row.id});
          outcome = result?.status === "started" ? "선택 장비 재점검을 시작했습니다. 결과는 점검 이력에서 확인하세요." : uncertain;
        } catch (error) {
          outcome = error.httpStatus >= 400 && error.httpStatus < 500
            ? "단독 재점검을 시작하지 못했습니다. 지난 점검 결과는 그대로입니다." : uncertain;
        }
        schedulePoll();
      }
      toast([saved, outcome, applied.status === "applied_cleanup_failed" && "이전 PC 보관 항목 정리는 확인하지 못했습니다."].filter(Boolean).join(" "), 6500);
      void refreshAccountReview(true);
    } catch (error) {
      accountFeedback.textContent = accountStatusText[error.statusCode]
        || "계정 적용을 확인할 수 없습니다. 기존 점검을 자동으로 다시 실행하지 않습니다.";
    } finally {
      accountBusy = false;
      accountCancel.disabled = accountTarget.disabled = accountUser.disabled = accountPassword.disabled = accountStorage.disabled = false;
      displayAccountTarget();
      if (accountDialog.open) accountPassword.focus();
    }
  });

  // ------------------------------------------------------------------ 테마
  function applyTheme(t) {
    if (t) document.documentElement.setAttribute("data-theme", t); else document.documentElement.removeAttribute("data-theme");
  }
  try { applyTheme(LOCAL ? LOCAL.theme : localStorage.getItem("nc-theme")); } catch { /* 저장소 없음 */ }
  $("#themeBtn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next = cur === "dark" ? "light" : "dark";
    applyTheme(next);
    if (LOCAL) {
      api("/api/theme", {theme: next}).catch(() => toast("화면 밝기는 이번 실행에만 적용됩니다."));
      return;
    }
    try { localStorage.setItem("nc-theme", next); } catch { /* 무시 */ }
  });

  // ------------------------------------------------------------------ 데이터 갱신
  async function refreshState() {
    if (S.closed) return;
    const oldRechecks = S.st?.account_rechecks;
    const request = S.stateRequest = (S.stateRequest || 0) + 1;
    try {
      const id = S.manualCheck?.requestId;
      const state = await api(id ? `/api/state?request_id=${encodeURIComponent(id)}` : "/api/state");
      if (request !== S.stateRequest) return;
      const firstState = !S.st;
      S.st = state;
      if (S.drawer) refreshDrawerTarget();
      // Settings may already be open before the first state arrives. Populate
      // it once; later polling must not replace any unsaved form inputs.
      if (firstState && S.tab === "settings") renderSettings();
      S.lastStateAt = Date.now() / 1000;
      S.clockOffset = S.st.engine.now - Date.now() / 1000;
      if (S.st.config_restored && !S.restoredShown) { S.restoredShown = true; setTimeout(() => toast(`PC에 저장된 설정(장비 ${S.st.config.devices.length}대 IP 등)을 그대로 불러왔습니다.`), 600); }
    } catch (e) {
      if (request !== S.stateRequest) return;
      // 창을 최소화했다 열면 첫 요청이 실패할 수 있어 바로 다시 시도. 계속 실패할 때만 끊김 안내
      S.failCount = (S.failCount || 0) + 1;
      S.offlineMessage = S.failCount >= 4 ? (REMOTE ? "점검 PC와 연결이 끊겼습니다" : "프로그램과 연결이 끊겼습니다. 실행 상태를 확인하세요.") : "다시 연결하는 중…";
      $("#schedText").textContent = S.offlineMessage;
      renderBar();
      renderAccountBanner();
      if (S.failCount === 1 && (S.tab === "admin" || (S.tab === "history" && S.historyVrrp && S.vrrp))) renderTab();
      clearTimeout(S.retryTimer);
      S.retryTimer = setTimeout(() => refreshState().then(schedulePoll), Math.min(1000 * S.failCount, 5000));
      return;
    }
    clearTimeout(S.retryTimer);
    const reconnected = !!S.failCount;
    S.failCount = 0;
    S.offlineMessage = "";
    const newest = S.st.latest_run_id;
    const changed = newest && newest !== S.latestId;
    const historyId = S.st.latest_history?.id;
    const historyChanged = historyId && historyId !== S.historyId;
    const eventsChanged = S.st.latest_event_id != null && S.st.latest_event_id !== S.eventId;
    const busy = S.st.engine.running || S.st.engine.admin_busy;
    if (busy) S.vrrpNeedsRefresh = true;
    if (S.tab === "history" && S.historyVrrp) updateVrrpActions();
    if (historyChanged && S.archive) {
      // Invalidate results (and any in-flight response), not the user's draft.
      const {day, run, draft} = S.archive;
      S.archive = {day, run, draft, stale:true, runs:[]};
    }
    if (changed) {
      const first = S.latestId === null;
      S.latestId = newest;
      if (!first) S.pendingNotify = newest;
    }
    const priorFailures = {...S.auxFailed};
    const auxUpdated = await Promise.all([
      changed || historyChanged || S.auxFailed?.trends ? loadTrends() : null,
      changed || historyChanged || eventsChanged || S.auxFailed?.events ? loadEvents() : null,
      changed || reconnected || S.auxFailed?.vrrp || (S.vrrpNeedsRefresh && !busy) ||
        S.st.vrrp_unacked !== S.vrrp?.unacked ? loadVrrp() : null,
    ]);
    if (request !== S.stateRequest) return;
    S.historyId = historyId;
    if (auxUpdated[1]) S.eventId = S.st.latest_event_id;
    if (!busy && auxUpdated[2]) S.vrrpNeedsRefresh = false;
    if (JSON.stringify(oldRechecks) !== JSON.stringify(S.st.account_rechecks)) auxUpdated.push(true);
    if (["trends", "events", "vrrp"].some(key => !priorFailures[key] && S.auxFailed?.[key])) auxUpdated.push(true);
    if (S.historyExpiry && S.historyExpiry < S.st.engine.now && S.tab === "history" && !S.historyVrrp)
      renderHistory();
    // 최신 ID를 봤더라도 결과 요청이 실패했다면 다음 폴링에서 같은 회차를 다시 읽음.
    if (S.manualCheck) {
      const pending = S.manualCheck;
      const result = S.st.requested_check;
      if (pending.requestId && result?.request_id === pending.requestId && result.status !== "running") {
        S.manualCheck = null;
        if (result.status === "completed" && Number.isInteger(result.run_id) && result.run_id > 0) {
          S.completedCheck = result.run_id;
          if (!pending.stay) await showCompletedCheck();
          else renderAll();
        } else {
          S.checkError = result.status === "failed" ? "수동 점검 결과를 저장하지 못했습니다."
            : "수동 점검 요청을 찾을 수 없습니다. 이력에서 회차를 확인하세요.";
          renderAll();
        }
      } else if (reconnected || auxUpdated.some(Boolean)) renderAll();
    } else if (newest && !S.loadingCheck && !S.runSelection?.pending && !S.runSelection?.history &&
               (!S.viewing || S.runSelection) && (S.runSelection || S.run?.id !== newest)) await loadRun(null, false);
    else if (reconnected || auxUpdated.some(Boolean) || (!S.run && !newest)) renderAll();
    if (request !== S.stateRequest) return;
    if (S.pendingNotify === newest && (S.viewing || S.run?.id === newest)) {
      S.pendingNotify = null;
      notifyNewRun();
    }
    renderBar();
    if(S.tab==="admin"&&!S.viewing)renderAdmin();
    renderAdminTab();
    void refreshAccountReview();
    if (S.st.engine.running) renderTopo();
  }

  async function showCompletedCheck() {
    const target = S.completedCheck;
    if (!target || S.loadingCheck) return;
    S.loadingCheck = target;
    renderBar();
    try {
      if (!await loadRun(target, false) || S.run?.id !== target) return;
      S.completedCheck = null;
      closeDrawer();
      switchTab("devices");
    } finally {
      S.loadingCheck = null;
      renderBar();
    }
  }

  async function loadRun(id, explicit = true) {
    if (explicit && S.manualCheck) S.manualCheck.stay = true;
    const request = S.runRequest = (S.runRequest || 0) + 1;
    const target = id || S.latestId;
    const historical = !!(id && id !== S.latestId);
    // Only change the displayed run after the requested record has been read.
    if (explicit || target !== S.runSelection?.target) S.runError = "";
    S.runSelection = {target, history:historical, pending:true};
    if (S.st) {
      renderBar();
      if (S.tab === "history") S.historyVrrp ? renderVrrp() : renderHistory();
      if (S.tab === "admin") renderAdmin();
    }
    try {
      const run = await api(`/api/run?overview=1${target ? `&id=${target}` : ""}`);
      if (request !== S.runRequest) return false;
      if (target && run?.id !== target) throw new Error("점검 결과를 찾을 수 없습니다.");
      // A background refresh stays in the same fleet view. Manual completion
      // supplies a target ID and explicit navigation still resets the filters.
      const refreshingFleet = !explicit && id == null && !S.viewing &&
        S.run?.trigger !== "device-recheck" && run?.trigger !== "device-recheck";
      if (S.run?.id !== run?.id && !refreshingFleet) {
        S.deviceFilter = null;
        S.previousDeviceSearch = "";
        $("#deviceSearch").value = "";
      }
      S.run = run;
      if (run?.trigger === "device-recheck" && run.id === S.st?.latest_history?.id) S.seenRecheck = run.id;
      if (run?.devices) loadRecent(run);
      S.viewing = id && id !== S.latestId ? id : null;
      S.runSelection = null;
      S.runError = "";
      S.rawCache = {};
      renderAll();
      return true;
    } catch {
      if (request !== S.runRequest) return false;
      S.runSelection.pending = false;
      S.runError = historical ? `선택한 점검 결과를 불러오지 못했습니다. 요청 회차 #${target}.`
        : `최신 점검 결과를 불러오지 못했습니다. 전체 #${target} 장비별 상세 조회 실패.`;
      renderAll();
      return false;
    }
  }
  async function loadAux(key, path, fallback) {
    S.auxRequests ||= {};
    S.auxFailed ||= {};
    const request = S.auxRequests[key] = (S.auxRequests[key] || 0) + 1;
    try {
      const value = await api(path);
      if (request !== S.auxRequests[key]) return false;
      S[key] = value;
      S.auxFailed[key] = false;
      return true;
    } catch {
      if (request !== S.auxRequests[key]) return false;
      S[key] ||= fallback;
      S.auxFailed[key] = true;
      return false;
    }
  }
  async function loadTrends() { return loadAux("trends", "/api/trends?hours=48", {}); }
  async function loadEvents() { return loadAux("events", "/api/events?limit=80", []); }

  function notifyNewRun() {
    const fresh = S.events.filter((e) => e.run_id === S.latestId && e.kind === "new" && (e.level === "crit" || e.level === "warn"));
    if (!fresh.length) { if (S.st.engine.run_trigger === "manual") toast("점검을 마쳤습니다."); return; }
    toast(`새 이상 ${fresh.length}건: ${fresh[0].text}`);
    // 화면 오른쪽 아래 Windows 알림은 프로그램(점검 엔진)이 직접 띄웁니다.
  }

  let pollTimer, heartbeatTimer;
  function schedulePoll() {
    clearTimeout(pollTimer);
    if (S.closed) return;
    const fast = S.st?.engine?.running || S.manualCheck;
    pollTimer = setTimeout(async () => { await refreshState(); schedulePoll(); }, fast ? 1500 : 10000);
  }

  const every = (m) => (m < 60 ? `${m}분마다` : m % 60 ? `${Math.floor(m / 60)}시간 ${m % 60}분마다` : `${m / 60}시간마다`);

  // 장비와 예약은 자동 저장하고, 일반 설정과 공통 계정은 각각 명시적으로 저장한다.
  let devSaveTimer = null, deviceSaving = false, settingsBase = null, deviceEdit = 0, rowRenderSeq = 0;
  const settingsCopy = value => JSON.parse(JSON.stringify(value));
  function settingsPatch(cfg, sections, base=settingsBase || S.st.config) {
    const before = {}, after = {};
    for (const key of sections) {
      before[key] = settingsCopy(base[key]);
      after[key] = settingsCopy(cfg[key]);
    }
    return api("/api/config", {action:"settings_patch",before,after});
  }
  function acknowledgeDeviceRows(submitted, sent, config, savedIds) {
    const present = [];
    const fields=["enabled","name","host","role","port","protocol","cluster","cluster_primary","model_label"];
    for (const [i,original] of submitted.entries()) {
      // An ordinary tab change may redraw the same draft while the HTTP
      // result is pending. Use its ephemeral row key, not DOM object identity.
      const tr=original.isConnected?original:devTrs().find(row=>row.dataset.rowKey===original.dataset.rowKey);
      if (!tr) continue;
      const row = sent[i];
      const saved = config.devices.find(d=>d.id===savedIds[i]);
      if (!saved) {
        // A different window removed this unchanged row. It is not a new
        // draft and cannot be silently registered again.
        if (row.id && !config.devices.some(d=>d.id===row.id)) {
          const edited=fields.some(field=>{
            const el=$(`[data-f=${field}]`,tr);if(!el)return false;
            return el.type==="checkbox"?el.checked!==!!row[field]:el.value.trim()!==String(row[field]??"");
          });
          if(edited){
            const original=settingsBase.devices.find(d=>d.id===row.id);
            if(original)present.push(original);
          }else tr.remove();
        }
        continue;
      }
      for (const field of fields) {
        const el = $(`[data-f=${field}]`,tr);
        if (!el) continue;
        const checkbox = el.type==="checkbox";
        const actual = checkbox ? el.checked : el.value.trim();
        const prior = checkbox ? !!row[field] : String(row[field]??"");
        if (actual!==prior) continue;  // newer local edit, keep it
        if (checkbox) el.checked=!!saved[field]; else el.value=String(saved[field]??"");
      }
      if(tr.dataset.deviceType===(row.device_type||""))tr.dataset.deviceType=saved.device_type||"";
      const name=$("[data-f=name]",tr);
      if(row.restore_detected_hostname)delete name.dataset.restoreDetected;
      applyDeviceIdentity(tr,saved);
      present.push(saved);
    }
    settingsBase.devices=settingsCopy(present);
  }
  // Queue the most recent edit while an earlier schedule patch is in flight.
  // Each patch must compare against the previous acknowledgment, even on undo.
  let pendingSchedule = null;
  async function saveSchedule() {
    const active = !!pendingSchedule;
    pendingSchedule = {
      enabled: $("#sEnabled").checked, interval_minutes: Number($("#sInterval").value),
      align_to_clock: $("#sAlign").checked, background: $("#sBackground").checked,
    };
    if (active) return;
    while (pendingSchedule) {
      const schedule = pendingSchedule;
      let error;
      try {
        const res = await settingsPatch({schedule}, ["schedule"]);
        S.st.config.schedule = res.config.schedule;
        settingsBase.schedule = settingsCopy(res.config.schedule);
      } catch (e) { error = e; }
      if (schedule !== pendingSchedule) continue;
      await refreshState();
      if (schedule !== pendingSchedule) continue;
      pendingSchedule = null;
      const sc = S.st.config.schedule, nx = S.st.engine.next_run;
      settingsBase.schedule = settingsCopy(sc);
      $("#sEnabled").checked = sc.enabled;
      $("#sInterval").value = String(sc.interval_minutes);
      $("#sAlign").checked = sc.align_to_clock;
      $("#sBackground").checked = sc.background !== false;
      renderBar();
      if (error) toast(`자동 점검 설정을 저장하지 못했습니다. ${error.message}`);
      else if (S.st.backup_write_failed || S.st.backup_protected) toast("자동 점검 설정은 저장됐지만 복구용 사본을 갱신하지 못했습니다.");
      else if (sc.enabled && !accountReadiness().active) toast("자동 점검 대기 · 점검에 포함할 장비를 선택하세요.");
      else toast(sc.enabled ? `자동 점검을 ${every(sc.interval_minutes)}로 저장했습니다.${nx ? ` 다음 점검 ${hm(nx)}` : ""}` : "자동 점검을 껐습니다.");
    }
  }

  // These fields describe one committed roster. Keep deleted templates out
  // of a freshly drawn Settings tab without replacing unrelated settings.
  function acceptDeviceConfig(config) {
    S.stateRequest = (S.stateRequest || 0) + 1;
    for (const key of ["devices", "removed_fixed_slots", "removed_device_ids", "topology"]) {
      S.st.config[key] = config[key];
    }
  }

  function validIPv4(host) {
    const octets = host.split(".");
    return octets.length === 4 && octets.every(o => /^(?:0|[1-9]\d{0,2})$/.test(o) && Number(o) <= 255);
  }
  const rowAddress = tr => $("[data-f=host]",tr).value.trim();
  function reviewAddresses(showNotice = true) {
    const previous = new Map(settingsBase.devices.map(d => [d.id, d]));
    const changes = [], errors = [];
    const rows = devTrs(), conflicts = new Map();
    const numbered = new Map(rows.filter(tr => !isEmptyTemplate(tr)).map((tr, i) => [tr, i + 1]));
    let legacy = 0, untyped = false;
    for (const [address, group] of addressGroups(rows, rowAddress)) {
      if (group.length < 2) continue;
      const added = group.some(tr => {
        const old = previous.get(tr.dataset.id);
        return !old || managementAddress(old.host) !== address ||
          old.port !== Number($("[data-f=port]", tr).value || 22) ||
          old.protocol !== $("[data-f=protocol]", tr).value;
      });
      if (!added) legacy += group.length;
      const positions = group.slice(0, 3).map(tr => numbered.get(tr) + "행").join(" · ");
      const text = "중복 IP 또는 호스트명 · " + positions + (group.length > 3 ? " 외 " + (group.length - 3) + "행" : "");
      for (const tr of group) conflicts.set(tr, {added, text});
    }
    const warning = $("#addressConflicts");
    warning.hidden = !legacy;
    warning.textContent = legacy ? "IP 또는 호스트명이 중복된 장비 " + legacy + "대 · 해당 주소의 카운터 초기화를 보류합니다. 주소를 수정하거나 중복 장비를 삭제하세요." : "";
    for (const tr of rows) {
      const field = $("[data-f=host]", tr), host = field.value.trim();
      const old = previous.get(tr.dataset.id)?.host;
      const changed = old && host.toLowerCase() !== old.toLowerCase();
      const invalid = (/^[\d.]+$/.test(host) && !validIPv4(host)) ||
        (host && !/^[A-Za-z0-9.:\-]{1,253}$/.test(host));
      const missing = !host && (old || (!tr.dataset.slot && $("[data-f=enabled]",tr).checked));
      const message = $("[data-address-note]", tr);
      const duplicate = conflicts.get(tr);
      const role = $("[data-f=role]", tr);
      if (!role.value) {
        role.setAttribute("aria-invalid", "true");
        untyped = true;
      }
      message.id = "address-note-" + tr.dataset.rowKey;
      field.setAttribute("aria-describedby", message.id);
      field.setAttribute("aria-label", ($("[data-f=name]", tr).value.trim() || "새 장비") + " 접속 IP");
      field.setAttribute("aria-invalid", String(!!(invalid || missing || duplicate)));
      tr.classList.toggle("row-err", !!(invalid || missing || duplicate || !role.value));
      message.hidden = !invalid && !missing && !changed && !duplicate;
      message.textContent = invalid ? "올바른 IP 또는 호스트명을 입력하세요." :
        missing ? "IP 입력 중" : duplicate ? duplicate.text : changed ? old + " → " + host : "";
      if (invalid || missing || duplicate?.added || !role.value) errors.push({tr, missing, old, duplicate});
      if (changed) {
        changes.push({tr, old, host});
        const undo = document.createElement("button");
        undo.type = "button"; undo.className = "btn small"; undo.textContent = "기존 주소 복원";
        undo.onclick = () => {
          field.value = old;
          field.dispatchEvent(new Event("input", {bubbles:true}));
          field.focus();
        };
        message.append(" ", undo);
      }
    }
    const apply = $("#applyAddresses");
    apply.hidden = !!errors.length || !changes.length;
    apply.disabled = deviceSaving;
    const note = $("#devAutoNote");
    if (showNotice && errors.length) {
      const first = errors[0];
      note.textContent = "장비 목록 전체 저장 보류 · " + errors.length + "행 확인 필요" +
        (first.duplicate ? " · " + first.duplicate.text : "") +
        (untyped ? " · 새 장비의 구분 선택 필요" : "") +
        (first.missing && first.old ? " · IP 입력 중 · 이전 주소 유지" : "");
    } else if (showNotice && changes.length) {
      note.textContent = "기존 주소 변경 " + changes.length + "대 · 주소 변경 적용 시 새 장비로 등록되어 비교 기준이 달라집니다.";
    }
    return {errors, changes};
  }
  async function saveDevices(applyChanges = false) {
    if (deviceSaving || deletingDevices || changingTarget) {
      devSaveTimer = setTimeout(saveDevices, 1200);
      return;
    }
    const {errors, changes} = reviewAddresses();
    if (errors.length || (changes.length && !applyChanges)) return;
    const edit = deviceEdit;
    const rows = readDevRows();
    const devices = rows.filter((d) => d.host || (d.name && !d.enabled));
    const submitted = devTrs().filter(tr => $("[data-f=host]", tr).value.trim() || (!$("[data-f=enabled]",tr).checked && $("[data-f=name]",tr).value.trim() && !tr.dataset.slot));
    deviceSaving = true;
    $("#devAutoNote").textContent = "자동 저장 중… 저장 완료 후 새로고침하세요.";
    $("#applyAddresses").disabled = true;
    updateRosterControls();
    try {
      const res = await settingsPatch({devices}, ["devices"]);
      acceptDeviceConfig(res.config);
      // The server acknowledges each submitted row's exact committed ID.
      acknowledgeDeviceRows(submitted, devices, res.config, res.saved_device_ids);
      bindDevRows();
      S.devDirty = deviceEdit!==edit;
      if (appliedPasteEdit && edit >= appliedPasteEdit) clearPasteDraft(true);
      renderBar();renderVerdict();renderTopo();renderDeviceAccountStates();
      void refreshAccountReview();
      $("#retryDeviceSave").hidden = true;
      if (!S.devDirty) {
        const t = new Date();
        $("#devAutoNote").textContent = `✓ 원본 자동 저장됨 ${pad(t.getHours())}:${pad(t.getMinutes())}:${pad(t.getSeconds())} (장비 ${res.config.devices.length}대 · 이 PC에 보관)`;
        if (res.backup_write_failed || res.backup_protected) toast("장비 목록은 저장됐지만 복구용 사본을 갱신하지 못했습니다.");
      }
      $("#saveErr").textContent = "";
    } catch (e) {
      $("#devAutoNote").textContent = `자동 저장 안 됨: ${e.message}`;
      $("#retryDeviceSave").hidden = !!changes.length;
    } finally {
      deviceSaving = false;
      reviewAddresses(false);
      updateRosterControls();
    }
  }
  function queueDeviceSave() {
    deviceEdit++;
    S.devDirty = true;
    clearTimeout(devSaveTimer);
    $("#retryDeviceSave").hidden = true;
    $("#devAutoNote").textContent = "자동 저장 대기 중…";
    reviewAddresses();
    devSaveTimer = setTimeout(saveDevices, 1200);
  }
  function bindAutoSave() {
    ["#sEnabled", "#sInterval", "#sAlign", "#sBackground"].forEach((id) => $(id)?.addEventListener("change", saveSchedule));
    const body = $("#devBody");
    if (body && !body.dataset.autosave) {
      body.dataset.autosave = 1;
      reviewAddresses(!!S.devDirty);
      $("#applyAddresses").onclick = () => {
        clearTimeout(devSaveTimer);
        void saveDevices(true);
      };
      $("#retryDeviceSave").onclick = () => {
        clearTimeout(devSaveTimer);
        void saveDevices();
      };
      // A text field also emits change on blur, possibly *after* autosave.
      body.addEventListener("input", ev => {
        if (ev.target.matches("input[data-f]:not([type=checkbox])")) queueDeviceSave();
      });
      body.addEventListener("change", ev => {
        if (ev.target.matches("select[data-f], input[type=checkbox][data-f]:not([data-device-enabled])")) queueDeviceSave();
      });

    }
  }

  // ------------------------------------------------------------------ 상단 바
  function schedulePause(st) {
    if (!st.config.schedule.enabled) return "";
    if (st.background?.paused_by_other_installation) return "자동 점검 일시 정지 · 다른 설치 폴더에 예약됨";
    if (st.background?.ownership_unknown) return "자동 점검 일시 정지 · 기존 예약 확인 필요";
    return "";
  }
  function scheduleError(st) {
    return st.background?.ok === false ? st.background.message || "작업 스케줄러 상태를 확인할 수 없습니다." : "";
  }
  function updateScheduleAvailability() {
    const input = $("#sEnabled");
    if (!input) return;
    input.disabled = !!(S.st.config.onboarding && !S.latestId && !S.st.config.schedule.enabled);
    const hint = $("#firstCheckHint");
    if (hint) {
      const failed = !historicalRun() && S.run?.id === S.latestId && S.run?.summary?.total_devices > 0 &&
        S.run.summary.counts?.unknown === S.run.summary.total_devices;
      const action = S.st.config.schedule.enabled ? "다음 점검 전에 계정과 연결 상태를 확인하세요."
        : "자동 점검을 켜기 전에 계정과 접속 상태를 확인하세요.";
      const warning = schedulePause(S.st) || scheduleError(S.st);
      hint.textContent = input.disabled ? "첫 수동 점검을 마친 뒤 자동 점검을 켤 수 있습니다."
        : failed ? warning || `모든 장비를 확인할 수 없었습니다. ${action}` : "";
      hint.hidden = !hint.textContent;
    }
  }
  const collectionEnded = new Set(["완료", "실패", "계정 확인 필요", "응답 없음"]);
  let observedRun = null;
  function renderCheckProgress(engine) {
    const panel = $("#checkProgress");
    panel.hidden = !engine.running || !!S.failCount || !!S.offlineMessage;
    if (panel.hidden) {
      observedRun = null;
      return;
    }
    // Measure active time from server observations, never from the queue or UI refresh timer.
    const {run_started, run_trigger, progress, now} = engine;
    const before = observedRun && observedRun.start === run_started ? observedRun.active : new Map();
    const active = new Map(), slow = [];
    const entries = Object.entries(progress || {});
    const total = entries.length;
    let done = 0;
    for (const [id, state] of entries) {
      if (collectionEnded.has(state)) { done++; continue; }
      if (!state || state === "대기") continue;
      const since = before.get(id) ?? now;
      active.set(id, since);
      if (now - since >= 30) slow.push(id);
    }
    observedRun = {start:run_started, active};
    const scope = run_trigger === "device-recheck" ? "단독 재점검" : "전체 점검";
    const phase = !total ? "준비 중" : done === total ? "결과 처리 중" : "수집 중";
    const counts = total ? ` · 처리 ${done}/${total}대 · 남은 장비 ${total - done}대` : "";
    const status = $("#progressStatus"), label = `${scope} · ${phase}${counts}`;
    if (status.textContent !== label) status.textContent = label;
    $("#progressElapsed").textContent = run_started ? `${rel(now - run_started)} 경과` : "";
    $("#progressPrevious").textContent = S.run
      ? `${S.run.trigger === "device-recheck" ? "단독 재점검" : historicalRun() ? "선택한 과거 점검" : "이전 점검"} 결과 표시 중 · #${S.run.id}` : "";
    const meter = $("#progressMeter");
    meter.hidden = !total;
    meter.max = total || 1;
    meter.value = done;
    const detail = $("#progressSlow");
    detail.hidden = !slow.length;
    if (slow.length) {
      const names = new Map(S.st.config.devices.map(d => [d.id, d.name]));
      detail.textContent = "30초 이상 진행 중 · " + slow.map(id => names.get(id) || id).join(", ");
    } else detail.textContent = "";
  }

  function runLoadingLabel(id) {
    const archived = S.archive?.runs?.find(r => r.id === id);
    const point = Object.values(S.trends || {}).flat().find(p => p.run === id);
    const started = archived?.started || point?.t;
    return `#${id}${started ? " (" + hm(started) + ")" : ""} 불러오는 중`;
  }
  function renderBar() {
    if (S.closed) return;
    const st = S.st; if (!st) return;
    updateVrrpActions();
    renderBackupStatus();
    renderCheckProgress(st.engine);
    if (S.tab === "devices") renderReadiness();
    if (!S.run && S.tab) renderVerdict();
    renderCredBanner();
    $("#siteName").textContent = st.config.site_name || "무선망 통합 점검";
    $("#demoTag").hidden = !st.engine.demo;
    const badge = $("#vrrpBadge");
    const pending = st.vrrp_unacked ?? S.vrrp?.unacked;
    badge.hidden = !(pending > 0);
    badge.textContent = `VRRP 미확인 ${pending ?? 0}건`;
    badge.classList.toggle("has-pending", pending > 0);
    badge.title = "전체 기간의 미확인 VRRP 변경 이력 보기";
    if (st.version) {
      $("#appVer").textContent = `v${st.version}`;
      $("#appVer").title = st.build_commit ? `빌드 소스: ${st.build_commit}` : "소스에서 실행 중";
    }
    const notice = $("#runtimeNotice");
    const offline = S.offlineMessage && [S.offlineMessage, S.lastStateAt && `마지막 연결 ${full(S.lastStateAt)}`,
      "표시된 점검 결과가 최신 상태와 다를 수 있습니다."].filter(Boolean).join(" · ");
    const taskError = scheduleError(st);
    const choice = S.runSelection;
    const action = choice?.pending && !S.runError ? runLoadingLabel(choice.target) : S.runError;
    const before = choice && S.run ? `현재 표시 중인 이전 결과 #${S.run.id} (${hm(S.run.started)})` : "";
    const lock = choice && S.run ? "회차 확인 전까지 보고서, 일괄 작업과 VRRP·IFNET 확인 처리를 사용할 수 없습니다." : "";
    const trayNotice = LOCAL && st.tray_available === false
      ? "트레이를 사용할 수 없습니다. 바로가기로 화면을 다시 열고 ‘프로그램 끄기’로 종료하세요." : "";
    const message = [offline, taskError, st.engine.last_error, S.checkError, action, before, lock, trayNotice].filter(Boolean).join(" · ");
    if ($("#runtimeText").textContent !== message) $("#runtimeText").textContent = message;
    notice.classList.toggle("run-notice", !!choice);
    notice.hidden = !message;
    $("#runChoices").hidden = !choice || choice.pending || !S.runError;
    $("#retryRun").textContent = choice?.history ? `#${choice.target} 다시 시도` : "다시 불러오기";
    $("#chooseLatestRun").hidden = !choice?.history || !S.latestId;
    const qb = $("#quitBtn"); if (qb) qb.hidden = !st.web_mode;
    const issue = backgroundWarning(st);
    const taskNote = $("#bgNote"); if (taskNote) taskNote.innerHTML = bgNote(st, issue);
    const reviewButton = $("#backgroundReview");
    if (reviewButton) reviewButton.hidden = !issue;
    const sc = st.config.schedule;
    const box = $("#schedBox");
    const paused = schedulePause(st);
    const {active, needsSetup} = accountReadiness();
    box.classList.toggle("on", !!sc.enabled && !!active && !paused && !S.failCount);
    box.classList.toggle("attention", !!issue);
    const e = { ...st.engine, now: Date.now() / 1000 + (S.clockOffset || 0) };
    let txt;
    if (e.running) txt = `점검 중 · ${rel(e.now - e.run_started)} 경과`;
    else if (paused) txt = paused;
    else if (!sc.enabled) txt = "자동 점검 꺼짐";
    else if (!active) txt = "자동 점검 대기 · 포함 장비 0대";
    else {
      txt = e.next_run ? `다음 자동 점검 ${hm(e.next_run)} (${rel(e.next_run - e.now)} 후) · ${every(sc.interval_minutes)}`
        : `자동 점검 ${every(sc.interval_minutes)}`;
      if (backgroundRegistered(st)) txt += " · " + (issue || (LOCAL ? "종료 후 예약됨" : "창 닫아도 점검"));
    }
    $("#schedText").textContent = S.offlineMessage || txt;
    const btn = $("#runBtn");
    btn.classList.toggle("busy", e.running);
    btn.title = needsSetup ? "접속 계정을 저장한 뒤 수동으로 점검하세요." : "활성 장비 전체의 필수 항목을 점검합니다";
    btn.disabled = !!(e.running || S.failCount || S.startCheckRequest || S.manualCheck || S.loadingCheck || !active);
    const extras = $("#extraCheckBtn");
    extras.hidden = REMOTE || !!e.demo || !active || needsSetup || !st.has_once_candidates;
    extras.disabled = btn.disabled || needsSetup;
    $("#manualComplete").hidden = !S.completedCheck || !!S.loadingCheck;
    const single = st.latest_history;
    const recheckNotice = $("#recheckComplete");
    recheckNotice.hidden = single?.trigger !== "device-recheck" || S.seenRecheck === single.id ||
      S.run?.id === single.id || e.now - single.started > 48 * 3600;
    if (!recheckNotice.hidden) {
      const label = `${single.host || "장비 1대"} 단독 재점검 완료 · #${single.id} · ${full(single.started)} · ${LV[single.overall]}`;
      if ($("#recheckText").textContent !== label) $("#recheckText").textContent = label;
    }
    const excel = $("#excelBtn");
    excel.disabled = !canExport(S.run?.id);
    // A failed state poll only refreshes the bar. Keep already-open report
    // actions (including direct remote download links) in sync with Excel.
    if (S.tab === "history" && !S.historyVrrp) {
      const actions = $("#historyRuns [data-report-state]");
      if (actions && actions.dataset.reportState !== reportState()) renderHistory();
    }
    $("#excelLabel").textContent = S.run ? `${historicalRun() ? full(S.run.started) : hm(S.run.started)} 엑셀 ${REMOTE ? "다운로드" : "열기"}` : "엑셀 보고서";
    excel.title = S.run ? `${full(S.run.started)} 점검 #${S.run.id} 엑셀 보고서` : "점검 완료 후 보고서를 열 수 있습니다.";
    $("#runLabel").textContent = e.running ? "점검 중" : needsSetup ? "계정 입력하기" : !S.latestId && active ? `${active}대 점검 시작` : "지금 점검";
    updateScheduleAvailability();
    updateCredentialControls();
    if (S.tab === "settings") updateRosterControls();
    const crit = S.run?.summary?.counts?.crit || 0;
    const warn = S.run?.summary?.counts?.warn || 0;
    const latest = failedFleetDetail() ? fleetVerdict() : null;
    const title = failedFleetDetail() ? `(${latest?.title || "최신 결과 확인 불가"}) 무선망 통합 점검` : (crit ? `(장애 ${crit}) ` : warn ? `(주의 ${warn}) ` : "") + "무선망 통합 점검";
    const tabTitle = title + (LOCAL?.suffix || "");
    if (document.title !== tabTitle) { document.title = tabTitle; if (DESKTOP) { try { pv()?.set_title(title); } catch { /* 무시 */ } } }
  }

  function backgroundRegistered(st) {
    const bg = st.background, sc = st.config.schedule;
    return !REMOTE && sc.enabled && sc.background !== false && bg?.registered &&
      bg.ok !== false && !bg.paused_by_other_installation && !bg.ownership_unknown;
  }
  function backgroundProblem(info) {
    if (info.storage === "session") return "session";
    if (info.storage === "unknown") return "unknown";
    return info.review || info.storage !== "saved" ? "review" : "";
  }
  function backgroundWarning(st) {
    if (!backgroundRegistered(st) || st.engine.demo || S.offlineMessage) return "";
    const counts = {session:0, unknown:0, review:0};
    const current = currentAccounts();
    for (const d of st.config.devices) {
      if (!d.enabled || !d.host) continue;
      const problem = backgroundProblem(deviceReadiness(d, current));
      if (problem) counts[problem]++;
    }
    return [counts.session && `${LOCAL ? "프로그램" : "창"} 종료 후 계정 사용 불가 ${counts.session}대`,
      counts.unknown && `계정 저장 상태 확인 필요 ${counts.unknown}대`,
      counts.review && `계정 확인 필요 ${counts.review}대`].filter(Boolean).join(" · ");
  }
  function bgNote(st, issue = backgroundWarning(st)) {
    const sc = st.config.schedule, bg = st.background || {};
    if (scheduleError(st)) return `<span style="color:var(--crit)">⚠ ${esc(scheduleError(st))}</span>`;
    if (schedulePause(st)) return schedulePause(st);
    if (!sc.enabled) return "자동 점검이 꺼져 있습니다.";
    if (LOCAL && sc.background === false) return "브라우저를 닫아도 트레이에서 점검합니다. 프로그램을 종료하면 자동 점검도 멈춥니다.";
    if (sc.background === false) return "프로그램 창이 켜져 있는(최소화 포함) 동안만 자동 점검합니다. 창을 닫으면 자동 점검도 멈춥니다.";
    if (backgroundRegistered(st)) {
      const detail = issue ? `<strong class="account-attention">${esc(issue)}</strong><br>${LOCAL ? "프로그램을 종료한" : "창을 닫은"} 뒤에는 이 PC에 저장된 계정만 사용할 수 있습니다.`
        : LOCAL ? "프로그램을 종료해도 정해진 시간에 자동 점검합니다." : "창을 닫아도 정해진 시간에 자동 점검합니다.";
      return `Windows 예약 등록됨 · ${detail} PC가 켜져 있고 Windows에 로그인되어 있어야 합니다.`;
    }
    if (st.windows) return LOCAL ? "프로그램 종료 후에도 점검하도록 Windows에 예약하는 중입니다…" : "창을 닫아도 점검하도록 Windows 작업 스케줄러에 등록하는 중입니다…";
    return "창을 닫아도 점검하는 기능은 Windows에서만 동작합니다.";
  }

  async function openExcel(id) {
    if (!S.run && !id) { toast("점검 기록이 없습니다. 먼저 ‘지금 점검’을 누르세요."); return; }
    if (!canExport(id)) return;
    if (REMOTE) { location.href = `/report.xlsx?id=${id || S.run.id}&t=${encodeURIComponent(window.NC_TOKEN)}`; return; }
    toast("엑셀 보고서를 만드는 중…");
    try {
      const r = await api("/api/excel_open", { id: id || S.run.id });
      toast(S.st?.windows ? `엑셀 보고서를 열었습니다: ${r.path}` : `엑셀 보고서를 저장했습니다: ${r.path}`);
    } catch (e) { toast(e.message); }
  }
  $("#retryRun").addEventListener("click", () => loadRun(S.runSelection?.history ? S.runSelection.target : null));
  $("#chooseLatestRun").addEventListener("click", () => loadRun(null));

  $("#excelBtn").addEventListener("click", () => openExcel(S.run?.id));

  function selectOneRun(options){
    return new Promise(resolve=>{
      const dialog=document.createElement("dialog");dialog.className="switch-review";dialog.setAttribute("aria-label","이번 점검에만 추가");
      const heading=document.createElement("h2");heading.textContent="이번 점검에만 추가";dialog.append(heading);
      const intro=document.createElement("p");intro.className="note";intro.textContent="필수 항목은 자동 실행되며 일회성 항목만 선택합니다.";dialog.append(intro);
      const fields=[];
      for(const row of options){
        if (!row.once?.length) continue;
        const section=document.createElement("fieldset"),legend=document.createElement("legend");
        legend.textContent=row.name+" · 필수 "+row.required+"개";section.append(legend);
        for(const item of row.once){
          const label=document.createElement("label"),box=document.createElement("input");box.type="checkbox";
          label.append(box,document.createTextNode(" "+item.label));section.append(label,document.createElement("br"));fields.push({box,device:row.id,item:item.id});
        }
        dialog.append(section);
      }
      const actions=document.createElement("div");actions.className="actions";
      const start=document.createElement("button"),cancel=document.createElement("button");
      start.className="btn primary";start.textContent="점검 시작";cancel.className="btn";cancel.textContent="취소";
      let settled=false;function finish(value){if(settled)return;settled=true;dialog.close();dialog.remove();resolve(value);}
      start.onclick=()=>{const selections=Object.create(null);for(const f of fields)if(f.box.checked)(selections[f.device]||=[]).push(f.item);finish(selections);};
      cancel.onclick=()=>finish(null);dialog.addEventListener("cancel",e=>{e.preventDefault();finish(null);});
      actions.append(start,cancel);dialog.append(actions);document.body.append(dialog);dialog.showModal();
    });
  }
  $("#showCompleted").addEventListener("click", showCompletedCheck);
  $("#runBtn").addEventListener("click", () => startManualCheck(false));
  $("#extraCheckBtn").addEventListener("click", () => startManualCheck(true));
  async function startManualCheck(withExtras) {
    if (!S.st || S.startCheckRequest || S.manualCheck || S.loadingCheck || S.st.engine.running || S.failCount) return;
    if (savingCredential) { toast("계정 저장이 끝난 뒤 점검하세요."); return; }
    if (deviceSaving || deletingDevices || changingTarget || S.devDirty) {
      toast("장비 변경 내용을 저장한 뒤 점검하세요.");
      return;
    }
    if (!S.st.config.devices.some(d => d.enabled && d.host)) return;
    if (accountReadiness().needsSetup) { gotoCredentials(); return; }
    S.startCheckRequest = true;
    renderBar();
    try {
      let body={};
      if (withExtras) {
        if (REMOTE || S.st.engine.demo) return;
        const windowId=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,"0")).join("");
        const options=await api("/api/model-command",{action:"execution_options",window:windowId});
        if (!options.devices?.some(d=>d.once?.length)) {
          toast("이번 점검에 추가할 항목이 없습니다.");
          return;
        }
        const selections = await selectOneRun(options.devices);
        if (selections === null) return;
        body = {selections};
      }
      const form = $$("#tab-settings .cred").find(f => f.dataset.profile === "shared");
      if (form && sharedAccountDraft(form)) {
        const version = form.dataset.version;
        if (form.dataset.conflict || version !== S.st.credential_version) {
          toast("다른 창에서 변경된 공통 계정을 다시 불러온 뒤 점검하세요.");
          gotoCredentials();
          return;
        }
        const choice = await choose(`공통 계정 변경사항이 있습니다. 현재 저장된 계정은 ${S.st.credentials.shared.username}입니다.\n장비별 예외 계정은 그대로 사용합니다.`, [
          {label:"계정 저장 후 점검", value:"save", primary:true},
          {label:"기존 계정으로 점검", value:"existing"},
          {label:"취소", value:null, ghost:true},
        ]);
        if (!choice || !form.isConnected || S.failCount || S.st.engine.running) return;
        body.credential_version = choice === "save" ? await changeCredential(form, false, true) : version;
        if (!body.credential_version || S.failCount || S.st.engine.running) return;
      }
      const pending = S.manualCheck = {requestId:null, stay:false};
      S.checkError = "";
      S.completedCheck = null;
      renderBar();
      const accepted = await api("/api/check", body);
      if (!accepted.request_id) {
        S.manualCheck = null;
        S.checkError = "점검 요청 번호를 받지 못했습니다. 이력에서 결과를 확인하세요.";
        return;
      }
      pending.requestId = accepted.request_id;
      toast("점검을 시작했습니다. 저장이 끝나면 결과를 표시합니다.");
      await refreshState();
      schedulePoll();
    } catch (e) {
      S.manualCheck = null;
      if (e.statusCode === "credential_changed") await refreshState();
      toast(e.message);
    } finally {
      S.startCheckRequest = false;
      renderBar();
    }
  }

  function eventText(event) {
    const label = esc(event.text);
    if (!event.has_result || !event.device_id || !Number.isSafeInteger(event.run_id)) return label;
    return `<button type="button" class="event-link" data-event-run="${event.run_id}" data-event-device="${esc(event.device_id)}"
      title="점검 #${event.run_id} 장비 상세 보기">${label}</button>`;
  }

  async function openEvent(event) {
    const button = event.target.closest("[data-event-run]");
    if (!button) return;
    const id = Number(button.dataset.eventRun), device = button.dataset.eventDevice;
    if (!await loadRun(id) || S.run?.id !== id) return;
    if (!Object.hasOwn(S.run.devices, device)) {
      toast("해당 회차에 저장된 장비 정보가 없습니다.");
      return;
    }
    openDrawer(device, true);
  }
  $("#verdictRecent").addEventListener("click", openEvent);
  $("#historyRuns").addEventListener("click", openEvent);

  // ------------------------------------------------------------------ 종합 판정
  const coverageBox = $("#verdictCoverage");
  coverageBox.addEventListener("click", event => {
    const id = event.target.closest("[data-coverage-device]")?.dataset.coverageDevice;
    if (id && Object.hasOwn(S.run?.devices || {}, id)) openDrawer(id, true);
  });
  function renderCoverage(run) {
    const notices = run?.verdict?.notices || [];
    const button = (id, label) => `<button type="button" data-coverage-device="${esc(id)}">${esc(label)}</button>`;
    const markup = notices.map(({label, ids}) => ids.length === 1 ? button(ids[0], label)
      : `<details><summary>${esc(label)}</summary>${ids.map(id => button(id, run.devices[id].name)).join("")}</details>`
    ).join("");
    if (coverageBox.dataset.run !== String(run?.id) || coverageBox.hidden !== !markup) {
      coverageBox.innerHTML = markup;
      coverageBox.hidden = !markup;
      coverageBox.dataset.run = String(run?.id);
    }
  }
  const failedFleetDetail = () => !!S.runError && S.runSelection && !S.runSelection.history;
  function fleetVerdict() {
    const fleet = S.st?.latest_fleet_summary;
    if (!fleet || fleet.id !== S.latestId || fleet.id !== S.runSelection?.target) return null;
    const titles = {crit:"장애 발생", warn:"주의 필요", unknown:"일부 확인 불가", ok:"전체 판정 정상"};
    return Object.hasOwn(titles, fleet.overall) ? {...fleet, title:titles[fleet.overall]} : null;
  }
  function renderVerdict() {
    const v = $("#verdict");
    const run = S.run;
    const scope = $("#verdictScope");
    scope.textContent = "";
    if (failedFleetDetail()) {
      // A saved fleet verdict says nothing about the individual rows still on screen.
      const fleet = fleetVerdict();
      renderCoverage(null);
      v.dataset.level = fleet?.overall || "unknown";
      $("#verdictState").textContent = fleet?.title || "최신 결과 확인 불가";
      $("#verdictLine").textContent = `최신 전체 점검 #${S.latestId}${fleet?.started ? " · " + full(fleet.started) : ""} · 장비별 상세 조회 실패`;
      $("#verdictMeta").textContent = run ? `이전 결과 #${run.id} · ${full(run.started)} 측정` : "";
      $("#verdictStats").innerHTML = "";
      $("#verdictRecent").innerHTML = "";
      return;
    }
    renderCoverage(run);
    if (!run) {
      v.dataset.level = "unknown";
      const registered = S.st?.config.devices || [];
      const {active, missing, needsSetup} = accountReadiness();
      const checking = S.st?.engine?.running && !S.failCount;
      $("#verdictState").textContent = S.runError ? "점검 결과 불러오기 실패"
        : checking ? "첫 점검 진행 중"
        : needsSetup ? "접속 계정을 입력하세요" : registered.length ? "점검 준비" : "등록 장비 0대";
      $("#verdictLine").textContent = S.runError || (checking ? "점검 결과가 저장되면 여기에 표시됩니다." : !registered.length
        ? (REMOTE ? "점검 PC에서 장비를 등록하세요." : "장비를 등록하고 계정을 저장한 뒤 첫 점검을 시작하세요.")
        : `등록 ${registered.length}대 · 점검 대상 ${active}대` + (missing.length ? ` · 계정 필요 ${missing.length}대` :
          active ? " · 첫 점검을 시작하세요." : " · 다음 점검 포함 여부와 접속 설정 확인 필요"));
      $("#verdictStats").innerHTML = ""; $("#verdictMeta").textContent = "";
      $("#verdictRecent").innerHTML = "";
      return;
    }
    const s = run.summary, c = s.counts;
    v.dataset.level = s.overall;
    const head = { ok: "모두 정상", warn: "주의 필요", crit: "장애 발생", unknown: "일부 확인 불가" }[s.overall];
    const excluded = Object.values(run.devices).reduce((n,d) =>
      n + (d.checks || []).filter(check => check.level === "excluded").length, 0);
    $("#verdictState").textContent = run.verdict?.title || head;
    const bad = Object.values(run.devices).filter((d) => RANK[d.status] >= 2).sort((a, b) => RANK[b.status] - RANK[a.status]);
    let line;
    if (bad.length) line = bad.slice(0, 3).map((d) => `${d.name} ${LV[d.status]}`).join(", ") + (bad.length > 3 ? ` 외 ${bad.length - 3}대` : "");
    else if (c.unknown) {
      const counts = new Map();
      for (const device of Object.values(run.devices)) {
        if (device.status !== "unknown") continue;
        const kind = failureKind(device);
        counts.set(kind, (counts.get(kind) || 0) + 1);
      }
      line = Object.entries(failureAdvice).filter(([kind]) => counts.has(kind))
        .map(([kind, [label]]) => `${label} ${counts.get(kind)}대`).join(" · ");
    }
    else if (!s.total_devices) line = "점검 대상 장비가 없습니다.";
    else if (run.verdict?.notices?.length) line = "일부 항목은 확인하지 못했습니다.";
    else line = `${s.total_devices}대 장비에서 점검한 항목이 기준 안에 있습니다.`;
    if (excluded) line += ` · 점검 제외 ${excluded}개`;
    $("#verdictLine").textContent = line;
    const kind = run.trigger === "device-recheck" ? "단독 재점검" : "전체 점검";
    scope.textContent = `${kind} #${run.id} · ${s.total_devices}대`;
    const cell = (k, label) => {
      const n = c[k] ?? 0;
      const percent = s.total_devices ? Math.min(100, 100 * n / s.total_devices) : 0;
      return `<div class="s-${k}${n ? "" : " zero"}"><dt>${label}</dt>
        <dd>${n ? `<button type="button" data-status="${k}" aria-label="${label} ${n}대 보기" aria-pressed="${S.deviceFilter === k}" aria-controls="tab-devices">${n}</button>` : 0}
        <span class="status-track" aria-hidden="true"><i style="width:${percent}%"></i></span></dd></div>`;
    };
    $("#verdictStats").innerHTML = cell("crit", "장애") + cell("warn", "주의") + cell("unknown", "장비 확인 불가") + cell("ok", "정상");
    const recent = S.events.filter((e) => !historicalRun() || e.run_id === run.id).slice(0, 4);
    $("#verdictRecent").innerHTML = recent.length ? recent.map((e) => `<li class="${e.level}"><time title="${e.occ_ts ? "장비 로그의 실제 발생 시각" : "발견한 점검 시각"}">${e.occ_ts ? hms(e.occ_ts) : hm(e.ts)}</time><span>${eventText(e)}</span></li>`).join("") : "";
    const dur = run.finished ? Math.round(run.finished - run.started) : null;
    $("#verdictMeta").textContent = `${full(run.started)} ${run.trigger === "auto" ? "자동" : run.trigger==="device-recheck" ? "장비 단독" : "수동"} 점검${dur != null ? `, ${dur}초 소요` : ""}` +
      (run.cluster_overview?.label ? `  |  ${run.cluster_overview.label}` : "");
  }

  // ------------------------------------------------------------------ 구성도
  // ------------------------------------------------------------------ 구성도 장비 그림
  // 실제 장비 느낌의 일반 그림(특정 제품을 그대로 그린 것은 아님). 장비이미지 폴더에 사진을 넣으면 그 사진을 씀
  function deviceKind(d) {
    if (d.role === "MM") return "mm";
    if (d.role === "BB") return d.platform === "aos-s" || (fixedOf(d) || {}).platform === "aos-s" ? "bb-aos" : "bb";
    const model = String(devResult(d.id)?.metrics?.model || (fixedOf(d) || {}).model || "").toLowerCase();
    if (model.includes("7240")) return "wlc-7240xm";
    if (model.includes("7220")) return "wlc-7220";
    if (model.includes("7210")) return "wlc-7210";
    return d.cluster === "OUT" ? "wlc-7210" : "wlc-7240xm";
  }
  // 종류별 색(백본 파랑 · MM 보라 · 컨트롤러 청록)과 그림 아래 모델 이름 — 한눈에 구별되게
  const ART_TAG = {
    bb: ["서초 백본", "#2f6fd6"], "bb-aos": ["3810M", "#2f6fd6"], mm: ["MM", "#7c5cd6"],
    "wlc-7240xm": ["7240XM", "#0f9b8e"], "wlc-7210": ["7210", "#0f9b8e"], "wlc-7220": ["7220", "#0f9b8e"],
  };
  function deviceArt(kind, x, y, w, h) {
    const [tag, color] = ART_TAG[kind] || ["", "#6b7b8c"];
    const label = `<text x="${x + w / 2}" y="${y + h - .5}" text-anchor="middle" font-size="8.6" font-weight="700" fill="${color}">${esc(tag)}</text>`;
    const photo = !REMOTE && (S.st?.device_images || {})[kind];
    if (photo) return `<image href="${esc(photo)}" x="${x}" y="${y}" width="${w}" height="${h - 11}" preserveAspectRatio="xMidYMid meet"/>${label}`;
    return `<g class="art">${drawChassis(kind, x, y + 1, w, h - 12, color)}</g>${label}`;
  }
  function drawChassis(kind, x, y, w, h, color) {
    // 실제 랙 장비처럼: 랙 귀(나사 구멍) + 전면판 + 포트 묶음 + 업링크 칸 + 콘솔 + LED + 통풍구 (일반 장비 그림, 특정 제품 아님)
    const ports = (px, py, cols, rows, pw, ph, gx, gy, fill) => {
      let o = "";
      for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++)
        o += `<rect x="${(px + c * (pw + gx)).toFixed(2)}" y="${(py + r * (ph + gy)).toFixed(2)}" width="${pw}" height="${ph}" rx=".35" fill="${fill}"/>`;
      return o;
    };
    const led = (lx, ly, c) => `<circle cx="${lx}" cy="${ly}" r=".9" fill="${c}"/>`;
    const vents = (vx, vy, n, len, step) => { let o = ""; for (let i = 0; i < n; i++) o += `<rect x="${vx + i * step}" y="${vy}" width=".7" height="${len}" fill="#1b2128"/>`; return o; };
    const chassis = (cy, ch, body, face) => {
      const ear = 3;   // 랙 귀
      return `<rect x="${x + ear - .3}" y="${cy - 2.2}" width="${w - 2 * ear + .6}" height="2.6" rx="1" fill="${color}"/>
        <rect x="${x}" y="${cy}" width="${ear}" height="${ch}" rx=".8" fill="#8794a2"/><circle cx="${x + ear / 2}" cy="${cy + ch / 2}" r=".7" fill="#4a5561"/>
        <rect x="${x + w - ear}" y="${cy}" width="${ear}" height="${ch}" rx=".8" fill="#8794a2"/><circle cx="${x + w - ear / 2}" cy="${cy + ch / 2}" r=".7" fill="#4a5561"/>
        <rect x="${x + ear - .3}" y="${cy}" width="${w - 2 * ear + .6}" height="${ch}" rx="1.2" fill="${body}"/>
        <rect x="${x + ear + .8}" y="${cy + 1}" width="${w - 2 * ear - 1.6}" height="${ch - 2}" rx=".8" fill="${face}"/>`;
    };
    const L = x + 4.6, R = x + w - 4.6;   // 전면판 안쪽
    if (kind === "bb" || kind === "bb-aos") {
      // 1U 스위치: 왼쪽 LED, 포트 2줄(두 묶음), 오른쪽 업링크(SFP) 칸
      const ch = 15, cy = y + (h - ch) / 2, dark = kind === "bb";
      const port = "#d6dde5", cage = "#aab6c3";
      const pw = 1.6, gx = .45, cols = Math.max(4, Math.floor((R - L - 11) / (pw + gx) / 2) * 2);
      const half = cols / 2, px = L + 2.6;
      return `${chassis(cy, ch, dark ? "#323b45" : "#59636f", dark ? "#242b33" : "#454f5a")}
        ${led(L + 1.1, cy + 4, "#3ccf7a")}${led(L + 1.1, cy + 7.5, "#3ccf7a")}${led(L + 1.1, cy + 11, "#f2b84b")}
        ${ports(px, cy + 3.2, half, 2, pw, 2.2, gx, 1.1, port)}${ports(px + half * (pw + gx) + 1, cy + 3.2, half, 2, pw, 2.2, gx, 1.1, port)}
        <rect x="${R - 6.6}" y="${cy + 2.5}" width="6.4" height="7" rx=".5" fill="#1b2128"/>${ports(R - 6.1, cy + 3.1, 2, 2, 2.4, 2.4, .6, .9, cage)}
        <rect x="${R - 6.4}" y="${cy + 10.6}" width="2.6" height="1.6" rx=".3" fill="#7c8a99"/>`;
    }
    if (kind === "mm") {
      // 서버: 드라이브 칸 + 통풍구 + 전원 LED
      const ch = 19, cy = y + (h - ch) / 2;
      let bays = "";
      const n = Math.max(3, Math.floor((R - L - 9) / 6.2));
      for (let i = 0; i < n; i++) bays += `<rect x="${L + .6 + i * 6.2}" y="${cy + 2.6}" width="5.4" height="${ch - 5.2}" rx=".6" fill="#3d4854"/>
        <rect x="${L + 1.4 + i * 6.2}" y="${cy + 3.6}" width="3.8" height=".9" fill="#a9b7c5"/>${led(L + 4.6 + i * 6.2, cy + ch - 4, "#3ccf7a")}`;
      return `${chassis(cy, ch, "#2c3640", "#212931")}${bays}
        ${vents(R - 7.6, cy + 3, 5, ch - 6, 1.4)}${led(R - .9, cy + 4, "#7aa7ff")}`;
    }
    // 컨트롤러: 7240XM 계열은 2U(통풍구 + 포트 묶음), 7210·7220 계열은 1U
    const big = kind === "wlc-7240xm", ch = big ? 23 : 15, cy = y + (h - ch) / 2;
    const port = "#d6dde5", cage = "#aab6c3";
    const top = big ? `${vents(L + 1, cy + 2.4, Math.floor((R - L - 2) / 1.6), 5.2, 1.6)}` : "";
    const py = big ? cy + 10 : cy + 3.4;
    return `${chassis(cy, ch, "#36404b", "#252c35")}${top}
      ${big ? `<rect x="${L}" y="${cy + 8.4}" width="${R - L}" height=".5" fill="#3b4652"/>` : ""}
      ${led(L + 1.1, py + .8, "#3ccf7a")}${led(L + 1.1, py + 4.2, "#3ccf7a")}${led(L + 3.4, py + .8, "#f2b84b")}
      <rect x="${L + 5.2}" y="${py}" width="2.6" height="2" rx=".3" fill="#7c8a99"/>
      ${ports(L + 9.4, py, Math.max(3, Math.floor((R - L - 19) / 2.2)), 2, 1.7, 2.2, .5, 1.1, port)}
      <rect x="${R - 7.4}" y="${py - .6}" width="7.2" height="${big ? 7.4 : 6.8}" rx=".5" fill="#1b2128"/>${ports(R - 6.9, py, 2, 2, 2.8, 2.3, .6, .9, cage)}`;
  }
  // 이름 길이(한글 1칸, 영문·숫자 0.6칸)로 잘라 줄 넘침 방지
  function fitName(t, max) {
    let n = 0, out = "";
    for (const ch of t) { n += /[\u3131-\uD79D]/.test(ch) ? 1 : 0.62; if (n > max) return out + "…"; out += ch; }
    return out;
  }

  $("#verdictStats").addEventListener("click", event => {
    const filter = event.target.closest("[data-status]")?.dataset.status;
    if (!filter) return;
    const input = $("#deviceSearch");
    if (input.value.trim()) S.previousDeviceSearch = input.value;
    input.value = "";
    S.deviceFilter = filter;
    switchTab("devices");
    const first = $("#tab-devices .row[data-dev]") || $("#deviceSearch");
    first?.focus({preventScroll:true});
    $("#tab-devices").scrollIntoView({block:"start"});
  });

  $("#foldTopo").addEventListener("click", () => {
    S.topoCollapsed = !S.topoCollapsed;
    renderTopo();
  });
  let legacyTopology=false;
  function renderTopo() {
    const el = $("#topo");
    const devs = devicesOrdered();
    const fold = $("#foldTopo");
    fold.hidden = !devs.length;
    fold.textContent = S.topoCollapsed ? "구성도 펼치기" : "구성도 접기";
    fold.setAttribute("aria-expanded", String(!S.topoCollapsed));
    el.hidden = !devs.length || !!S.topoCollapsed;
    $(".hero")?.classList.toggle("no-targets", !devs.length);
    $(".hero")?.classList.toggle("wide", !!devs.length && !!S.topoCollapsed);
    if (devs.length && S.topoCollapsed) return;
    if (!devs.length) { el.innerHTML = ""; return; }
    const MW = 1000, NH = 54;   // MW: 서초(본 사업장) 영역 폭. 개발망은 그 오른쪽에 붙임
    // 사업장: MM·WLC가 있는 사업장(없으면 첫 백본의 사업장)을 기본으로 위에, 나머지 사업장 백본은 아래 상자로
    const mainSite = mainSiteOf(devs);
    const isMain = (d) => !d.site || d.site === mainSite;
    const tiers = { BB: devs.filter((d) => d.role === "BB" && isMain(d)), MM: devs.filter((d) => d.role === "MM"), WLC: devs.filter((d) => d.role === "WLC" && isMain(d)) };
    // 빈 현장 양식은 설정에서만 표시한다.
    const remoteSites = [...new Set([...fixedDevs().map((f) => f.site), ...devs.filter((d) => !isMain(d)).map((d) => d.site)])]
      .map((name) => {
        const bb = devs.filter((d) => d.role === "BB" && d.site === name);
        const wl = devs.filter((d) => d.role === "WLC" && d.site === name);
        const parts = [{ label: `${name} 백본`, list: bb }, ...[...new Set(wl.map((d) => d.cluster || ""))].map((c) => ({ label: c ? `${c}` : `${name} WLC`, list: wl.filter((d) => (d.cluster || "") === c) }))]
          .filter((p) => p.list.length);
        return { name, parts, list: [...bb, ...wl] };
      }).filter((g) => g.list.length);
    // 개발망(서초와 같이 운영)은 서초 오른쪽 옆에, 서울·태평 등은 아래 한 줄에 나란히
    const devSiteName = fixedDevs()[0]?.dev_site;
    const side = remoteSites.find((g) => g.name === devSiteName && g.list.some((d) => d.role === "WLC"));
    const below = remoteSites.filter((g) => g !== side);
    const SIDEW = side ? 560 : 0;
    const W = MW + SIDEW;
    const Y = { BB: 20, MM: 118, WLC: 214 };
    const running = S.st?.engine?.running && !historicalRun() && !S.failCount;
    const prog = S.st?.engine?.progress || {};
    const pos = {};
    let svg = "";
    // 한 줄에 최대 perRow대, 넘치면 다음 줄(예: WLC 8대 → 4대씩 2줄)
    const ROWGAP = 12;
    const place = (list, y, x0, x1, maxW, perRow) => {
      if (!list.length) return 0;
      const rows = Math.ceil(list.length / perRow);
      for (let r = 0; r < rows; r++) {
        const part = list.slice(r * perRow, (r + 1) * perRow);
        const n = part.length, gap = 14;
        const w = Math.min(maxW, (x1 - x0 - gap * (perRow - 1)) / perRow);
        const total = n * w + gap * (n - 1); let x = x0 + (x1 - x0 - total) / 2;
        part.forEach((d) => { pos[d.id] = { x, y: y + r * (NH + ROWGAP), w }; x += w + gap; });
      }
      return rows;
    };
    const bbRows = place(tiers.BB, Y.BB, 120, MW - 20, 200, 4);
    Y.MM = Y.BB + Math.max(1, bbRows) * (NH + ROWGAP) + 44;
    const mmRows = place(tiers.MM, Y.MM, 120, MW - 20, 190, 4);
    Y.WLC = Y.MM + Math.max(1, mmRows) * (NH + ROWGAP) + 42;
    // WLC: 클러스터(IN/OUT …)마다 상자 하나, 위아래로 쌓음
    const wlcGroups = [...new Set(tiers.WLC.map((d) => d.cluster || ""))].map((c) => ({ name: c, list: tiers.WLC.filter((d) => (d.cluster || "") === c) }));
    let gy = Y.WLC;
    wlcGroups.forEach((g) => { g.y = gy; g.rows = place(g.list, gy, 140, MW - 40, 190, 4); gy += g.rows * (NH + ROWGAP) - ROWGAP + 24 + 22; });
    const wlcBottom = gy - 22;
    // 다른 사업장 백본(예: 서울, 태평): 사업장마다 상자 하나
    const tierBottom = tiers.WLC.length ? wlcBottom : (tiers.MM.length ? Y.MM + mmRows * (NH + ROWGAP) - ROWGAP : Y.BB + bbRows * (NH + ROWGAP) - ROWGAP);
    // 서울·태평 등: 아래 한 줄에 사업장 상자를 나란히
    const ry = tierBottom + 44;
    const colW = below.length ? (MW - 40 - 140) / below.length : 0;
    let belowRows = 0;
    below.forEach((g, i) => {
      g.y = ry; g.rows = 0;
      const x0 = 140 + i * colW + 10, x1 = 140 + (i + 1) * colW - 10;
      g.parts.forEach((p) => { p.y = g.y + g.rows * (NH + ROWGAP); g.rows += place(p.list, p.y, x0, x1, 200, Math.max(1, Math.floor((x1 - x0 + 14) / 174))); });
      belowRows = Math.max(belowRows, g.rows);
    });
    const remoteBottom = below.length ? ry + belowRows * (NH + ROWGAP) - ROWGAP + 12 : tierBottom;
    // 개발망: 서초 오른쪽. 백본 줄은 서초 백본 줄과, 개발 IN·OUT 줄은 서초 WLC IN·OUT 줄과 같은 높이
    let sideBottom = 0;
    if (side) {
      const sx0 = MW + 10, nx0 = sx0 + 104, nx1 = W - 14;
      let lastY = Y.BB;
      side.parts.forEach((p, i) => {
        const isBB = p.list[0].role === "BB";
        const ci = i - (side.parts[0].list[0].role === "BB" ? 1 : 0);
        p.y = isBB ? Y.BB : (wlcGroups[ci]?.y ?? (lastY + NH + ROWGAP + 24));
        const rows = place(p.list, p.y, nx0, nx1, 200, 2);
        lastY = p.y + (rows - 1) * (NH + ROWGAP);
      });
      side.x0 = sx0; side.top = Y.BB - 12; sideBottom = lastY + NH + 12;
    }
    const busY = Y.BB + bbRows * (NH + ROWGAP) - ROWGAP + 22;
    const levelOf = (d) => (d.placeholder ? "empty" : running && !devResult(d.id) ? "unknown" : devResult(d.id)?.status || "unknown");
    // 계층 라벨
    [["BB", mainSite && remoteSites.length ? `백본 · ${mainSite}` : "백본"], ["MM", "MM"]].forEach(([k, lab]) => {
      if (tiers[k].length) svg += `<text class="tier" x="0" y="${Y[k] + NH / 2 + 4}">${lab}</text>`;
    });
    wlcGroups.forEach((g) => { svg += `<text class="tier" x="0" y="${g.y + NH / 2 + 4}">${g.name ? `WLC ${esc(g.name)}` : "WLC 클러스터"}</text>`; });
    // 버스와 링크
    const bbs = tiers.BB.map((d) => pos[d.id]);
    const lower = [...tiers.MM.map((d) => [d, pos[d.id]])];
    if (bbs.length) {
      const xs = [...bbs.map((p) => p.x + p.w / 2), ...lower.map(([, p]) => p.x + p.w / 2)];
      if (tiers.WLC.length) xs.push(MW / 2 + 50);
      svg += `<path class="link" d="M${Math.min(...xs)} ${busY} H${Math.max(...xs)}"/>`;
      tiers.BB.forEach((d) => { const p = pos[d.id]; const bad = RANK[levelOf(d)] >= 3; svg += `<path class="link${bad ? " bad" : ""}" d="M${p.x + p.w / 2} ${p.y + NH} V${busY}"/>`; });
      // 같은 줄에 나란히 있는 백본끼리 연결(이중화)
      for (let i = 0; i + 1 < bbs.length; i++) {
        if (bbs[i].y === bbs[i + 1].y) svg += `<path class="link" d="M${bbs[i].x + bbs[i].w} ${bbs[i].y + NH / 2} H${bbs[i + 1].x}"/>`;
      }
      lower.forEach(([d, p]) => { const bad = RANK[levelOf(d)] >= 3; svg += `<path class="link${bad ? " bad" : ""}" d="M${p.x + p.w / 2} ${busY} V${p.y}"/>`; });
    }
    if (tiers.WLC.length) {
      let prevBottom = null;
      wlcGroups.forEach((g, gi) => {
        const ws = g.list.map((d) => pos[d.id]);
        const bx = Math.min(...ws.map((p) => p.x)) - 12, bw = Math.max(...ws.map((p) => p.x + p.w)) - bx + 12;
        const bh = g.rows * (NH + ROWGAP) - ROWGAP + 24;
        svg += `<rect class="cluster-box" x="${bx}" y="${g.y - 12}" width="${bw}" height="${bh}" rx="12"/>`;
        if (gi === 0 && bbs.length) svg += `<path class="link" d="M${MW / 2 + 50} ${busY} V${g.y - 12}"/>`;
        if (prevBottom !== null) svg += `<path class="link" d="M${bx + 24} ${prevBottom} V${g.y - 12}"/>`;
        prevBottom = g.y - 12 + bh;
      });
    }
    // 다른 사업장 백본 상자 + 본 사업장 백본과 잇는 점선(사업장 간 회선)
    let prevR = null;
    if (below.length) svg += `<text class="tier" x="0" y="${ry + NH / 2 + 4}">${below.map((g) => esc(g.name)).join(" · ")} 백본</text>`;
    below.forEach((g, gi) => {
      const ps = g.list.map((d) => pos[d.id]);
      const bx = Math.min(...ps.map((p) => p.x)) - 12, bw = Math.max(...ps.map((p) => p.x + p.w)) - bx + 12;
      const bh = g.rows * (NH + ROWGAP) - ROWGAP + 24;
      svg += `<rect class="site-box" x="${bx}" y="${g.y - 12}" width="${bw}" height="${bh}" rx="12"/>`;
      svg += `<text class="n-sub" x="${bx + 10}" y="${g.y - 16}">${esc(g.name)}</text>`;
      if (gi === 0 && bbs.length) svg += `<path class="link wan" d="M${Math.min(...bbs.map((p) => p.x)) - 30} ${busY} H${Math.min(...bbs.map((p) => p.x)) - 30} V${g.y - 12 + bh / 2} H${bx}"/>`;
      else if (prevR) svg += `<path class="link wan" d="M${prevR.x} ${prevR.y} H${bx}"/>`;
      for (let i = 0; i + 1 < ps.length; i++) if (ps[i].y === ps[i + 1].y) svg += `<path class="link" d="M${ps[i].x + ps[i].w} ${ps[i].y + NH / 2} H${ps[i + 1].x}"/>`;
      prevR = { x: bx + bw, y: g.y - 12 + bh / 2 };
    });
    // 개발망 상자(서초 오른쪽) + 서초 백본과 잇는 점선
    if (side) {
      svg += `<rect class="site-box" x="${side.x0}" y="${side.top}" width="${W - 4 - side.x0}" height="${sideBottom - side.top}" rx="12"/>`;
      side.parts.forEach((p) => { svg += `<text class="tier" x="${side.x0 + 12}" y="${p.y + NH / 2 + 4}">${esc(p.label)}</text>`; });
      const sbb = side.parts.find((p) => p.list[0].role === "BB");
      if (sbb && bbs.length) {
        const r = bbs.reduce((a, b) => (b.x + b.w > a.x + a.w ? b : a));
        svg += `<path class="link wan" d="M${r.x + r.w} ${r.y + NH / 2 + 8} H${side.x0}"/>`;
      }
      // 개발망 안: 백본끼리, 그리고 백본 → 개발 IN·OUT
      side.parts.forEach((p) => { const ps = p.list.map((d) => pos[d.id]);
        for (let i = 0; i + 1 < ps.length; i++) if (ps[i].y === ps[i + 1].y) svg += `<path class="link" d="M${ps[i].x + ps[i].w} ${ps[i].y + NH / 2} H${ps[i + 1].x}"/>`; });
      if (sbb && side.parts.length > 1) {
        const p0 = pos[sbb.list[0].id];
        const last = side.parts[side.parts.length - 1];
        const xv = p0.x - 12;
        svg += `<path class="link" d="M${p0.x} ${p0.y + NH / 2} H${xv} V${pos[last.list[0].id].y + NH / 2}"/>`;
        side.parts.filter((p) => p !== sbb).forEach((p) => { const q = pos[p.list[0].id]; svg += `<path class="link" d="M${xv} ${q.y + NH / 2} H${q.x}"/>`; });
      }
    }
    // 노드
    devs.forEach((d) => {
      const p = pos[d.id]; if (!p) return;
      const r = devResult(d.id); const lvl = levelOf(d); const m = r?.metrics || {};
      const flag = lvl === "ok" || lvl === "empty" ? "" : LV[lvl];
      const busy = running && prog[d.id] && !["완료", "실패"].includes(prog[d.id]);
      const sub = busy ? prog[d.id] : d.host;
      const credMissing = r && !r.connected && r.checks.some((c) => c.source === "credential");
      const vals = d.placeholder ? "설정에서 IP 입력" : r && r.connected ? `CPU ${partialResource(r, "cpu") ? "일부 수집" : (m.cpu ?? "-") + "%"}  MEM ${partialResource(r, "mem") ? "일부 수집" : (m.mem ?? "-") + "%"}` : (r ? (credMissing ? "계정 미입력" : "접속 실패") : "");
      // 다른 사업장 상자 안에서는 사업장 이름(예: '개발망 ')을 빼고 표시
      const devSite = fixedDevs()[0]?.dev_site;
      const short = devSite && d.site === devSite && d.name.startsWith(d.site + " ") ? d.name.slice(d.site.length + 1) : d.name;
      const TX = 56;   // 글자 시작(왼쪽은 장비 그림)
      const room = (p.w - TX - (flag ? 34 : 10)) / 13.5;   // 이름 칸(한글 한 글자 ≈ 13.5px)
      const nm = fitName(short, room);
      svg += `<g class="node" data-level="${lvl}" data-dev="${esc(d.id)}" tabindex="0" role="button" aria-label="${esc(d.name)} ${LV[lvl] || "IP 미입력"}">
        ${lvl === "crit" ? `<rect class="pulse" x="${p.x}" y="${p.y}" width="${p.w}" height="${NH}" rx="9"/>` : ""}
        <rect class="body" x="${p.x}" y="${p.y}" width="${p.w}" height="${NH}" rx="9"/>
        <rect class="bar-s" x="${p.x}" y="${p.y + 8}" width="4" height="${NH - 16}" rx="2"/>
        ${busy ? `<rect class="scan" x="${p.x}" y="${p.y}" width="${p.w}" height="${NH}" rx="9"><animate attributeName="opacity" values=".05;.25;.05" dur="1.2s" repeatCount="indefinite"/></rect>` : ""}
        ${deviceArt(deviceKind(d), p.x + 9, p.y + 5, 42, NH - 9)}
        <text class="n-name" x="${p.x + TX}" y="${p.y + 20}">${esc(nm)}</text>
        <text class="n-flag" x="${p.x + p.w - 10}" y="${p.y + 20}" text-anchor="end">${esc(flag)}</text>
        <text class="n-sub" x="${p.x + TX}" y="${p.y + 35}">${esc(sub)}</text>
        <text class="n-val" x="${p.x + TX}" y="${p.y + 48}">${esc(vals)}</text>
      </g>`;
    });
    // Carry the existing diagram's bus and cluster attachments into the
    // editable area view without inventing pairwise physical links.
    const network=[];
    const attach=(id,kind,devices)=>{const members=[...new Set(devices.map(d=>d.id))];if(members.length>1)network.push({id,kind,members});};
    const redundancy=(id,devices)=>devices.slice(1).forEach((d,i)=>{
      if(pos[devices[i].id]?.y===pos[d.id]?.y)attach(id+"-"+i,"pair",[devices[i],d]);
    });
    redundancy("main-bb",tiers.BB);
    if(tiers.BB.length)attach("main-bus","bus",[...tiers.BB,...tiers.MM,...tiers.WLC]);
    else attach("main-clusters","bus",tiers.WLC);
    wlcGroups.forEach((g,i)=>attach("main-wlc-"+i,"bus",g.list));
    let wan=tiers.BB;
    below.forEach((g,i)=>{
      redundancy("backbone-"+i,g.list);
      if(wan.length)attach("wan-"+i,"wan",[...wan,...g.list]);
      wan=g.list;
    });
    if(side){
      const sideBackbone=side.parts.find(p=>p.list[0].role==="BB")?.list||[];
      side.parts.forEach((p,i)=>redundancy("side-"+i,p.list));
      if(sideBackbone.length){
        attach("dev-wan","wan",[...tiers.BB,...sideBackbone]);
        attach("dev-bus","bus",side.list);
      }
    }
    if (!legacyTopology && !REMOTE && !historicalRun() && window.NetcheckTopology?.paint(el,S.st?.config,
      S.st?.config?.devices || [],async (topology,expected)=>{
        const res=await api("/api/config",{action:"topology_save",topology,expected});
        // Discard state reads started before this acknowledged write.
        S.stateRequest=(S.stateRequest||0)+1;
        S.st.config=res.config;
        return res.config;
      },openDrawer,()=>{legacyTopology=true;renderTopo();},network,id=>devResult(id)?.status,S.run?.id)) return;
    const mainBottom = tiers.WLC.length ? wlcBottom : (tiers.MM.length ? Y.MM + mmRows * (NH + ROWGAP) : Y.BB + bbRows * (NH + ROWGAP));
    const H = Math.max(mainBottom, remoteBottom, sideBottom) + 8;
    $(".hero")?.classList.toggle("wide", !!side);
    el.innerHTML = `<div class="map-scope">장비 소속과 역할에 따른 자동 배치</div>
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet">${svg}</svg>`;
    el.querySelector("svg").dataset.topologyRelations=JSON.stringify(network);
    if (legacyTopology && !REMOTE && !historicalRun()) {
      const back=document.createElement("button");back.type="button";back.textContent="편집 가능한 구성도";
      back.onclick=()=>{legacyTopology=false;renderTopo();};el.prepend(back);
    }
    $$(".node", el).forEach((n) => {
      const open = () => (n.dataset.dev.startsWith("fixed-") ? switchTab("settings") : openDrawer(n.dataset.dev));
      n.addEventListener("click", open);
      n.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } });
    });
  }

  // ------------------------------------------------------------------ 장비 현황
  function partialResource(device, key) {
    const checkKey = key === "mem" ? "memory" : key;
    const field = key === "mem" ? "free_ratio" : "1m";
    return Number.isFinite(device?.metrics?.[key]) && (device[`missing_${key}_slots`]?.length
      || device.checks?.some(c => c.key === checkKey && c.recovery_pending?.length)
      || device.metrics[`${key}_detail`]?.slots?.some(s => s[field] == null));
  }

  function meter(val, warn, crit, label, storedLevel, partial = false) {
    if (partial) return `<div class="meter na"><div class="meter-top"><span>${label}</span><b>일부 수집</b></div><div class="meter-track"></div></div>`;
    if (val == null) return `<div class="meter na"><div class="meter-top"><span>${label}</span><b>-</b></div><div class="meter-track"></div></div>`;
    const hasLimits = Number.isFinite(warn) && Number.isFinite(crit);
    const cls = hasLimits ? (val >= crit ? "crit" : val >= warn ? "warn" : "")
      : (["warn", "crit"].includes(storedLevel) ? storedLevel : "");
    return `<div class="meter"><div class="meter-top"><span>${label}</span><b>${val}%</b></div>
      <div class="meter-track"><div class="meter-fill ${cls}" style="width:${Math.min(100, val)}%"></div>
      ${hasLimits ? `<span class="meter-tick" style="left:${warn}%" title="주의 ${warn}%"></span><span class="meter-tick" style="left:${crit}%" title="장애 ${crit}%"></span>` : ""}</div></div>`;
  }

  async function loadRecent(run) {
    S.recentTrends = null;
    let data;
    try {
      data = await api(`/api/trends?run=${run.id}&last=24`);
    } catch {
      data = false;
    }
    if (S.run !== run) return;
    S.recentTrends = data;
    for (const row of $$("#tab-devices .row[data-dev]")) {
      const cell = $(".spark-col", row);
      if (cell) cell.innerHTML = spark(row.dataset.dev);
    }
  }

  // Keep each measured stretch separate. Zero is a reading, a null is a break.
  function trendLine(pts, key, x, y, cls, radius) {
    let line = "", segment = [];
    const flush = () => {
      if (segment.length === 1) {
        const [cx, cy] = segment[0];
        line += `<circle class="${cls} single" cx="${cx}" cy="${cy}" r="${radius}"/>`;
      } else if (segment.length) {
        line += `<polyline class="${cls}" points="${segment.join(" ")}"/>`;
      }
      segment = [];
    };
    pts.forEach((p, i) => {
      if (Number.isFinite(p[key])) segment.push([x(i).toFixed(1), y(p[key]).toFixed(1)]);
      else {
        flush();
        const partial = p[`${key}_partial`];
        if (Number.isFinite(partial)) {
          line += `<circle class="${cls} partial" cx="${x(i)}" cy="${y(partial)}" r="${radius + 1}"><title>일부 수집 ${partial}%</title></circle>`;
        }
      }
    });
    flush();
    return line;
  }

  function spark(id) {
    if (S.recentTrends === false) return '<span class="spark-note">추이 조회 실패</span>';
    if (S.recentTrends == null) return `<span class="spark-note">${S.run ? "조회 중" : "첫 점검 전"}</span>`;
    const pts = S.recentTrends?.[id] || [];
    if (!pts.length) return '<span class="spark-note">기록 없음</span>';
    const W = 120, H = 34;
    const x = i => pts.length === 1 ? W / 2 : 3 + i * (W - 6) / (pts.length - 1);
    const y = v => H - 4 - (Math.min(100, v) / 100) * (H - 7);
    const dots = pts.map((p, i) => RANK[p.status] >= 2
      ? `<circle class="${p.status === "crit" ? "dot-bad" : "dot-warn"}" cx="${x(i)}" cy="${H - 2}" r="2"/>` : "").join("");
    const available = pts.some(p => [p.cpu, p.mem, p.cpu_partial, p.mem_partial].some(Number.isFinite));
    if (!available) return '<span class="spark-note">측정값 없음</span>';
    return `<svg class="spark" viewBox="0 0 ${W} ${H}" role="img" aria-label="최근 ${pts.length}회 CPU·메모리 추이">
      ${trendLine(pts, "mem", x, y, "l-mem", 1.8)}${trendLine(pts, "cpu", x, y, "l-cpu", 1.8)}${dots}</svg>`;
  }


  $("#deviceSearch").addEventListener("input", () => {
    S.previousDeviceSearch = "";
    renderDevices();
  });
  $("#clearSearch").addEventListener("click", () => {
    S.previousDeviceSearch = "";
    $("#deviceSearch").value = "";
    renderDevices();
    $("#deviceSearch").focus();
  });
  $("#tab-devices").addEventListener("click", event => {
    const restore = event.target.closest("#restoreDeviceSearch");
    if (restore || event.target.closest("#clearDeviceFilter")) {
      if (restore) $("#deviceSearch").value = S.previousDeviceSearch;
      S.previousDeviceSearch = "";
      S.deviceFilter = null;
      renderDevices();
      $(restore ? "#deviceSearch" : ".tabs [data-tab=devices]").focus();
      return;
    }
    const step = event.target.closest("[data-setup]")?.dataset.setup;
    if (REMOTE || !step) return;
    switchTab("settings");
    if (step === "add") $("#addDev").click();
    else {
      $("#portableConfig").scrollIntoView({block:"center"});
      $("#portableFile").focus({preventScroll:true});
    }
  });

  function issueText(r) {
    if (!r) return `<span class="okline">아직 점검하지 않았습니다</span>`;
    const checks = displayChecks(r);
    const bad = checks.filter((c) => RANK[c.level] >= 1).sort((a, b) => RANK[b.level] - RANK[a.level]);
    const count = level => checks.filter(c => c.level === level).length;
    if (!bad.length) {
      const parts = [["정상", count("ok")], ["참고", count("info")], ["제외", count("excluded")]];
      const text = parts.filter(([,n]) => n).map(([label,n]) => label + " " + n).join(" · ");
      return `<span class="okline">${text || "점검 결과 없음"}</span>`;
    }
    const t = (c) => { const o = c.logs?.find((x) => x.ts)?.ts; return o ? ` <span class="when-inline" title="장비 로그의 발생 시각">🕒${dayHms(o)}</span>` : c.since ? ` <span class="when-inline" title="처음 발견한 점검">🕒${hm(c.since)} 발견</span>` : ""; };
    return bad.slice(0, 2).map((c) => `<b>${esc(c.label)}</b> ${esc(c.summary)}${t(c)}`).join("<br>") + (bad.length > 2 ? ` 외 ${bad.length - 2}건` : "") +
      (count("excluded") ? ` · 제외 ${count("excluded")}` : "");
  }

  // Readiness is a projection, never authorization to connect or change an account.
  function renderReadiness() {
    const devices = S.st.config.devices;
    const active = devices.filter(d => d.enabled && d.host);
    const excluded = devices.length - active.length;
    const selected = S.run;
    const summary = $("#nextRoster summary"), roster = $("#nextRoster");
    const show = !historicalRun() && (selected || excluded);
    $("#fleetTools").hidden = !selected && !devices.length;
    $("#fleetScope").textContent = selected
      ? `${S.runSelection ? "이전 결과" : selected.trigger === "device-recheck" ? "단독 재점검" : historicalRun() ? "선택한 점검" : "최근 점검"} #${selected.id} · ${selected.summary?.total_devices ?? Object.keys(selected.devices || {}).length}대`
        + (!active.length && selected.started ? ` · 측정 ${full(selected.started)}` : "")
        + (selected.trigger === "device-recheck" ? "" : " · 전체 영역")
      : failedFleetDetail() ? "장비별 상세 조회 실패" : `첫 점검 대상 ${active.length}대`;
    roster.hidden = !show;
    const local = !REMOTE && !S.st.engine.demo;
    const current = currentAccounts();
    const stateFor = d => {
      if (!d.enabled || !d.host) return ["unknown", "점검 대상 제외"];
      if (!local) return ["unknown", "점검 대상"];
      if (S.offlineMessage) return ["unknown", "연결 확인 중"];
      const info = deviceReadiness(d, current);
      if (needsFleetReview(d.id)) return ["warn", "인증 실패 · 전체 재점검 필요"];
      if (info.review) return ["warn", info.rejected ? "계정 확인 필요 · 인증 실패" : "계정 확인 필요"];
      return info.ready ? ["ok", "점검 준비 완료"] : ["unknown", "계정 상태 미확인"];
    };
    const statuses = new Map(devices.map(d => [d.id, stateFor(d)]));
    if (show) {
      const missing = active.filter(d => statuses.get(d.id)[0] === "warn").length;
      const title = [selected && `다음 점검 ${active.length}대`, missing && `계정 확인 필요 ${missing}대`,
        excluded && `제외 ${excluded}대`].filter(Boolean).join(" · ");
      if (summary.textContent !== title) summary.textContent = title;
      const list = $("#nextRoster ul");
      const rows = devices.filter(d => selected || !d.enabled || !d.host).map(d => {
        const [level, label] = statuses.get(d.id);
        return `<li><span>${esc(d.name)} · ${esc(d.host)}</span><span class="badge ${level}">${label}</span></li>`;
      }).join("") || "<li>등록된 장비가 없습니다.</li>";
      if (list.innerHTML !== rows) list.innerHTML = rows;
    }
    if (!selected) for (const node of $$("#deviceList [data-ready]")) {
      const [level, label] = statuses.get(node.dataset.ready) || ["unknown","설정 확인 필요"];
      node.className = "badge " + level;
      node.textContent = label;
    }
  }

  function recheckNote(d) {
    const result = S.st?.account_rechecks?.[d.id];
    if (!result || !S.run || S.run.id !== S.latestId || S.run.trigger === "device-recheck" ||
        !(result.id > S.run.id) || !Number.isFinite(result.started) || d.connected !== false ||
        !d.checks?.some(c => c.key === "ssh" && ["auth", "exception_auth"].includes(c.source))) return "";
    const current = S.st.config.devices.find(row => row.id === d.id && row.enabled);
    if (!sameEndpoint(d, current)) return "";
    return `<span class="recheck-success">${hm(result.started)} 재점검 · 접속 성공</span>`;
  }
  function renderDevices() {
    const el = $("#deviceList");
    renderReadiness();
    // Saved rows are the evidence for the selected totals, including the newest run.
    // The live roster still drives the map and all actions against actual devices.
    const all = devicesOrdered(!!S.run);
    const filtered = S.run && S.deviceFilter;
    $$("#verdictStats [data-status]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.status === filtered)));
    const matches = filtered ? all.filter(d => d.status === filtered) : all;
    const query = ($("#deviceSearch").value || "").trim().toLowerCase();
    const devs = query ? matches.filter(d => [d.name, d.host].some(value =>
      String(value || "").toLowerCase().includes(query))) : matches;
    $("#searchTools").hidden = !all.length && !query;
    $("#clearSearch").hidden = !query;
    $("#searchCount").textContent = query ? `검색 결과 ${devs.length}대` : "";
    // A map area never narrows the saved run. Use only recorded site names here.
    const oneSite = filtered && matches[0]?.site && matches.every(d => d.site === matches[0].site);
    const subset = filtered && S.run.trigger !== "device-recheck" ? `전체 ${all.length}대 중 ` : "";
    const filterBar = filtered ? `<div class="status-selection"><strong>${subset}${LV[filtered]} ${matches.length}대${oneSite ? " · " + esc(matches[0].site) : ""}</strong>
      <button class="btn small" id="clearDeviceFilter">${query ? "상태 필터 해제" : `전체 ${all.length}대 보기`}</button>
      ${S.previousDeviceSearch ? `<button class="btn small" id="restoreDeviceSearch" title="${esc(S.previousDeviceSearch)}">${esc(fitName(S.previousDeviceSearch, 15))} 검색 복원</button>` : ""}</div>` : "";
    if (query && !devs.length && (all.length || S.run)) {
      el.innerHTML = filterBar + '<p class="empty">검색 조건에 맞는 장비가 없습니다.</p>';
      return;
    }
    if (filtered && !devs.length) {
      el.innerHTML = filterBar + '<p class="note">이 회차에는 해당 상태의 장비가 없습니다.</p>';
      return;
    }
    if (!devs.length && S.run) {
      el.innerHTML = '<div class="empty">이 회차에 점검한 장비가 없습니다.</div>';
      return;
    }
    if (!devs.length) {
      const registered = S.st.config.devices.length;
      const title = registered ? `등록 ${registered}대 · 점검 대상 0대` : "점검할 장비를 등록하세요";
      const actions = registered
        ? '<button class="btn primary" data-goto="settings">점검 대상 확인</button>'
        : '<button class="btn primary" data-setup="add">장비 추가</button><button class="btn" data-setup="import">설정 불러오기</button>';
      el.innerHTML = `<div class="empty setup-empty"><b>${title}</b>${REMOTE ? "점검 PC에서 설정을 확인하세요." :
        (registered ? "설정에서 장비별 접속 정보를 확인하고 ‘다음 점검’ 스위치를 켜세요." : "기존 설정 파일(.nccfg)을 불러오거나 장비를 직접 추가할 수 있습니다.") +
        '<div class="actions">'+actions+'</div>'}</div>`;
      return;
    }
    const th = S.run ? (S.run.summary?.thresholds || {}) : S.st.config.thresholds;
    const head = `<div class="row head"><span>상태</span><span>장비</span><span>CPU</span><span>메모리</span><span class="up-col">가동시간</span><span>확인할 내용</span>
      <span class="spark-col">최근 24회 추이<span class="spark-key"><span>CPU</span><span>메모리</span></span></span><span></span></div>`;
    // 섹션: 백본 / MM / WLC(클러스터별: WLC IN, WLC OUT …)
    // 백본은 사업장별(기본 사업장 먼저, 예: 서초 → 서울 → 태평)
    const mainSite = mainSiteOf(devs);
    const bbSites = [...new Set(devs.filter((d) => d.role === "BB").map((d) => (!d.site || d.site === mainSite) ? "" : d.site))];
    const sections = bbSites.map((x) => ["BB", x]);
    sections.push(["MM", ""]);
    [...new Set(devs.filter((d) => d.role === "WLC").map((d) => d.cluster || ""))].forEach((c) => sections.push(["WLC", c]));
    const legacy = S.run && !S.run.summary?.thresholds ? '<p class="note">점검 당시 임계값이 저장되지 않아 당시 항목별 판정을 표시합니다.</p>' : "";
    const prior = S.run && failedFleetDetail()
      ? `<p class="note">이전 결과 #${S.run.id} · ${full(S.run.started)} 측정</p>` : "";
    el.innerHTML = prior + filterBar + legacy + sections.map(([role, cl]) => {
      const list = devs.filter((d) => d.role === role && (role === "MM" || (role === "WLC" ? (d.cluster || "") === cl
        : ((!d.site || d.site === mainSite) ? "" : d.site) === cl))); if (!list.length) return "";
      const model = role === "WLC" ? (list.map((d) => d.metrics?.model).find(Boolean) || "") : "";
      const rows = list.map((d) => {
        const r = S.run ? d : null; const m = r?.metrics || {}; const lvl = r?.status || "unknown";
        return `<button class="row" data-dev="${esc(d.id)}">
          <span class="badge-col">${r ? `<span class="badge ${lvl}">${LV[lvl]}</span>` : `<span class="badge unknown" data-ready="${esc(d.id)}">점검 대기</span>`}</span>
          <span class="name-col"><div class="name">${esc(d.name)}</div><div class="ip">${esc(d.host)}</div>${recheckNote(d)}</span>
          ${meter(m.cpu, th.cpu_warn, th.cpu_crit, "CPU", r?.checks?.find(c => c.key === "cpu")?.level, partialResource(r, "cpu"))}
          ${meter(m.mem, th.mem_warn, th.mem_crit, "메모리", r?.checks?.find(c => c.key === "memory")?.level, partialResource(r, "mem"))}
          <span class="up up-col">${fmtUp(m.uptime)}</span>
          <span class="issue">${issueText(r)}</span>
          <span class="spark-col">${spark(d.id)}</span>
          <span class="chev" aria-hidden="true">›</span>
        </button>`;
      }).join("");
      const breakdown = !S.run ? "" : ["crit","warn","unknown","ok"].map(level => {
        const n = list.filter(d => d.status === level).length;
        return n ? `<span class="group-count ${level}">${LV[level]} ${n}</span>` : "";
      }).join("");
      const title = role === "WLC" && cl ? `WLC ${esc(cl)} 클러스터`
        : role === "BB" ? (cl ? `${esc(cl)} 백본` : (mainSite && bbSites.length > 1 ? `${esc(mainSite)} 백본` : ROLE[role])) : ROLE[role];
      const bbHint = role === "BB" ? (list.some((d) => d.platform === "aos-s") ? "ArubaOS-Switch: show cpu · show system(메모리) · 포트 · LACP · OSPF · VRRP · 전원/팬 · 로그" : ROLE_HINT.BB) : ROLE_HINT[role];
      return `<div class="group"><div class="group-head"><h2>${title}</h2><span class="hint">${list.length}대${model ? ` · ${esc(model)}` : ""}</span>${breakdown}
        <details class="check-scope"><summary>점검 항목</summary>${esc(bbHint)}</details></div>
        <div class="rows">${head}${rows}</div></div>`;
    }).join("");
    $$(".row[data-dev]", el).forEach((b) => b.addEventListener("click", () => openDrawer(b.dataset.dev, !!S.run)));
    if (!S.run) renderReadiness();
  }

  // ------------------------------------------------------------------ 클러스터
  function renderCluster() {
    const el = $("#tab-cluster");
    const s = S.run?.summary;
    const overview = S.run?.cluster_overview;
    const members = [...(s?.cluster || [])];
    const observed = new Set(members.map(m => m.id));
    for (const d of Object.values(S.run?.devices || {})) {
      if (d.role === "WLC" && !observed.has(d.id)) {
        members.push({id:d.id, name:d.name, ip:d.host, cluster:d.cluster});
      }
    }
    if (!members.length) { el.innerHTML = `<div class="empty"><b>클러스터 정보가 없습니다</b>WLC를 등록하고 점검하면 MM 보고 상태, 클러스터 멤버십, Client 분배를 함께 보여 줍니다.</div>`; return; }
    // 클러스터(IN/OUT 등)별로 따로 표시
    const names = [...new Set(members.map((m) => m.cluster || ""))];
    const info = new Map((s.clusters || []).map((c) => [c.name, c]));
    const count = value => Number.isInteger(value) && value >= 0;
    const mmLabels = {unregistered:"MM 미등록", excluded:"MM 점검 제외",
      missing:"관리 목록에 없음", unavailable:"확인 불가", not_checked:"이번 회차 미점검"};
    const observedCount = (rows, field, success) => {
      if (field === "mm_status" && rows[0]?.mm_coverage && rows.every(m => m.mm_coverage === rows[0].mm_coverage))
        return esc(mmLabels[rows[0].mm_coverage] || "확인 불가");
      const known = rows.filter(m => m[field] && m[field] !== "-");
      const unreported = field === "state" ? rows.filter(m => m.state_unreported).length : 0;
      const gap = rows.length - known.length - unreported;
      if (!known.length && !unreported) return "확인 불가";
      const notes = [unreported && `상태 미제공 ${unreported}대`, gap && `확인 불가 ${gap}대`].filter(Boolean);
      if (!known.length) return `<small>${notes.join(" · ")}</small>`;
      return `${known.filter(m => m[field] === success).length}<small> / ${known.length}대${notes.map(n => " · " + n).join("")}</small>`;
    };
    const reason = (r) => {
      if (!r || !RANK[r.status]) return "";
      const issues = displayChecks(r).filter(c => RANK[c.level] > 0);
      const port = issues.length === 1 && issues[0].key === "port" && issues[0].items?.[0];
      if (port?.target && port.delta > 0) {
        const more = issues[0].items.length - 1;
        return `${esc(port.target)} 링크 +${esc(port.delta)}${more ? ` 외 ${more}개 포트` : ""}`;
      }
      return issueText(r);
    };
    const block = (name) => {
      const ms = members.filter((m) => (m.cluster || "") === name);
      const ci = info.get(name) || {};
      const standalone = overview?.standalone.includes(name) ?? ci.standalone;
      const total = overview?.totals[name];
      const mismatch = overview?.mismatches?.[name];
      const distribution = overview?.distribution?.[name];
      const conflict = overview?.conflicts?.[name];
      const sourceChange = overview?.source_changes?.[name];
      const leader = ci.leader || ms.find((m) => m.role === "Leader")?.name;
      const source = ci.membership_source && ci.load_source && ci.membership_source !== ci.load_source
        ? `멤버 조회 ${ci.membership_source} · 분배 조회 ${ci.load_source}`
        : ci.source ? `수집 ${ci.source}` : "";
      const mmGap = ms.some(m => m.mm_coverage === "unavailable");
      const measured = ms.filter(m => count(m.active)).length;
      // Compare each series on one scale within this cluster. A missing
      // standby reading must not erase a valid active count (or vice versa).
      const samples = ms.flatMap(m => [m.active, m.standby]).filter(count);
      const maxC = samples.length ? Math.max(...samples) : null;
      const series = (name, value, partial) => {
        const known = count(value);
        const width = known && maxC ? value * 100 / maxC : 0;
        const bar = known ? `<i style="width:${width}%"></i>` : "";
        return `<div class="client-series ${name.toLowerCase()}${known ? "" : " unavailable"}">
          <span>${name}</span><span class="client-track" aria-hidden="true">${bar}</span>
          <b>${known ? num(value) : partial ? "미수집" : "확인 불가"}</b></div>`;
      };
      const model = ci.model || ms.find((m) => m.model)?.model || "";
      const rows = ms.map((m) => {
        const a = m.active, sb = m.standby;
        const r = S.run.devices[m.id], details = reason(r);
        const status = r?.status || "unknown";
        const base = `<tr data-dev="${esc(m.id)}" style="cursor:pointer">
          <td><button class="cluster-device" type="button">${esc(m.name)} <span>상세 보기</span></button>
            <div class="ip mono">${esc(m.ip)}${m.model ? ` · ${esc(m.model)}` : ""}</div></td>
          <td><span class="badge ${status}">${r ? LV[status] : "기록 없음"}</span>
            ${details ? `<div class="cluster-issue">${details}</div>` : ""}</td>`;
        if (standalone) return base + "</tr>";
        return `${base}
          <td>${esc(m.mm_status || mmLabels[m.mm_coverage] || "확인 불가")}${m.config_state && m.config_state !== "UPDATE SUCCESSFUL" ? `<div class="note">${esc(m.config_state)}</div>` : ""}</td>
          <td>${esc(m.state || (m.state_unreported ? "멤버 등록 확인 · 연결 상태 미제공" : "확인 불가"))}${m.role ? ` <span class="note">(${esc(m.role)})</span>` : ""}</td>
          <td>${esc(m.conn || "-")}</td>
          <td><div class="cbar">${series("Active", a, m.partial_load)}${series("Standby", sb, m.partial_load)}</div></td>
        </tr>`;
      }).join("");
      if (standalone) {
        return `<div class="group"><div class="group-head"><h2>${esc(name)} 컨트롤러</h2>
          <span class="hint">${ms.length}대${model ? ` · ${esc(model)}` : ""} · 단독 운영(MM 관리 밖, 클러스터 없음) — CPU·메모리·로그·VRRP·RADIUS 등 장비 점검만 합니다</span></div>
          <div class="table-scroll" role="region" aria-label="${esc(name)} 컨트롤러 상태 표" tabindex="0"><table class="grid"><thead><tr><th>WLC</th><th>상태 및 원인</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
      }
      return `<div class="group"><div class="group-head"><h2>${name ? `WLC ${esc(name)} 클러스터` : "WLC 클러스터"}</h2>
          <span class="hint">${ms.length}대${model ? ` · ${esc(model)}` : ""}${source ? ` · ${esc(source)}` : ""}</span></div>
        ${typeof sourceChange === "string" ? `<p class="cluster-coverage">${esc(sourceChange)}</p>` : ""}
        <div class="cluster-top">
          <div class="stat"><div class="k">Active Client</div><div class="v">${count(total) ? num(total) + "<small> 명</small>" : "확인 불가"}${measured < ms.length ? `<small> · ${measured}/${ms.length}대 수집</small>` : ""}</div></div>
          <div class="stat"><div class="k">클러스터 연결</div><div class="v">${observedCount(ms, "state", "CONNECTED")}</div></div>
          <div class="stat"><div class="k">MM 보고 Up</div><div class="v">${observedCount(ms, "mm_status", "Up")}</div></div>
          <div class="stat"><div class="k">Leader</div><div class="v" style="font-size:18px">${typeof conflict === "string" ? "역할 확인 필요" : esc(leader || "확인 불가")}</div></div>
        </div>
        ${typeof conflict === "string" ? `<p class="cluster-coverage partial">${esc(conflict)}</p>` : ""}
        ${typeof distribution === "string" ? `<p class="cluster-coverage partial">${esc(distribution)}</p>` : ""}
        ${typeof mismatch === "string" ? `<p class="cluster-coverage partial">${esc(mismatch)} · Client 분배를 확인할 수 없습니다. 다시 점검하세요.</p>` : ""}
        ${mmGap ? '<p class="cluster-coverage partial">MM 보고 확인 불가 · WLC 상태는 직접 점검과 클러스터 연결 결과를 기준으로 표시합니다. 이전 장애는 복구가 확인될 때까지 유지합니다.</p>' : ""}
        <div class="table-scroll" role="region" aria-label="${esc(name || "WLC")} 클러스터 상태 표" tabindex="0"><table class="grid"><thead><tr><th>WLC</th><th>상태 및 원인</th><th>MM 보고</th><th>클러스터</th><th>Connection-Type</th>
          <th>Client 분배 (명) <span class="client-scale">${maxC == null ? "측정값 없음" : maxC ? `0 – ${num(maxC)}` : "측정값 0명"}</span></th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
    };
    const soloN = overview?.standalone.length;
    el.innerHTML = (overview?.label ? `<p class="cluster-coverage${overview.missing.length || Object.keys(overview.distribution || {}).length ? " partial" : ""}">${esc(overview.coverage_label ?? overview.label)}${soloN ? ` · 단독 운영 ${soloN}개 묶음 제외` : ""}</p>` : "")
      + names.map(block).join("")
      + `<div class="legend"><span>MM 수집 · ${esc(s.mm_source || "-")}</span></div>`;
    $$("tr[data-dev]", el).forEach((tr) => tr.addEventListener("click", () => openDrawer(tr.dataset.dev, true)));
  }

  // ------------------------------------------------------------------ 이력
  $("#historyRunsBtn").addEventListener("click", () => {
    S.historyVrrp = false;
    renderHistory();
  });
  $("#historyVrrpBtn").addEventListener("click", () => {
    S.historyVrrp = true;
    renderHistory();
  });
  $("#vrrpBadge").addEventListener("click", async () => {
    S.historyVrrp = true;
    S.vrrpOpening = true;
    switchTab("history");
    $("#historyVrrpBtn").focus();
    $("#tab-history").scrollIntoView({block:"nearest"});
    await loadVrrp("open", 0);
    S.vrrpOpening = false;
    if (S.tab === "history" && S.historyVrrp) renderHistory();
  });

  function emptyHistory(now) {
    const last = S.st.latest_history || S.run;
    if (!last) return '<div class="empty"><b>이력이 아직 없습니다</b>첫 점검을 마치면 장비별 결과가 여기에 표시됩니다.</div>';
    const days = Math.floor((now - last.started) / 86400);
    const scope = last.trigger === "device-recheck" ? "단독 재점검" : "전체 점검";
    return `<div class="empty"><b>${days >= 2 ? "최근 48시간 동안 점검 기록이 없습니다" : "장비별 점검 기록이 없습니다"}</b>
      마지막 ${scope} ${days >= 2 ? days + "일 전 · " : ""}${full(last.started)}</div>`;
  }

  function archivePanel() {
    const a = S.archive;
    const values = a?.draft || a;
    const list = (a?.runs || []).map(r => `<button type="button" class="btn small" data-older-run="${r.id}"
      aria-pressed="${r.id === S.run?.id}">${r.inGrid ? "최근 표 · " : ""}회차 #${r.id} 보기 · ${full(r.started)} · ${r.trigger === "device-recheck" ? "단독 1대" : "전체"} · ${LV[r.overall]}</button>`).join("");
    const filtered = a?.day || a?.run;
    const message = filtered
      ? (list ? "검색 결과에서 회차를 선택하면 보고서 대상이 바뀝니다." : "조건에 맞는 점검이 없습니다. 날짜와 회차 번호를 확인하세요.")
      : (list ? "최근 표에 없는 점검입니다. 회차를 선택하면 보고서 대상이 바뀝니다." : "최근 표 외에 보관된 점검이 없습니다.");
    return `<p><button class="btn small" data-find-history aria-expanded="${!!a}">${a ? "이전 점검 접기" : "이전 점검 찾기"}</button></p>${a ? `
      <p class="note">날짜나 회차 번호를 입력하면 최근 표를 포함한 전체 이력에서 찾습니다.</p>
      <form class="archive-search" data-search-history>
        <label>점검 날짜<input type="date" class="input" name="day" value="${esc(values.day)}"></label>
        <label>회차 번호<input type="text" inputmode="numeric" pattern="[1-9][0-9]*" maxlength="19" class="input" name="run" value="${esc(values.run)}" placeholder="예) 105"></label>
        <button class="btn small primary" type="submit">검색</button>
        <button class="btn small" type="button" data-clear-search>전체 보기</button>
      </form>
      <p class="note" role="status">${a.loading ? "찾는 중…" : a.error ? "이전 점검을 불러오지 못했습니다. 다시 검색하세요." : message}</p>
      <div class="older-runs">${list}${a.more ? `<button type="button" class="btn small" data-more-history ${a.loading ? "disabled" : ""}>이전 점검 더 보기</button>` : ""}</div>` : ""}`;
  }

  async function findHistory(recent, day = "", run = "", more = false, refreshing = false) {
    const prior = more ? S.archive.runs : [];
    const draft = (more || refreshing) ? S.archive.draft : null;
    const query = S.archive = {day, run, draft, loading:true, runs:prior, more};
    renderHistory();
    // At most 48 runs are already visible. Read one extra unseen record
    // for paging, even if the machine clock changed between two runs.
    const filtered = !!(day || run);
    const params = new URLSearchParams({limit: String(49 + (filtered ? 0 : recent.size))});
    if (more) params.set("before", String(prior[prior.length - 1].id));
    if (day) {
      const start = new Date(day + "T00:00:00");
      params.set("since", String(start.getTime()/1000));
      start.setDate(start.getDate()+1);
      params.set("until", String(start.getTime()/1000));
    }
    if (run) params.set("run", run);
    try {
      const runs = await api("/api/runs?" + params);
      // Browsing the archive avoids duplicates. A search covers every run,
      // including those already in the grid, without changing the selection.
      const matches = filtered ? runs : runs.filter(r => !recent.has(r.id));
      query.runs = prior.concat(matches.slice(0,48).map(r => ({...r, inGrid:recent.has(r.id)})));
      query.more = matches.length > 48;
    } catch { query.error = true; }
    query.loading = false;
    if (query !== S.archive || S.tab !== "history" || S.historyVrrp) return;
    renderHistory();
    if (refreshing || query.draft || document.activeElement.closest("[data-search-history]")) return;
    const first = query.runs[prior.length];
    (first ? $(`[data-older-run="${first.id}"]`) : $("[data-search-history] input"))?.focus();
  }

  function historyMetric(point, key, name) {
    if (Number.isFinite(point[key])) return `${name} ${point[key]}%`;
    const partial = point[`${key}_partial`];
    if (Number.isFinite(partial)) return `${name} 일부 수집 ${partial}%`;
    const excluded = point.status === "excluded" || point.excluded?.includes(key);
    // The overview response may omit individual exclusion reasons.
    return `${name} ${excluded ? "점검 제외" : "측정값 없음"}`;
  }

  // Work on the complete rectangle, including disabled placeholders. Horizontal
  // movement stays on one device and vertical movement stays in the same run.
  function historyDestination(cells, index, columns, key) {
    const row = index - index % columns;
    const horizontal = key !== "ArrowUp" && key !== "ArrowDown";
    const step = {ArrowLeft:-1, ArrowRight:1, ArrowUp:-columns, ArrowDown:columns, Home:1, End:-1}[key];
    if (!Number.isInteger(step)) return null;
    let i = key === "Home" ? row : key === "End" ? row + columns - 1 : index + step;
    while (i >= 0 && i < cells.length && (!horizontal || (i >= row && i < row + columns))) {
      if (!cells[i].disabled) return cells[i];
      i += step;
    }
    return null;
  }

  function historyIdentity(snapshot, current, fallback = "점검 당시 이름 미기록") {
    const name = snapshot?.name || fallback;
    const address = snapshot?.host && name !== snapshot.host ? snapshot.host : "";
    const changed = current && (name !== current.name || snapshot?.host !== current.host);
    const today = changed ? "현재 · " + current.name + (current.host !== snapshot?.host ? " · " + current.host : "") : "";
    const title = name + (address ? " · " + address : "") + (today ? " / " + today : "");
    return {name, address, today, title};
  }

  function bindHistoryGrid(el, columns, prior) {
    const scroll = $(".history-scroll", el);
    if (!scroll || !columns) return;
    const cells = $$(".cell", scroll);
    if (!cells.length) return;
    const rows = $$(".lab", scroll), times = $$(".time", scroll);
    const restored = prior && cells.find(c => c.dataset.run === prior.run && c.dataset.historyId === prior.historyId);
    const selected = $(".cell.sel", scroll);
    let entry = restored || selected || cells.find((c,i) => !c.disabled && i % columns === columns - 1)
      || cells.find(c => !c.disabled);
    if (!entry) return;
    const preview = $(".history-preview span", el);
    let highlighted = [];
    // Fetch only the inspected identity, never the full run or its raw outputs.
    // The cell retains its resolved label for the life of this rendered grid.
    async function loadIdentity(cell) {
      const {run, historyId, historyDetail} = cell.dataset;
      if (!historyDetail || cell.dataset.loading) return;
      cell.dataset.loading = "1";
      const current = S.st.config.devices.find(d => d.id === historyId);
      let who;
      try {
        const saved = await api(`/api/trends?run=${run}&device=${encodeURIComponent(historyId)}&identity=1`);
        who = historyIdentity(saved, current).title;
        delete cell.dataset.historyDetail;
      } catch {
        who = historyIdentity(null, current, "점검 당시 이름 확인 불가").title;
      } finally {
        delete cell.dataset.loading;
      }
      if (!cell.isConnected) return;
      cell.setAttribute("aria-label", who + historyDetail);
      if (highlighted[0] === cell) preview.textContent = cell.getAttribute("aria-label");
    }
    function inspect(cell) {
      const i = cells.indexOf(cell);
      if (i < 0) return;
      highlighted.forEach(n => n.classList.remove("inspecting"));
      highlighted = [cell, times[i % columns], rows[Math.floor(i / columns)]];
      highlighted.forEach(n => n.classList.add("inspecting"));
      preview.textContent = cell.getAttribute("aria-label");
      if (cell.dataset.historyDetail) void loadIdentity(cell);
    }
    // Handlers belong to this rendered grid. Preview never fetches a run or
    // changes the report target. Only native button activation can do that.
    scroll.addEventListener("pointerover", e => {
      if (e.target.matches(".cell")) inspect(e.target);
    });
    scroll.addEventListener("pointerleave", () => inspect(entry));
    scroll.addEventListener("focusin", e => {
      if (!e.target.matches(".cell[data-run]")) return;
      entry.tabIndex = -1;
      entry = e.target;
      entry.tabIndex = 0;
      inspect(entry);
    });
    scroll.addEventListener("keydown", e => {
      if (e.altKey || e.metaKey || e.ctrlKey || !e.target.matches(".cell[data-run]")) return;
      if (!["ArrowLeft","ArrowRight","ArrowUp","ArrowDown","Home","End"].includes(e.key)) return;
      e.preventDefault();
      historyDestination(cells, cells.indexOf(e.target), columns, e.key)?.focus();
    });
    scroll.addEventListener("click", e => {
      const cell = e.target.closest(".cell[data-run]");
      if (!cell) return;
      cell.focus({preventScroll:true});
      void loadRun(Number(cell.dataset.run));
    });
    entry.tabIndex = 0;
    inspect(entry);
    scroll.scrollLeft = restored || selected
      ? entry.offsetLeft - (scroll.clientWidth + rows[0].offsetWidth - entry.offsetWidth) / 2
      : scroll.scrollWidth;
    if (restored) {
      scroll.scrollTop = prior.top;
      restored.focus({preventScroll:true});
    } else if (prior) $("#historyRunsBtn").focus({preventScroll:true});
  }

  function renderHistory() {
    const changes = !!S.historyVrrp;
    $("#historyRunsBtn").setAttribute("aria-pressed", String(!changes));
    $("#historyVrrpBtn").setAttribute("aria-pressed", String(changes));
    $("#tab-vrrp").hidden = !changes;
    const el = $("#historyRuns");
    el.hidden = changes;
    if (changes) {
      if (S.vrrpOpening) $("#tab-vrrp").textContent = "미확인 VRRP 이력을 불러오는 중…";
      else renderVrrp();
      return;
    }
    const devs = devicesOrdered(false);
    const known = new Set(devs.map(d => d.id));
    Object.keys(S.trends).forEach(id => {
      if (!known.has(id)) devs.push({id, name:S.run?.devices?.[id]?.name || id});
    });
    const now = Date.now() / 1000 + (S.clockOffset || 0);
    const runsSet = new Map(), singles = new Set(), levels = new Set();
    devs.forEach((d) => (S.trends[d.id] || []).forEach((p) => {
      if (p.t < now - 48 * 3600) return;
      runsSet.set(p.run, p.t);
      levels.add(p.status);
      if (p.single) singles.add(p.run);
    }));
    const runs = [...runsSet.entries()].sort((a, b) => a[0] - b[0]).slice(-48);
    const recent = new Set(runs.map(([id]) => id));
    if (S.archive?.stale && !S.auxFailed?.trends)
      return void findHistory(recent, S.archive.day, S.archive.run, false, true);
    S.historyExpiry = runs.length ? Math.min(...runs.map(([, t]) => t)) + 48 * 3600 : null;
    const curId = S.run?.id;
    const locked = !canExport(curId);
    let grid = "";
    if (S.auxFailed?.trends) {
      grid = '<div class="empty" role="alert"><b>점검 이력을 불러오지 못했습니다.</b><button class="btn small" data-retry-history>이력 다시 불러오기</button></div>';
    } else if (runs.length) {
      const marks = {ok:"✓", warn:"!", crit:"×", unknown:"?", excluded:"⊘", info:"i"};
      const cols = "var(--lab-width) " + runs.map(([id]) => singles.has(id)
        ? "minmax(70px, 1fr)" : `minmax(max(var(--run-width), ${10 + String(id).length * 7}px), 1fr)`).join(" ");
      grid += `<div class="history-key">
        <span class="ok">✓ 정상</span><span class="warn">! 주의</span><span class="crit">× 장애</span>
        <span class="unknown">? 확인 불가</span>${levels.has("excluded") ? "<span>⊘ 점검 제외</span>" : ""}
        ${levels.has("info") ? "<span>i 참고</span>" : ""}<span>– 기록 없음</span>
        <span class="history-selected-key">보고서 대상</span></div>
        <div class="history-preview"><strong>미리보기</strong><span></span></div>
        <div class="history-scroll" role="region" aria-label="장비별 점검 결과" aria-describedby="historyGuide"><div class="heat-grid" style="grid-template-columns:${cols}">`;
      grid += `<div class="history-device-label">장비${curId && historicalRun() ? ` (#${curId} 기준)` : ""}</div>`;
      runs.forEach(([id, t]) => { grid += `<div class="time${id === curId ? " current" : ""}">
        <b>${singles.has(id) ? "단독 " : ""}#${id}</b>${md(t)}<br>${hm(t)}</div>`; });
      devs.forEach((d) => {
        const map = new Map((S.trends[d.id] || []).map((p) => [p.run, p]));
        const snapshot = S.run?.devices?.[d.id];
        const current = S.st.config.devices.find(device => device.id === d.id);
        const {name, address, today, title} = historyIdentity(snapshot || current || d, current);
        grid += `<div class="lab${today ? " renamed" : ""}" title="${esc(title)}">${esc(name)}${today ?
          `<small>${esc(address)}</small><small>${esc(today)}</small>` : ""}</div>`;
        runs.forEach(([rid, t]) => {
          const p = map.get(rid); const st = p ? p.status : "";
          const absent = singles.has(rid) ? "대상 아님" : "기록 없음";
          const cpu = p ? " / " + historyMetric(p,"cpu","CPU") : "";
          const mem = p ? " / " + historyMetric(p,"mem","메모리") : "";
          const lookup = p && (rid !== curId || !snapshot);
          const who = lookup ? historyIdentity(null, current, "점검 당시 이름 확인 전").title : title;
          const detail = ` · 회차 #${rid} · ${full(t)} · ${singles.has(rid) ? "단독 재점검 · " : ""}${p ? LV[st] : absent}${cpu}${mem}`;
          const label = esc(who + detail);
          if (!p) {
            grid += `<button class="cell" disabled aria-label="${label}" title="${label}">${singles.has(rid) ? absent : "–"}</button>`;
            return;
          }
          grid += `<button type="button" class="cell ${st} ${rid === curId ? "sel" : ""}" data-run="${rid}" data-history-id="${esc(d.id)}" ${lookup ? `data-history-detail="${esc(detail)}"` : ""} tabindex="-1" aria-pressed="${rid === curId}" aria-label="${label}">${marks[st] || "–"}</button>`;
        });
      });
      grid += `</div></div>`;
    } else grid = emptyHistory(now);
    if (!S.auxFailed?.trends && (runs.length || S.st.latest_history || S.run)) grid += archivePanel();
    const ev = S.auxFailed?.events ? '<p role="alert">상태 변화 기록을 불러오지 못했습니다.</p><button class="btn small" data-retry-history>기록 다시 불러오기</button>'
      : S.events.length ? S.events.map((e) => `<div class="ev-item ${e.level}"><time title="발견한 점검">${hm(e.ts)}<br>${md(e.ts)}</time><div class="t">${eventText(e)}${whenHtml(e.occ_ts, e.last_ok, e.ts, e.kind, /가동시간.*(재시작|재부팅)/.test(e.text))}</div></div>`).join("")
      : `<div class="ev-item"><time></time><div class="t">기록된 변화가 없습니다.</div></div>`;
    const adminEvents = !S.auxFailed?.events && S.events.filter(e => e.kind === "admin").length;
    const active = document.activeElement?.closest("#historyRuns .cell[data-run]");
    const editing = document.activeElement?.closest("[data-search-history] input");
    const prior = active && {...active.dataset, top:active.closest(".history-scroll").scrollTop};
    el.innerHTML = `<div class="hist-wrap"><div class="heat"><div class="group-head" style="margin-bottom:12px"><h2>최근 48시간 · 최대 48회</h2>${runs.length && !S.auxFailed?.trends ? '<span class="hint" id="historyGuide">마우스나 방향키로 미리보기 · 클릭 또는 Enter로 보고서 대상 변경</span>' : ""}</div>
      ${S.run ? `<p class="report-run" role="status">보고서 대상 <b>회차 #${S.run.id} · ${full(S.run.started)}</b> · ${S.run.trigger === "device-recheck" ? "장비 1대 단독 재점검" : historicalRun() ? "과거 결과" : "최신 결과 · 전체 점검"}</p>` : ""}
      ${S.run && S.failCount ? '<p class="note" role="status">연결 확인 중입니다. 연결되면 보고서를 다시 열거나 저장할 수 있습니다.</p>' : ""}
      <div class="actions" data-report-state="${reportState()}" style="justify-content:flex-start">${S.run && !REMOTE ? `<button class="btn small" data-reports ${locked ? "disabled" : ""}>보고서 폴더 열기</button>` : ""}${S.run ? (locked
        ? `<button class="btn small" ${LOCAL ? 'data-local-report="open"' : ""} disabled>이 회차 보고서 열기</button><button class="btn small" ${LOCAL ? 'data-local-report="save"' : ""} disabled>${DESKTOP ? "보고서 파일로 저장" : "보고서 HTML 저장"}</button>`
        : DESKTOP ? `<button class="btn small" data-report="open">이 회차 보고서 열기</button><button class="btn small" data-report="save">보고서 파일로 저장</button>`
        : LOCAL ? '<button class="btn small" data-local-report="open">이 회차 보고서 열기</button><button class="btn small" data-local-report="save">보고서 HTML 저장</button>'
        : `<a class="btn small" href="/report?id=${S.run.id}&t=${encodeURIComponent(window.NC_TOKEN)}" target="_blank" rel="noopener">이 회차 보고서 열기</a>
      <a class="btn small" href="/report?id=${S.run.id}&download=1&t=${encodeURIComponent(window.NC_TOKEN)}">보고서 HTML 저장</a>`) : ""}</div>${grid}</div>
      <div class="events"><h3>상태 변화 기록 <span class="hint">전체 회차 · 최근 80건까지</span></h3>
        ${adminEvents ? `<p class="hint">표시 중인 장비별 작업 기록 ${adminEvents}건</p>` : ""}${ev}</div></div>`;
    bindHistoryGrid(el, runs.length, prior);
    const search = $("[data-search-history]", el);
    if (editing && search) {
      const field = search.elements[editing.name];
      field.focus({preventScroll:true});
      if (editing.type === "text")
        field.setSelectionRange(editing.selectionStart, editing.selectionEnd, editing.selectionDirection);
    }
    search?.addEventListener("input", () => {
      S.archive.draft = {day:search.elements.day.value, run:search.elements.run.value};
    });
    $("[data-find-history]", el)?.addEventListener("click", () => {
      if (!S.archive) return findHistory(recent);
      S.archive = null;
      renderHistory();
      $("[data-find-history]", el)?.focus({preventScroll:true});
    });
    search?.addEventListener("submit", e => {
      e.preventDefault();
      const fields = new FormData(e.target);
      if (S.archive?.loading && fields.get("day") === S.archive.day && fields.get("run") === S.archive.run) return;
      findHistory(recent, fields.get("day"), fields.get("run"));
    });
    $("[data-clear-search]", el)?.addEventListener("click", () => findHistory(recent));
    $("[data-more-history]", el)?.addEventListener("click", () => findHistory(recent, S.archive.day, S.archive.run, true));
    $$("[data-older-run]", el).forEach(b => b.addEventListener("click", async () => {
      const id = Number(b.dataset.olderRun);
      if (await loadRun(id)) $(`[data-older-run="${id}"]`, el)?.focus();
    }));
    $$("[data-retry-history]", el).forEach(b => b.addEventListener("click", async () => {
      b.disabled = true;
      await Promise.all([S.auxFailed?.trends && loadTrends(), S.auxFailed?.events && loadEvents()]);
      if (S.tab === "history" && !S.historyVrrp) renderHistory();
    }));
    $("[data-reports]", el)?.addEventListener("click", async () => {
      if (!canExport(curId)) return;
      try { const r = await api("/api/open_reports", {}); toast(`보고서 폴더: ${r.path}`); }
      catch (e) { toast(e.message); }
    });
    $$('a[href^="/report?"]', el).forEach(a => a.addEventListener("click", event => {
      if (!canExport(curId)) event.preventDefault();
    }));
    $$("[data-local-report]", el).forEach(b => b.addEventListener("click", async () => {
      if (!canExport(curId)) return;
      try { await LOCAL.report(curId, b.dataset.localReport === "save"); }
      catch (error) { toast(error.message); }
    }));
    $$("[data-report]", el).forEach((b) => b.addEventListener("click", async () => {
      if (!canExport(curId)) return;
      const api = pv(); if (!api) { toast("잠시 후 다시 눌러 주세요."); return; }
      try {
        const r = b.dataset.report === "open" ? await api.open_report(S.run.id) : await api.save_report(S.run.id);
        if (r && r.ok) toast(b.dataset.report === "open" ? "보고서를 열었습니다. 인쇄(Ctrl+P)로 PDF 저장도 됩니다." : `저장했습니다: ${r.path}`);
        else if (r && r.error) toast(r.error);
      } catch (e) { toast(`보고서를 처리하지 못했습니다: ${e}`); }
    }));
  }

  // ------------------------------------------------------------------ 포트·RADIUS(RADIUS · 포트 링크 이벤트 · 링크 CRC)
  const ADMIN_KIND = { crc: "링크 CRC", radius: "RADIUS 인증 서버", port: "포트 링크 이벤트" };
  function adminItems() {
    const out = [];
    Object.values(S.run?.devices || {}).forEach((d) => (d.checks || []).forEach((c) => {
      if (ADMIN_KIND[c.key]) (c.items || []).forEach((it) => out.push({ dev: d, check: c, ...it }));
    }));
    const rk = { crit: 0, warn: 1 };
    return out.sort((a, b) => (rk[a.level] ?? 2) - (rk[b.level] ?? 2));
  }
  // Saved port groups are independent of acknowledgements made after the run.
  function recordedIfnet() {
    const groups = [];
    let count = 0, incomplete = false;
    for (const d of Object.values(S.run?.devices || {})) {
      const check = d.checks?.find(c => c.key === "ifnet");
      const ports = new Map();
      for (const row of check?.items || []) {
        const port = row.target || row.display_port;
        if (port) ports.set(port, row.display_port || port);
      }
      const saved = d.metrics?.ifnet?.pending_ports;
      const n = ports.size || (Number.isInteger(saved) && saved > 0 ? saved : 0);
      if (!n && !check?.items?.length && !["warn", "crit"].includes(check?.level)) continue;
      if (!n) incomplete = true;
      count += n;
      groups.push({device:d, ports:[...ports.values()], count:n});
    }
    return {groups, count, incomplete};
  }
  function adminCounts(items = adminItems(), saved = recordedIfnet()) {
    const past = historicalRun();
    const ifnetCount = past ? saved.count : ifnetPending().length;
    const counters = past ? items.length : items.filter(item => !clearedRow(item)).length;
    return {past, ifnetCount, pending:counters + ifnetCount, incomplete:past && saved.incomplete};
  }
  function renderAdminTab() {
    const {past, pending, incomplete} = adminCounts();
    const gaps = Object.keys(S.run?.admin_overview?.gaps || {}).length;
    const badge = incomplete ? (pending ? `당시 최소 ${pending}건` : "당시 건수 미확인")
      : pending ? `${past ? "당시" : "경고"} ${pending}건` : "";
    $('.tabs [data-tab="admin"]').innerHTML = "포트·RADIUS"
      + (badge ? ` <span class="count${past ? " past" : ""}">${badge}</span>` : "")
      + (gaps ? ` <span class="count gap">확인 불가 ${gaps}대</span>` : "");
  }
  function adminRecheckLabel(deviceCommand) {
    const count = (S.st?.config?.devices || []).filter(d => d.enabled !== false).length;
    return `${deviceCommand ? "초기화" : "갱신"} 후 활성 ${count}대 재점검`;
  }
  function clearCmdFor(dev, key) {
    const ac = S.st?.config?.admin_clear || {};
    return { crc: dev.platform === "aos-s" ? ac.crc_aoss : ac.crc_comware, radius: ac.radius, port: ac.port }[key] || "";
  }

  function managementAddress(value) {
    const host = (value || "").trim().toLowerCase();
    if (!host.includes(":")) return host.replace(/\.+$/, "");
    try {
      const key = new URL("http://[" + host + "]/").hostname;
      const mapped = key.match(/^\[::ffff:([\da-f]+):([\da-f]+)\]$/);
      return mapped ? mapped.slice(1).flatMap(word => [parseInt(word, 16) >> 8, parseInt(word, 16) & 255]).join(".") : key;
    } catch (_) { return host; }
  }
  function addressGroups(rows, readHost) {
    const groups = new Map();
    for (const row of rows) {
      const key = managementAddress(readHost(row));
      if (!key) continue;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(row);
    }
    return groups;
  }

  function currentReceipts() {
    const receipts = S.st?.admin_receipts;
    return !historicalRun() && receipts?.run_id === S.run?.id ? receipts?.items || [] : [];
  }

  function adminReceipt(it) {
    return currentReceipts().find(r => r.device === it.dev.id && r.key === it.check.key &&
      (r.target === null || r.target === it.target))?.status || null;
  }

  function adminOutcome(receipts, items, blocked) {
    if (!receipts.length) return "";
    const results = [`점검 당시 카운터 경고 ${items.length}건`];
    for (const [key, label] of [["done","처리 완료"], ["uncertain","응답 미확정"], ["history_failed","이력 저장 실패"]]) {
      const group = receipts.filter(r => r.status === key);
      if (group.length) results.push(`${label} ${group.length}건 (장비 ${new Set(group.map(r => r.device)).size}대)`);
    }
    const unresolved = receipts.filter(r => r.status !== "done");
    const detail = unresolved.map(r => `${S.run.devices[r.device]?.name || r.device} · ${ADMIN_KIND[r.key] || r.key}`);
    return `<div id="adminOutcome" role="status">
      <b>${results.join(" · ")}</b>
      ${unresolved.length ? `<div class="warn">${esc([...new Set(detail)].join(", "))} · 재전송하지 말고 재점검하세요.</div>` : ""}
      <div class="hint">${blocked ? "처리한 항목과 겹쳐 일괄 작업을 보류합니다. " : ""}아래 수치는 점검 당시 값입니다. 재점검하면 새 측정값이 표시됩니다.</div>
    </div>`;
  }

  // 미확정·이력 실패는 경고 건수에 남기되 동일 명령을 다시 보내지 않는다.
  function clearedRow(it) {
    const status = adminReceipt(it);
    if (status) return status === "done";
    const c = S.adminCleared;
    if (!c || c.run !== S.run?.id || historicalRun()) return false;
    return c.all || c.keys.has(`${it.dev.id}|${it.check.key}`) || c.keys.has(`${it.dev.id}|${it.check.key}|${it.target}`);
  }

  function canClearAdmin(runId) {
    return !REMOTE && reportReady(runId) && !S.st?.engine?.running && !S.manualCheck &&
      !S.loadingCheck && !S.startCheckRequest && !S.viewing && S.latestId === runId;
  }

  async function confirmAdminClear(path, selection, runId) {
    const changed = "점검 회차가 변경되었습니다. 최신 점검 결과에서 다시 확인하세요.";
    if (!canClearAdmin(runId)) throw new Error(changed);
    const { review } = await api(path, { ...selection, run_id: runId, preview: true });
    if (!canClearAdmin(runId) || review.run_id !== runId) throw new Error(changed);
    const lines = review.devices.map((d) => {
      const host = d.host.includes(":") ? `[${d.host}]` : d.host;
      const device = `${d.site ? d.site + " · " : ""}${d.name} (${d.id}) · ${d.protocol} ${host}:${d.port}`;
      const label = S.run?.devices?.[d.id]?.checks?.find(c => c.key === d.key)?.label || ADMIN_KIND[d.key];
      const target = d.targets ? `\n확인 항목: ${label || ""} ${d.targets.join(", ")}` : "";
      const commands = d.commands.length ? d.commands.join("\n") : "현재 측정값을 앱의 새 비교 기준으로 저장합니다. 장비에 초기화 명령을 보내지 않습니다.";
      const scope = d.global_scope ? "\n⚠ 장비 전체에 적용됩니다. 선택한 행 외의 같은 종류 카운터도 모두 초기화됩니다." : "";
      return `${device}${scope}${target}\n${commands}`;
    });
    const globalScope = review.devices.some(d => d.global_scope);
    const deviceCommand = review.devices.some(d => d.commands.length);
    const title = globalScope ? "장비 전체 카운터 초기화" : deviceCommand ? "장비 카운터 초기화" : "앱 비교 기준 갱신";
    const pick = await choose(`점검 #${runId} · ${title}\n\n${lines.join("\n\n")}`, [
      { label: adminRecheckLabel(deviceCommand), value: "recheck", primary: true },
      { label: deviceCommand ? "초기화만" : "갱신만", value: "only" },
      { label: "취소", value: null, ghost: true, initial: true },
    ]);
    if (!pick) return null;
    if (!canClearAdmin(runId)) throw new Error(changed);
    const recheck = pick === "recheck";
    let result;
    try {
      result = await api(path, { ...selection, run_id: runId, review, recheck });
    } catch (e) {
      if (!e.clearResult) throw e;
      result = e.clearResult;
    }
    return {result, recheck, globalScope};
  }

  function ifnetPending() { return historicalRun() ? [] : (S.st?.ifnet_pending || []); }
  function canAcknowledge() {
    return !S.runSelection && !S.runError && !S.failCount && !S.viewing &&
      (!S.latestId || S.run?.id === S.latestId);
  }
  function renderIfnetRows(){
    const rows=ifnetPending();
    if(!rows.length)return "";
    return `<div class="card admin-card" id="admin-ifnet"><h2>백본 IFNET 변동</h2>
      <p class="note">포트별로 새 로그를 모았습니다. 확인한 기록만 목록에서 빠지고 장비 로그와 CRC 기준은 유지됩니다.</p>
      <div style="overflow-x:auto"><table class="dev-table admin-table"><thead><tr><th>장비</th><th>포트</th><th>PHY 증가</th><th>LINK 증가</th><th>실제 DOWN</th><th>최종 상태</th><th>마지막 발생</th><th>수집·비교 범위</th><th></th></tr></thead><tbody>
      ${rows.map((r,i)=>`<tr><td>${esc(r.name)}</td><td class="mono">${esc(r.display_port)}</td>
      <td>+${r.phy}</td><td>+${r.link}</td><td>${r.down}회</td><td>${esc(r.state)}</td>
      <td>${esc(r.last_time || "시간 미확인")}</td><td>${r.result_status==="success"?"마지막 정상 수집":"수집 확인 불가"} <div>${r.window_start?esc(full(r.window_start)):"최초"} ~ ${r.last_success?esc(full(r.last_success)):"미확인"}</div></td>
      <td>${REMOTE?"조회 전용":canAcknowledge()?`<button class="btn small" data-ifnet-detail="${i}">IFNET 기록 확인</button>`:"최신 점검을 불러온 뒤 확인 가능"}</td></tr>`).join("")}</tbody></table></div></div>`;
  }
  async function viewIfnet(row){
    if (REMOTE || !canAcknowledge()) return;
    const request = S.runRequest;
    const ensureCurrent = () => {
      if (REMOTE || !canAcknowledge() || request !== S.runRequest)
        throw new Error("점검 회차나 연결 상태가 바뀌어 처리하지 않았습니다. 최신 점검에서 IFNET 기록을 다시 열어 주세요.");
    };
    const detail=await api(`/api/ifnet/detail?device=${encodeURIComponent(row.device)}&target=${encodeURIComponent(row.target)}`);
    ensureCurrent();
    const lines=detail.events.map(e=>`${e.time||"시각 미확인"} · ${e.kind} · ${e.direction}
${e.raw}`);
    const pick=await choose(`${detail.name} · ${detail.display_port}
${row.result_status === "success" && detail.last_success ? "마지막 정상 수집 " + full(detail.last_success) : "현재 수집 상태 확인 불가"}
표시된 ${detail.events.length}건만 확인 완료로 표시합니다. 장비 로그는 지우지 않고 CRC 기준도 유지합니다.${detail.remaining? `
다음 화면에서 남은 ${detail.remaining}건을 확인할 수 있습니다.`:""}

${lines.join("\n\n")}`,[
      {label:"확인 완료로 표시",value:"ack",primary:true},{label:"닫기",value:null,ghost:true}]);
    if(pick!=="ack")return;
    ensureCurrent();
    const {device,target,event_ids,receipt}=detail;
    const result=await api("/api/ifnet/ack",{device,target,event_ids,receipt});
    toast(`IFNET 기록 ${result.count}건을 확인했습니다. 장비 로그는 그대로입니다.`);
    await refreshState();renderAll();
  }

  const BULK_PATH = "/api/admin/clear_all";
  const staleBulk = "점검 회차나 접속 상태가 변경되었습니다. 닫은 뒤 최신 결과에서 일괄 작업을 다시 열어 주세요.";

  function bulkExclusions(exclusions) {
    return [false, true].flatMap(partial => {
      const rows = (exclusions || []).filter(d => d.partial === partial);
      if (!rows.length) return [];
      const details = rows.map(d => d.name + " · " + d.reason).join(" / ");
      return [(partial ? "일부 명령 제외 " : "제외 ") + rows.length + "대 · " + details];
    });
  }

  function renderBulk() {
    const work = S.bulk;
    const panel = $("#bulkPanel");
    panel.hidden = !work;
    $("#adminList").hidden = !!work;
    if (!work) return;
    if (["loading", "ready"].includes(work.phase) && !canClearAdmin(work.runId)) {
      work.phase = "ended";
      work.message = staleBulk;
    }
    // Do not replace a focused control, the selected option or a pending request on each poll.
    if (work.rendered === work.phase) {
      if (work.phase === "ready") $("#bulkRecheckLabel").textContent = adminRecheckLabel(true);
      return;
    }
    work.rendered = work.phase;
    const rows = work.review?.devices || [];
    const commands = rows.reduce((n,d) => n + d.commands.length, 0);
    const exclusions = bulkExclusions(work.review?.exclusions);
    if (!exclusions.length && work.skipped?.length) exclusions.push("일괄 작업 제외 · " + work.skipped.join(" / "));
    const warningDevices = new Set(adminItems().map(item => item.dev.id));
    const list = rows.map(d => {
      const host = d.host.includes(":") ? `[${d.host}]` : d.host;
      const gap = S.run?.admin_overview?.gaps[d.id];
      return `<li><div><b>${esc(d.name)}</b> ${esc(d.site || "")} · ${esc(d.role)}
          ${gap ? '<span class="badge unknown">포트·RADIUS 확인 불가</span>' : warningDevices.has(d.id) ? "" : '<span class="badge neutral">포트·RADIUS 경고 없음</span>'}</div>
        <div class="hint">${esc(d.id)} · ${esc(d.protocol)} ${esc(host)}:${esc(d.port)}</div>
        <code>${esc(d.commands.join("\n"))}</code></li>`;
    }).join("");
    const busy = work.phase === "sending";
    const ready = work.phase === "ready";
    const closed = work.phase === "ended";
    panel.innerHTML = `<div class="group-head"><h2 tabindex="-1" id="bulkHeading">일괄 작업 · 점검 #${work.runId}</h2>
      <button class="btn small" id="bulkClose" ${busy ? "disabled" : ""}>닫기</button></div>
      ${closed ? `<p id="bulkResult" role="status">${esc(work.message)}</p>` : ""}
      ${work.phase === "loading" ? '<p role="status">초기화 대상을 확인하는 중…</p>' : ""}
      ${!closed ? exclusions.map(line => `<p class="note" role="status">${esc(line)}</p>`).join("") : ""}
      ${list ? `<p><b>초기화 ${rows.length}대 · 명령 ${commands}건</b> · 경고가 없는 장비도 포함될 수 있습니다. 아래 명령은 장비 카운터를 직접 초기화합니다. 이력으로 카운터를 복원할 수 없습니다.</p>
        <ul class="bulk-targets">${list}</ul>` : ""}
      ${ready || busy ? `<div class="actions">
        <label class="check"><input type="checkbox" id="bulkRecheck" ${work.recheck ? "checked" : ""} ${busy ? "disabled" : ""}> <span id="bulkRecheckLabel">${adminRecheckLabel(true)}</span></label>
        <button class="btn" id="bulkExecute" ${busy ? "disabled" : ""}>${busy ? "초기화 중…" : `${rows.length}대 카운터 초기화`}</button>
      </div>` : ""}`;
    $("#bulkClose").addEventListener("click", () => {
      if (S.bulk !== work || work.phase === "sending") return;
      S.bulk = null;
      renderAdmin();
      ($("#adminClearAll")?.disabled ? $("#adminRecheck") : $("#adminClearAll"))?.focus?.();
    });
    if (ready) $("#bulkExecute").addEventListener("click", () => submitBulk(work));
    if (!busy && S.tab === "admin") $("#bulkHeading")?.focus?.();
  }

  async function openBulk(runId) {
    if (S.bulk || !canClearAdmin(runId)) return;
    const work = S.bulk = {phase:"loading", runId};
    renderBulk();
    try {
      const {review, skipped} = await api(BULK_PATH, {run_id:runId, preview:true});
      if (work !== S.bulk || work.phase !== "loading") return;
      if (review?.run_id !== runId || !review.devices?.length || !canClearAdmin(runId)) throw new Error(staleBulk);
      work.review = review;
      work.skipped = skipped;
      work.phase = "ready";
    } catch (error) {
      if (work !== S.bulk) return;
      work.phase = "ended";
      work.message = error.message;
    }
    renderBulk();
  }

  function bulkMessage(result, recheck) {
    const lines = [`초기화 성공 명령 ${result.commands || 0}건`];
    if (result.history_failed) lines.push("이력 저장 실패 · 장비에서 처리된 명령은 취소되지 않습니다. 재전송하지 말고 재점검하세요.");
    if (result.uncertain) lines.push("응답 미확정 · 명령을 다시 보내지 말고 장비 상태를 재점검하세요.");
    if (result.exclusions?.length) lines.push(...bulkExclusions(result.exclusions));
    else if (result.skipped?.length) lines.push(`제외 ${result.skipped.length}대 · ${result.skipped.join(", ")}`);
    if (result.errors?.length) lines.push(`오류 ${result.errors.length}대 · ${result.errors.join("\n")}`);
    else if (result.error && !result.history_failed && !result.skipped?.length) lines.push(result.error);
    if (recheck) lines.push(result.recheck ? "재점검을 시작했습니다." : "재점검을 시작하지 못했습니다.");
    else if (result.commands && !result.history_failed) lines.push("처리 기록은 이력·보고서에서 볼 수 있습니다. 측정값은 다음 점검 때 바뀝니다.");
    return lines.join("\n");
  }

  async function submitBulk(work) {
    if (S.bulk !== work || work.phase !== "ready") return;
    const {runId, review} = work;
    if (!canClearAdmin(runId)) { renderBulk(); return; }
    work.recheck = !!$("#bulkRecheck").checked;
    work.phase = "sending";
    renderBulk();
    let result;
    try {
      result = await api(BULK_PATH, {run_id:runId, review, recheck:work.recheck});
    } catch (error) {
      result = error.bulkResult;
      if (!result) work.message = [400,409].includes(error.httpStatus) ? error.message
        : "응답 미확정 · 실행 결과를 확인할 수 없습니다. 명령을 다시 보내지 말고 이력과 장비 상태를 확인하세요.";
    }
    if (result) {
      work.message = bulkMessage(result, work.recheck);
      if (canClearAdmin(runId) && !result.history_failed && Array.isArray(result.cleared)) {
        if (S.adminCleared?.run !== runId) S.adminCleared = {run:runId, keys:new Set()};
        for (const item of result.cleared) {
          if (!item?.device || !Array.isArray(item.keys)) continue;
          for (const key of item.keys) S.adminCleared.keys.add(`${item.device}|${key}`);
        }
      }
    }
    work.message ||= "응답 미확정 · 이력과 장비 상태를 확인하세요.";
    // Refresh the same run's durable receipts before exposing any actions again.
    await Promise.all([loadEvents(), refreshState()]);
    work.phase = "ended";
    renderBulk();
    if (S.tab === "history") renderHistory();
    schedulePoll();
  }

  function adminCoverage(overview) {
    if (!S.run) {
      const message = S.runError || (S.st.engine.running ? "첫 점검이 진행 중입니다."
        : S.latestId ? "점검 결과를 불러오는 중입니다." : "아직 점검하지 않았습니다.");
      return `<p class="note" id="adminCoverage">${esc(message)}</p>`;
    }
    if (!overview) return '<p class="note" id="adminCoverage">수집 범위 확인 불가</p>';
    const gaps = Object.entries(overview.gaps);
    const target = overview.complete + gaps.length;
    const summary = target ? `대상 ${target}대 중 ${overview.complete}대 확인` : "이 회차에는 점검 대상인 포트·RADIUS 항목이 없습니다.";
    const scope = [overview.not_applicable && `해당 없음 ${overview.not_applicable}대`,
      overview.excluded && `점검 제외 ${overview.excluded}대`].filter(Boolean).join(" · ");
    const note = scope ? ` <span class="note">${esc(scope)}</span>` : "";
    if (!gaps.length) return `<p id="adminCoverage">${summary}${note}</p>`;
    const reasons = {unreachable:"접속 실패", command_failed:"명령 실패", unparsed:"출력 해석 불가", unknown:"수집 근거 부족"};
    const kinds = {crc:"CRC·수신 오류", port:"포트", radius:"RADIUS", ifnet:"IFNET"};
    const rows = gaps.map(([id, issues]) => {
      const d = S.run.devices[id];
      const why = Object.values(issues).every(v => v === "unreachable") ? "장비 접속 실패"
        : Object.entries(issues).map(([key,value]) => {
          const partial = d.checks?.find(c => c.key === key && c.partial);
          return `${kinds[key]} · ${partial?.summary || reasons[value] || "확인 불가"}`;
        }).join(" / ");
      return `<li><button class="cluster-device" type="button" data-admin-gap="${esc(id)}">${esc(d.name || d.host)} <span>상세 보기</span></button>
          <span>${esc(why)}</span></li>`;
    }).join("");
    return `<div id="adminCoverage" class="admin-gaps"><b>${summary} · 확인 불가 ${gaps.length}대</b>${note}
      <ul>${rows}</ul></div>`;
  }

  function renderAdmin() {
    renderBulk();
    if (S.bulk) return;
    const el = $("#adminList");
    const focusedClear = el.querySelector?.("[data-clear]:focus");
    const coverage = S.run?.admin_overview;
    const verified = coverage?.complete > 0 && !Object.keys(coverage.gaps).length;
    const items = adminItems();
    const saved = recordedIfnet();
    const counts = adminCounts(items, saved);
    const {past, pending, ifnetCount, incomplete} = counts;
    const priorAlerts = (past || !ifnetCount) && saved.groups.length
      ? `<div class="note">점검 당시 IFNET 변동 · ${saved.groups.map(({device:d, ports, count}) =>
        `<button class="cluster-device" type="button" data-admin-gap="${esc(d.id)}">${esc(d.name || d.host)}
        ${esc(ports.join(", ") || (count ? count + "포트" : "포트 수 미확인"))} <span>상세 보기</span></button>`).join(" · ")}</div>` : "";
    const runId = S.run?.id;
    const writable = canClearAdmin(runId);
    const th = S.run?.summary?.thresholds || {};
    const roster = S.st?.config?.devices || [];
    const conflicts = new Set([...addressGroups(roster, d => d.host).values()]
      .filter(group => group.length > 1).flat().map(d => d.id));
    const devices = roster.filter((d) => d.enabled !== false && S.run?.devices?.[d.id]?.connected);
    const receipts = currentReceipts();
    const categories = devices.filter(d => !conflicts.has(d.id)).flatMap(d => (d.role === "WLC" ? ["radius","port"] : d.role === "BB" ? ["crc"] : [])
      .filter(key => clearCmdFor(d,key)).map(key => ({device:d.id,key})));
    // Bulk commands affect the entire category even when a previous action covered only one port.
    const blocked = categories.length > 0 && categories.every(c =>
      receipts.some(r => r.device === c.device && r.key === c.key));
    const rows = items.map((it, i) => {
      const cmd = clearCmdFor(it.dev, it.check.key);
      const status = adminReceipt(it);
      const alarm = it.dev.target_alarms?.[it.check.key]?.[it.target];
      let control = "";
      if (status === "uncertain" || status === "history_failed") {
        const reason = status === "uncertain" ? "명령 결과 미확인" : "장비 초기화 성공 · 이력 저장 실패";
        control = `<strong class="warn">${reason}</strong><div class="hint">재전송하지 말고 재점검하세요.</div>`;
      } else if (clearedRow(it)) {
        control = '<span class="badge neutral">처리 완료 · 다음 점검에 반영</span>';
      } else if (writable && conflicts.has(it.dev.id)) {
        control = '<strong class="warn-t">주소 중복 · 초기화 보류</strong>';
      } else if (writable) {
        const title = cmd ? "장비에서 실행: " + cmd.replace("{target}", it.target)
          : "장비에 초기화 명령을 보내지 않고 앱의 비교 기준만 갱신합니다.";
        control = `<button class="btn small" data-clear="${i}" data-clear-run="${runId}" title="${esc(title)}">${cmd ? "장비 카운터 초기화" : "앱 비교 기준 갱신"}</button>`;
      }
      return `<tr class="${it.level}">
        <td><span class="badge ${it.level}">${LV[it.level] || it.level}</span></td>
        <td><b>${esc(it.check.label || ADMIN_KIND[it.check.key])}</b></td>
        <td><b>${esc(it.dev.name)}</b>${it.dev.site ? `<div class="hint">${esc(it.dev.site)}</div>` : ""}</td>
        <td class="mono">${esc(it.target)}</td>
        <td>${esc(Number.isInteger(it.value) ? it.value.toLocaleString("ko-KR") : String(it.value))}<div class="hint">${esc(it.detail || "")}</div></td>
        <td>${whenHtml(null, alarm?.last_ok, alarm?.since) || "대상별 시각 미확인"}</td>
        <td>${control}</td></tr>`;
    }).join("");
    el.innerHTML = `<div class="card admin-card">
      <div class="group-head"><h2>포트·RADIUS</h2>
        <span id="adminSummary" ${!coverage?.complete && !pending && !incomplete ? "hidden" : ""}>${coveredSummary(counts, coverage)}</span>
        ${writable && categories.length ? `<button class="btn small" id="adminClearAll" aria-controls="bulkPanel" style="margin-left:auto" ${blocked ? 'disabled aria-describedby="adminOutcome"' : ""}>일괄 작업</button>` : ""}</div>
      ${adminCoverage(coverage)}
      ${adminOutcome(receipts, items, blocked)}
      ${writable && conflicts.size ? `<p class="note warn-t" id="adminAddressConflict">중복 IP 또는 호스트명 · 해당 장비의 개별·일괄 초기화를 보류합니다.
        <button type="button" class="btn small" id="showAddressConflicts">중복 장비 확인</button></p>` : ""}
      ${writable && receipts.length ? `<button type="button" class="btn small" id="adminRecheck">활성 장비 전체 재점검</button>` : ""}
      ${priorAlerts}
      <p class="note" ${!S.run ? "hidden" : ""}>RADIUS 응답 시간 초과(Tmout &gt; Acc+Rej), 포트 링크 이벤트 증가, 백본 CRC·포트 수신 오류 증가${th.crc_min != null ? `(${th.crc_min}개 이상)` : "(당시 기준 미저장)"}를 표시합니다.${!writable ? " 카운터는 조회 전용입니다." : ""}</p>
      ${items.length ? `<div style="overflow-x:auto"><table class="dev-table vrrp-table admin-table"><thead><tr><th>상태</th><th>종류</th><th>장비</th><th>대상</th><th>값</th><th>언제</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
        : verified && !ifnetCount && !priorAlerts && !receipts.length ? '<div class="vrrp-ack ok"><b>✓ 경고 없음</b></div>' : ""}
      ${writable && items.length ? `<p class="note" style="margin-top:12px">‘장비 카운터 초기화’는 장비에서 명령을 실행합니다. 명령이 없는 항목은 ‘앱 비교 기준 갱신’으로 현재 측정값만 새 기준으로 저장합니다.
        처리 기록은 ‘이력·보고서’에서 확인하세요.</p>` : ""}</div>${renderIfnetRows()}`;
    $$("[data-admin-gap]", el).forEach(button => button.addEventListener("click", () => {
      if (S.run?.id === runId) openDrawer(button.dataset.adminGap, true);
    }));
    $$("[data-ifnet-detail]",el).forEach(button=>button.addEventListener("click",async()=>{
      const row=ifnetPending()[Number(button.dataset.ifnetDetail)];
      if(!row)return;
      button.disabled=true;
      try{await viewIfnet(row);}catch(e){toast(e.message);}finally{button.disabled=false;}
    }));
    $("#adminClearAll", el)?.addEventListener("click", () => openBulk(runId));
    $("#showAddressConflicts", el)?.addEventListener("click", () => {
      switchTab("settings");
      $("#accountFilter").value = "all";
      renderDeviceAccountStates();
      ($("#devBody .row-err [data-f=host]") || $("#addDev"))?.focus();
    });
    $("#adminRecheck", el)?.addEventListener("click", () => {
      if (canClearAdmin(runId)) startManualCheck(false);
    });
    // Polling redraws the table. A row index is only valid in its original run.
    const restoreClearFocus = source => {
      if (S.tab !== "admin") return;
      const {clear, clearRun} = source.dataset;
      const current = $(`[data-clear="${clear}"][data-clear-run="${clearRun}"]`, el);
      (current || $("#adminRecheck", el) || $('.tabs [data-tab="admin"]'))?.focus();
    };
    if (focusedClear) restoreClearFocus(focusedClear);
    $$("[data-clear]", el).forEach((b) => b.addEventListener("click", async () => {
      const it = items[Number(b.dataset.clear)];
      b.disabled = true;
      try {
        const selected = {device: it.dev.id, key: it.check.key, target: it.target};
        const approved = await confirmAdminClear("/api/admin/clear", selected, runId);
        if (!approved) {
          b.disabled = false;
          restoreClearFocus(b);
          return;
        }
        const {result: r, recheck} = approved;
        const action = r.device_command ? "장비 카운터를 초기화했습니다." : "앱 비교 기준만 갱신했습니다.";
        const next = !recheck ? "다음 점검에서 반영됩니다." : r.recheck ? "재점검을 시작했습니다." : "재점검을 시작하지 못했습니다.";
        toast(r.ok ? `${action} ${next}` : r.error || "명령 결과 미확인 · 재전송하지 말고 재점검하세요.");
        if (canClearAdmin(runId) && r.ok) {
          if (!S.adminCleared || S.adminCleared.run !== runId) S.adminCleared = { run: runId, all: false, keys: new Set() };
          const key = `${it.dev.id}|${it.check.key}`;
          S.adminCleared.keys.add((r.global_scope ?? approved.globalScope) ? key : `${key}|${it.target}`);
        }
        await loadEvents();
        await refreshState(); schedulePoll(); if (!recheck) renderAdmin();
      } catch (e) {
        toast(e.message);
        await refreshState();
      } finally { b.disabled = false; }
    }));
  }

  function coveredSummary({past, pending, ifnetCount, incomplete}, coverage) {
    if (past) {
      const total = incomplete ? (pending ? `최소 ${pending}건` : "건수 미확인") : `${pending}건`;
      const ports = incomplete ? (ifnetCount ? `최소 ${ifnetCount}포트` : "포트 수 미확인") : `${ifnetCount}포트`;
      return `점검 당시 ${total} · 카운터 경고 ${pending - ifnetCount}건 · IFNET 변동 ${ports}`;
    }
    if (coverage && Object.keys(coverage.gaps).length) return `카운터 경고 ${pending - ifnetCount}건 · IFNET 미확인 ${ifnetCount}건`;
    return `확인할 항목 ${pending}건 · 카운터 ${pending - ifnetCount} · IFNET ${ifnetCount}`;
  }

  // 버튼 여러 개 고르는 확인 창(브라우저 confirm은 예/아니요 두 개뿐이라 직접 그림)
  function choose(message, buttons) {
    return new Promise((resolve) => {
      const wrap = document.createElement("dialog");
      wrap.className = "choose-wrap";
      wrap.setAttribute("aria-label", message.split("\n", 1)[0]);
      wrap.innerHTML = `<div class="choose"><div class="choose-msg">${esc(message)}</div>
        <div class="choose-btns">${buttons.map((b, i) => `<button class="btn ${b.primary ? "primary" : b.ghost ? "ghost" : ""}" data-i="${i}">${esc(b.label)}</button>`).join("")}</div></div>`;
      const done = (v) => { wrap.close(); wrap.remove(); resolve(v); };
      const controls = $$("[data-i]", wrap);
      const initial = buttons.findIndex(b => b.initial);
      (controls[initial] || wrap.querySelector(".btn.primary") || controls[0]).autofocus = true;
      wrap.addEventListener("cancel", ev => { ev.preventDefault(); done(null); });
      wrap.addEventListener("keydown", ev => {
        if (ev.key !== "Tab") return;
        const first = wrap.querySelector(".choose-msg[tabindex]") || controls[0];
        const last = controls.at(-1);
        if (ev.shiftKey ? ev.target === first : ev.target === last) {
          ev.preventDefault();
          (ev.shiftKey ? last : first).focus();
        }
      });
      wrap.addEventListener("click", (ev) => { const b = ev.target.closest("[data-i]"); if (b) done(buttons[Number(b.dataset.i)].value); else if (ev.target === wrap) done(null); });
      document.body.appendChild(wrap);
      wrap.showModal();
      const body = wrap.querySelector(".choose-msg");
      if (body.scrollHeight > body.clientHeight) body.tabIndex = 0;
    });
  }

  // ------------------------------------------------------------------ VRRP 변경 이력
  const VRRP_PAGE = 300;
  async function loadVrrp(filter = S.vrrpTarget?.filter ?? S.vrrpFilter, offset = S.vrrpTarget?.offset ?? S.vrrpOffset ?? 0) {
    if (S.vrrpOpening) { filter = "open"; offset = 0; }
    // Keep the user's requested list separate from the last successful response.
    S.vrrpTarget = {filter, offset};
    updateVrrpActions();
    const path = `/api/vrrp?limit=${VRRP_PAGE}&offset=${offset}${filter === "open" ? "&open=1" : ""}`;
    const loaded = await loadAux("vrrp", path, { items: [], unacked: 0 });
    if (loaded) {
      S.vrrpTarget = null;
      S.vrrpFilter = filter;
      S.vrrpOffset = offset;
      if (offset && !S.vrrp.items.length) return loadVrrp(filter, 0);
    }
    return loaded;
  }

  function vrrpHold() {
    if (S.st?.engine.running || S.manualCheck || S.startCheckRequest || S.loadingCheck)
      return "점검 중 · 완료 후 확인 및 기준 재설정 가능";
    if (S.st?.engine.admin_busy || S.ackBusy) return "관리자 작업 중 · 완료 후 확인 및 기준 재설정 가능";
    return S.vrrpTarget || S.vrrpNeedsRefresh ? "최신 VRRP 이력을 확인하는 중입니다." : "";
  }

  function updateVrrpActions() {
    if (S.tab !== "history" || !S.historyVrrp) return;
    const note = $("#tab-vrrp [data-vrrp-hold]");
    if (!note) return;
    const hold = vrrpHold();
    if (note.textContent !== hold) note.textContent = hold;
    note.hidden = !hold;
    $$("#tab-vrrp [data-ack]").forEach(b => b.disabled = !!hold);
  }

  function renderVrrp() {
    const el = $("#tab-vrrp");
    if (!S.vrrp) { el.innerHTML = `<div class="empty"><b>불러오는 중…</b></div>`; loadVrrp().then(() => S.tab === "history" && S.historyVrrp && renderVrrp()); return; }
    if (S.auxFailed?.vrrp && S.vrrpTarget) {
      el.innerHTML = `<div class="card" role="status">VRRP 이력을 갱신하지 못했습니다. 연결되면 다시 불러옵니다.</div>`;
      return;
    }
    const all = S.vrrp.items || [];
    const items = S.vrrpFilter === "open" ? all.filter((x) => !x.acked) : all;
    const open = all.filter((x) => !x.acked);
    const pending = Math.max(S.vrrp.unacked ?? S.st?.vrrp_unacked ?? 0, open.length);
    const total = S.vrrp.total ?? all.length;
    const count = S.vrrpFilter === "open" ? pending : total;
    const offset = S.vrrpOffset || 0;
    const unavailable = S.auxFailed?.vrrp || S.failCount;
    const revisions = S.vrrp.revisions;
    const writable = revisions?.devices && !unavailable && canAcknowledge() && !S.ackBusy;
    const recheckTotal = devicesOrdered(false).length;
    const openDevs = [...new Map(open.map((x) => [x.device_id, x.device_name])).entries()];
    // 지금 '역할 변화'로 표시 중인 백본(기준값과 다른 VRRP)
    const flagged = historicalRun() ? [] : Object.values(S.run?.devices || {}).filter((d) => d.role === "BB" && (d.checks || []).some((c) => c.key === "vrrp" && c.level === "warn"));
    const stateCls = (v) => (v === "Master" ? "ok" : v === "Backup" ? "neutral" : "crit");
    const sec = (ts) => `${full(ts)}:${pad(new Date(ts * 1000).getSeconds())}`;
    const when = ({log_ts, prev_check, detected}) => {
      if (log_ts) return `<b>${sec(log_ts)}</b><div class="hint">장비 로그 시각</div>`;
      const interval = prev_check && Math.floor(prev_check) < Math.floor(detected);
      const stamp = Math.floor(prev_check / 60) === Math.floor(detected / 60) ? sec : full;
      const time = interval ? `${stamp(prev_check)} ~ ${stamp(detected)}` : sec(detected);
      return `<b>${time}</b><div class="hint">${interval ? "이 두 점검 사이에 바뀜" : "점검에서 발견"}(장비 로그 시각 없음)</div>`;
    };
    const src = (x) => ({ "check+log": "점검 + 장비 로그", check: "점검에서 발견", log: "장비 로그" }[x.source] || x.source);
    const rows = items.map((x) => `<tr class="${x.acked ? "acked" : ""}">
        <td>${x.acked ? `<span class="badge ok">확인함</span><div class="hint">${md(x.acked)} ${hm(x.acked)}</div>` : `<span class="badge warn">미확인</span>`}</td>
        <td>${when(x)}</td>
        <td><b>${esc(x.device_name || x.device_id)}</b></td>
        <td class="mono">${esc(x.grp)}</td>
        <td><span class="badge ${stateCls(x.old)}">${esc(x.old)}</span> → <span class="badge ${stateCls(x.new)}">${esc(x.new)}</span></td>
        <td>${esc(src(x))}<div class="hint">발견 ${md(x.detected)} ${hm(x.detected)} 점검</div></td>
        <td class="mono small">${esc(x.text || "")}</td></tr>`).join("");
    el.innerHTML = `<div class="card vrrp-card">
      <div class="group-head"><h2>VRRP 변경 이력</h2><span class="hint">백본의 VRRP Master/Backup이 언제 바뀌었는지 보여 줍니다. 장비 로그(show logbuffer)에 기록이 있으면 정확한 변경 시각을, 없으면 앞뒤 점검 시각을 표시합니다.</span></div>
      ${unavailable ? '<p class="err">VRRP 이력을 갱신하지 못했습니다. 연결 후 최신 기록을 확인하세요.</p>' : ""}
      ${S.vrrpChanged ? '<p class="err" role="alert">미확인 기록이 바뀌어 확인과 기준 재설정을 보류했습니다. 새 기록을 읽고 다시 선택하세요.</p>' : ""}
      ${pending || flagged.length ? `<div class="vrrp-ack">
        <div><b>미확인 ${pending}건</b>${flagged.length ? ` · 지금 ‘역할 변화’로 표시 중: ${flagged.map((d) => esc(d.name)).join(", ")}` : ""}
          <div role="status" data-vrrp-hold hidden></div>
          <div class="hint">${writable ? `장비명을 누르면 해당 장비의 모든 페이지에서 미확인 기록을 처리하고 앱의 VRRP 비교 기준을 다시 설정합니다.<br>
            <b>전체 확인</b>은 미확인 기록이 없는 장비도 포함합니다. 어느 쪽이든 활성 장비 전체 ${recheckTotal}대의 재점검을 요청하며 장비 카운터는 유지됩니다.` : "최신 점검과 연결 상태를 확인한 후 처리할 수 있습니다."}</div></div>
        ${writable ? `<div class="actions" style="margin:0;flex-wrap:wrap">${[...new Map([...openDevs, ...flagged.map((d) => [d.id, d.name])]).entries()].map(([id, name]) => `<button class="btn small" data-ack="${esc(id)}">${esc(name)} 확인 및 기준 재설정</button>`).join("")}
          <button class="btn small ghost" data-ack="">전체 확인 및 기준 재설정</button></div>` : ""}</div>` : unavailable ? "" : `<div class="vrrp-ack ok"><b>✓ 확인할 VRRP 변경이 없습니다.</b></div>`}
      <div class="actions" style="justify-content:flex-start;margin:12px 0 8px">
        <button class="btn small ${S.vrrpFilter === "all" ? "primary" : ""}" data-vf="all">전체 ${total}</button>
        <button class="btn small ${S.vrrpFilter === "open" ? "primary" : ""}" data-vf="open">미확인 ${pending}</button>
        ${offset ? `<button class="btn small" data-page="${Math.max(0, offset - VRRP_PAGE)}">이전</button>` : ""}
        ${items.length ? `<span class="hint">${offset + 1}~${offset + items.length} / ${count}건 표시</span>` : ""}
        ${offset + VRRP_PAGE < count ? `<button class="btn small" data-page="${offset + VRRP_PAGE}">다음</button>` : ""}</div>
      ${items.length ? `<div style="overflow-x:auto"><table class="dev-table vrrp-table"><thead><tr><th>상태</th><th>변경 시각</th><th>백본</th><th>그룹 (인터페이스/VRID)</th><th>변경</th><th>발견</th><th>장비 로그</th></tr></thead><tbody>${rows}</tbody></table></div>`
        : `<div class="empty"><b>${count || unavailable ? "이 페이지에 표시할 기록이 없습니다." : "해당하는 VRRP 이력이 없습니다."}</b></div>`}
    </div>`;
    updateVrrpActions();
    $$("[data-vf],[data-page]", el).forEach((b) => b.addEventListener("click", async () => {
      await loadVrrp(b.dataset.vf || S.vrrpFilter, Number(b.dataset.page || 0));
      if (S.tab === "history" && S.historyVrrp) renderVrrp();
    }));
    $$("[data-ack]", el).forEach((b) => b.addEventListener("click", async () => {
      if (vrrpHold() || S.auxFailed?.vrrp || !canAcknowledge()) return;
      if (pending > open.length && !confirm(`${b.dataset.ack ? "선택한 장비" : "전체 장비"}의 다른 페이지에 있는 미확인 기록도 처리하고 앱의 VRRP 비교 기준을 다시 설정합니다. 활성 장비 전체 ${recheckTotal}대의 재점검을 요청할까요?`)) return;
      S.ackBusy = true;
      updateVrrpActions();
      try {
        const device = b.dataset.ack || null;
        const revision = device ? revisions.devices[device] ?? "0:0:0" : revisions.all;
        const r = await api("/api/vrrp/ack", { device, revision, recheck: true });
        S.vrrpChanged = false;
        toast(r.recheck ? "기록을 확인하고 활성 장비 전체 재점검을 시작했습니다." : "기록을 확인했습니다. 다음 점검에서 VRRP 기준이 갱신됩니다.");
        await loadVrrp(S.vrrpFilter, 0);
        await refreshState();
        schedulePoll();
      } catch (e) {
        if (e.statusCode === "stale_vrrp") {
          S.vrrpChanged = true;
          await loadVrrp("open", 0);
          await refreshState();
        } else toast(e.message);
      } finally {
        S.ackBusy = false;
        if (S.tab === "history" && S.historyVrrp) renderVrrp();
      }
    }));
  }

  // ------------------------------------------------------------------ 직접 확인
  function inspectionTarget(dev) {
    if (!dev) return null;
    const {host, role, port, protocol, platform, device_type} = dev;
    return {host, role, port, protocol, platform, device_type};
  }

  function drawerDevice() {
    if (REMOTE || historicalRun() || !S.drawerTarget) return null;
    const dev = S.st.config.devices.find(d => d.id === S.drawer);
    const result = S.run?.devices?.[S.drawer];
    if (!dev?.enabled || !dev.host || dev.registration_hold || dev.driver_review_required ||
        !Object.keys(S.drawerTarget).every(k => dev[k] === S.drawerTarget[k]) ||
        (result && !sameEndpoint(result, dev))) return null;
    return dev;
  }

  // A settings edit in another window does not necessarily produce a new run.
  function refreshDrawerTarget() {
    if (S.drawerTarget && !drawerDevice()) {
      S.drawerTarget = null;
      S.consoleOut = S.diag = null;
      renderDrawer();
    }
  }

  function consoleState() {
    return S.consoleOut ||= {draft: "", output: "", status: "조회 결과가 여기에 표시됩니다."};
  }

  function prepareInspection(command) {
    if (!drawerDevice() || S.failCount || S.runError) return;
    const live = consoleState();
    // Keep any hand-edited draft. Switching checks never dispatches a command.
    if (!live.draft.trim() || live.draft === live.prepared) live.draft = live.prepared = command;
    live.suggested = live.draft === command ? "" : command;
    selectDetail("console", true);
  }

  function renderConsole(box, dev) {
    // Re-rendering the surrounding dashboard must not replace a focused input.
    if ($("#cCmd", box)) return;
    const queries = dev.platform === "aos-s"
      ? ["show interfaces brief", "show system", "show cpu", "show lacp", "show vrrp", "show logging -r"]
      : QUICK[dev.role];
    const live = consoleState();
    const host = dev.host.includes(":") ? `[${dev.host}]` : dev.host;
    box.innerHTML = `<div class="console">
      <div class="console-side">
        <p><b>실시간 조회</b> · ${esc(dev.name)} · ${esc(dev.protocol.toUpperCase())} ${esc(host)}:${dev.port}</p>
        <p class="note">이 장비에 직접 접속해 show 또는 display 명령을 실행합니다. 저장된 점검 결과는 바뀌지 않습니다.</p>
        ${live.suggested ? `<div class="note">작성 중인 명령을 유지했습니다. <button class="btn small" id="cSuggested">관련 명령 입력 · ${esc(live.suggested)}</button></div>` : ""}
        <div><label for="cCmd">조회 명령</label>
          <div class="console-entry"><input class="input mono" id="cCmd" value="${esc(live.draft)}" autocomplete="off" spellcheck="false" placeholder="예: ${esc(queries[0])}">
          <button class="btn primary" id="cRun"><span class="spin"></span>조회 실행</button></div></div>
        <p class="note">자주 쓰는 명령을 누르면 바로 조회합니다.</p>
        <div class="chips" id="cChips">${queries.map(c => `<button class="chip" data-cmd="${esc(c)}">${esc(c)}</button>`).join("")}</div>
      </div>
      <div class="term"><div class="term-head"><span id="cHead" role="status"></span>
        <button class="btn small" id="cCopy">복사</button></div><pre id="cOut" tabindex="0"></pre></div>
    </div>`;
    const input = $("#cCmd", box);
    input.addEventListener("input", () => { live.draft = input.value; live.prepared = ""; });
    $("#cSuggested", box)?.addEventListener("click", e => {
      input.value = live.draft = live.prepared = live.suggested;
      live.suggested = "";
      e.currentTarget.parentElement.remove();
      input.focus();
    });
    input.addEventListener("keydown", e => {
      if (e.key === "Enter" && !e.isComposing && !e.repeat) runConsole();
    });
    $$("#cChips .chip", box).forEach(chip => chip.addEventListener("click", () => {
      input.value = live.draft = chip.dataset.cmd;
      runConsole();
    }));
    $("#cRun", box).addEventListener("click", runConsole);
    $("#cCopy", box).addEventListener("click", () => copyText(live.output));
    showConsoleResult(live);
  }

  function showConsoleResult(live) {
    $("#cHead").textContent = live.status;
    $("#cOut").textContent = live.error || live.output;
    $("#cRun").classList.toggle("busy", !!live.running);
    $$("#cRun, #cChips .chip").forEach(b => { b.disabled = !!live.running; });
    $("#cCopy").disabled = !live.output;
  }

  async function runConsole() {
    const dev = drawerDevice(), live = S.consoleOut;
    if (!dev || !live || live.running || S.dtab !== "console") return;
    if (S.failCount || S.runError) { toast("현재 장비 정보를 다시 불러온 뒤 조회하세요."); return; }
    const input = $("#cCmd"), cmd = input.value.trim();
    if (!cmd) { input.focus(); toast("조회 명령을 입력하세요."); return; }
    input.focus({preventScroll: true});
    Object.assign(live, {running: true, status: `${cmd} 조회 중…`, output: "", error: ""});
    showConsoleResult(live);
    let result;
    try { result = await api("/api/console", {device: dev.id, command: cmd, expected: S.drawerTarget}); }
    catch (e) { result = {error: e.message}; }
    // Each opening owns its own draft, even when the same device is reopened.
    if (S.consoleOut !== live || !drawerDevice()) return;
    live.running = false;
    live.status = result.ok ? `${hms(Date.now() / 1000)} · ${result.command || cmd} (${result.duration}초)` : "조회 실패";
    live.output = result.ok ? result.output : "";
    live.error = result.ok ? "" : result.error;
    if (S.dtab === "console") showConsoleResult(live);
  }

  function drawDiag(box) {
    if (!drawerDevice()) return;
    const d = S.diag?.device === S.drawer ? S.diag : null;
    const head = `<div class="actions" style="justify-content:flex-start;margin-top:0">
        <button class="btn primary small" id="diagRun" ${d?.running ? "disabled" : ""}><span class="spin"></span>${d?.running ? "진단 중… (최대 1~2분)" : "접속 진단 실행"}</button>
        ${d?.result?.copy_text ? `<button class="btn small" id="diagCopy">결과 복사 (IP 일부 가림)</button>` : ""}</div>
      <p class="note">TCP 연결 → SSH 배너 → 암호 방식 → 인증 방식 → 로그인 → 로그인 직후 화면 → 실제 명령 순서로 시험합니다. 장비 설정은 바꾸지 않습니다.</p>`;
    let body = "";
    if (d?.result) {
      const res = d.result;
      body = `<p style="font-weight:650;color:${res.ok ? "var(--ok)" : "var(--crit)"}">${esc(res.summary)}</p>` +
        res.steps.map((s) => `<div class="diag-step ${s.ok === false ? "bad" : ""}"><span class="ic ${s.ok ? "ok" : s.ok === false ? "bad" : ""}">${s.ok ? "✓" : s.ok === false ? "✕" : "i"}</span>
          <b>${esc(s.name)}</b><div class="d">${esc(s.detail)}</div></div>`).join("") +
        (res.log ? `<details class="diag-log"><summary>상세 로그 보기</summary><pre>${esc(res.log)}</pre></details>` : "");
    } else if (d?.error) body = `<p class="err">${esc(d.error)}</p>`;
    box.innerHTML = head + body;
    $("#diagRun", box).classList.toggle("busy", !!d?.running);
    $("#diagRun", box).addEventListener("click", runDiag);
    $("#diagCopy", box)?.addEventListener("click", () => copyText(d.result.copy_text));
  }

  async function runDiag() {
    const id = S.drawer;
    if (!drawerDevice() || S.diag?.running || S.dtab !== "diag") return;
    if (S.failCount || S.runError) { toast("현재 장비 정보를 다시 불러온 뒤 진단하세요."); return; }
    const request = S.diagRequest = (S.diagRequest || 0) + 1;
    S.diag = { device: id, request, running: true };
    $("#detail-diag")?.focus?.();
    if (S.dtab === "diag") renderDrawer();
    let response;
    try { response = { result: await api("/api/diagnose", {device: id, expected: S.drawerTarget}) }; }
    catch (e) { response = { error: e.message }; }
    if (S.drawer !== id || S.diag?.request !== request || !drawerDevice()) return;
    S.diag = { device: id, request, ...response };
    if (S.dtab === "diag") renderDrawer();
  }

  function copyText(t) {
    const done = () => toast("복사했습니다.");
    if (navigator.clipboard?.writeText) navigator.clipboard.writeText(t).then(done, () => fallback());
    else fallback();
    function fallback() { const ta = document.createElement("textarea"); ta.value = t; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); done(); } catch { toast("복사하지 못했습니다."); } ta.remove(); }
  }

  // ------------------------------------------------------------------ 설정
  const switchDialog = $("#switchReviewDialog");
  const switchPreviewForm = $("#switchPreviewForm");
  const switchConfirmForm = $("#switchConfirmForm");
  const switchStatus = $("#switchStatus");
  const temporarySwitchForm=$("#switchTemporaryForm");
  let switchWindow = "", switchReceipt = null, switchRetry = null, switchBusy = false, switchLookupGeneration=0, switchPreviewPending=false;
  const switchMessages = {
    unavailable: "지금은 자동 조회를 사용할 수 없습니다. 닫은 뒤 ‘장비 추가’에서 직접 입력하세요.",
    auth_rejected: "공통 계정 인증이 거부됐습니다. 등록하지 않았습니다.",
    timeout: "응답 시간이 초과됐습니다. 등록하지 않았습니다.",
    permission_denied: "로그인은 됐지만 장비 정보를 읽을 권한이 없습니다. 등록하지 않았습니다.",
    trust_required: "신뢰 여부를 확인할 수 없습니다. 등록하지 않았습니다.",
    invalid: "관리 IP를 확인하세요. 이미 등록된 IP는 다시 등록할 수 없습니다.",
    account_required: "장비 정보를 조회하려면 공통 계정을 먼저 설정하세요.",
    busy: "진행 중인 점검 또는 조회가 끝난 뒤 다시 시도하세요.",
    stale: "등록 정보를 다시 조회해 주세요. 장비 목록은 바뀌지 않았습니다.",
  };
  function switchLock(busy) {
    switchBusy = busy;
    switchDialog.setAttribute("aria-busy", String(busy));
    $$("input, button", switchDialog).forEach(el => { el.disabled = busy; });
  }
  // Keep the IP input for this one trip to Settings only. Never retain
  // credentials, review receipts, temporary accounts or registration choices.
  let lookupDraft = null;
  function requestLookupAccount(mode, input="") {
    lookupDraft = {mode, input};
    $("#lookupReturnNote").hidden = false;
    $("#user-shared").focus();
  }
  function resumeLookup() {
    const draft = lookupDraft;
    lookupDraft = null;
    if (!draft || S.tab !== "settings" || !S.st.switch_registration_available || S.devDirty) return;
    if (draft.mode === "bulk") openBulkSwitchLookup(draft.input);
    else if (draft.mode === "single") openSwitchReview(draft.input);
    else {
      $("#addDev").click();
      $("#lookupDev")?.click();
    }
  }
  function openSwitchReview(savedIP = null) {
    if (REMOTE || !S.st?.switch_registration_available || switchDialog.open || switchBusy) return;
    if (S.devDirty) { toast("장비 입력을 마치고 자동 저장을 확인하세요."); return; }
    switchLookupGeneration++;switchPreviewForm.reset(); switchConfirmForm.reset(); temporarySwitchForm.reset();
    temporarySwitchForm.hidden=true;switchRetry=null;
    switchStatus.textContent = ""; switchReceipt = null;
    switchPreviewForm.hidden = false; switchConfirmForm.hidden = true;
    switchWindow = Array.from(crypto.getRandomValues(new Uint8Array(16)),
      byte => byte.toString(16).padStart(2,"0")).join("");
    $("#switchAccount").hidden = Boolean(S.st.credentials?.shared);
    if (savedIP !== null) {
      $("#switchHost").value = savedIP;
      switchStatus.textContent = "계정을 저장했습니다. IP를 확인한 뒤 조회를 누르세요.";
    } else if (!$("#switchAccount").hidden) switchStatus.textContent = switchMessages.account_required;
    switchDialog.showModal();
    $("#switchHost").focus();
  }
  async function discardSwitchPreview() {
    const receipt=switchReceipt?.receipt||switchRetry?.receipt;
    switchReceipt=null;switchRetry=null;
    temporarySwitchForm.reset();temporarySwitchForm.hidden=true;
    if(!receipt)return;
    switchLock(true);
    try { await api("/api/switch-registration", {action:"cancel",window:switchWindow,receipt}); }
    catch { /* Discard this window's proof locally even if the server has expired it. */ }
    finally { switchLock(false); }
  }
  async function closeSwitchReview() {
    if (!switchDialog.open) return;
    if(switchPreviewPending){
      switchLookupGeneration++;switchDialog.close();switchWindow="";
      return;
    }
    if(switchBusy)return;
    await discardSwitchPreview();
    switchWindow = ""; switchDialog.close();
    $("#addDev")?.focus();
  }
  $("#switchAccount").onclick = async () => {
    if (switchBusy) return;
    const ip = $("#switchHost").value;
    await closeSwitchReview();
    requestLookupAccount("single", ip);
  };
  $("#switchCancel").addEventListener("click", closeSwitchReview);
  $("#switchEditEndpoint").addEventListener("click", async () => {
    if (!switchDialog.open || switchBusy || !switchReceipt || REMOTE) return;
    await discardSwitchPreview();
    switchConfirmForm.reset();
    $("#switchDetected").textContent = "";
    switchPreviewForm.hidden = false; switchConfirmForm.hidden = true;
    switchStatus.textContent = "새 IP를 입력하고 다시 조회하세요. 이전 조회 결과는 등록에 쓰이지 않습니다.";
    $("#switchHost").focus();
  });
  switchDialog.addEventListener("cancel", e => { e.preventDefault(); void closeSwitchReview(); });
  $("#switchHost").addEventListener("input",()=>{
    switchLookupGeneration++;
    if(switchRetry&&!switchBusy)void discardSwitchPreview();
    if (!switchBusy && S.st?.credentials?.shared) switchStatus.textContent = "";
  });
  function openBulkSwitchLookup(savedIPs = null){
    if(S.devDirty||switchBusy||switchDialog.open){toast("장비 자동 저장이나 진행 중인 조회가 끝난 뒤 다시 시도하세요.");return;}
    const dialog=document.createElement("dialog");
    dialog.setAttribute("aria-label","IP 여러 대 조회 및 등록");
    const limit=100;
    dialog.innerHTML=`<div class="dialog-body"><h3>IP 여러 대 조회</h3><p>한 줄에 IP 하나씩 최대 ${limit}줄을 입력하세요. 공통 계정으로 조회합니다.</p><textarea aria-label="조회할 IP 목록" class="input mono" rows="6"></textarea><p class="note" role="status"></p><div class="table-scroll"><table class="dev-table"><thead><tr><th>선택</th><th>IP</th><th>확인 결과</th></tr></thead><tbody></tbody></table></div><div class="actions"><button class="btn" data-account hidden>공통 계정 설정</button><button class="btn" data-lookup>조회</button><button class="btn primary" data-register disabled>선택 등록 (0대)</button><button class="btn" data-close>닫기</button></div></div>`;
    document.body.append(dialog);
    const input=$("textarea",dialog), body=$("tbody",dialog), note=$("[role=status]",dialog);
    const lookup=$("[data-lookup]",dialog), register=$("[data-register]",dialog);
    const account = $("[data-account]",dialog);
    account.hidden = Boolean(S.st.credentials?.shared);
    if (savedIPs !== null) {
      input.value = savedIPs;
      note.textContent = "계정을 저장했습니다. IP 목록을 확인한 뒤 조회를 누르세요.";
    } else if (!account.hidden) note.textContent = switchMessages.account_required;
    account.onclick = () => {
      if (busy) return;
      dialog.close();
      requestLookupAccount("bulk", input.value);
    };
    let generation=0,busy=false,results=[];
    const window=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,"0")).join("");
    const apiRow=(action,host,extra={})=>api("/api/switch-registration",{action,window,host,port:22,...extra});
    const cancel=async receipt=>{if(receipt)try{await api("/api/switch-registration",{action:"cancel",window,receipt});}catch{}};
    const selectedRows=()=>results.filter(r=>r.status==="review"&&r.selected);
    function updateSelection(){
      const count=selectedRows().length;
      register.textContent=`선택 등록 (${count}대)`;
      register.disabled=busy||!count;
    }
    function resultRow(r){
      const tr=document.createElement("tr"),sel=document.createElement("input");
      sel.type="checkbox";
      sel.checked=r.status==="review"&&r.selected;
      sel.disabled=r.status!=="review"||input.disabled;
      sel.setAttribute("aria-label",r.host+" 선택");
      sel.onchange=()=>{r.selected=sel.checked;updateSelection();};
      const c=document.createElement("td");c.append(sel);tr.append(c);
      for(const value of [r.host, r.status==="review" ? [r.detected_hostname,r.detected_model_label,r.detected_role||"BB"].join(" · ") : r.message]){const td=document.createElement("td");td.textContent=value;tr.append(td);}
      return tr;
    }
    function render(){
      body.replaceChildren(...results.map(resultRow));
      updateSelection();
    }
    input.oninput=()=>{generation++;results=[];render();note.textContent="입력이 바뀌었습니다. 다시 조회하세요.";};
    dialog.addEventListener("close",()=>{generation++;dialog.remove();});
    $("[data-close]",dialog).onclick=()=>dialog.close();
    lookup.onclick=async()=>{
      if(busy)return;
      const hosts=input.value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
      if(!hosts.length){note.textContent="조회할 IP를 입력하세요.";return;}
      if(hosts.length>limit){
        note.textContent=`빈 줄을 제외하고 ${hosts.length}줄을 입력했습니다. ${limit}줄씩 나누어 조회하세요.`;
        return;
      }
      busy=true;const id=++generation;results=[];render();lookup.disabled=account.disabled=true;
      let needsAccount = false;
      const seen=new Set(), registered=new Set(S.st.config.devices.map(d=>d.host.toLowerCase()));
      for(const host of hosts){
        if(id!==generation||!dialog.open)break;
        const canonical=host.toLowerCase();let row={host,status:"invalid"};
        if(seen.has(canonical))row.message="입력 내 중복";
        else if(registered.has(canonical))row.message="이미 등록됨";
        else if(needsAccount)row.message=switchMessages.account_required;
        else {
          note.textContent=host+" 조회 중";
          try{const reply=await apiRow("preview",host);await cancel(reply.receipt);row=reply.identity_status==="verified"?{...reply,host}:{...row,message:"모델 미확인 (단건 등록에서 확인)" };}
          catch(e){
            needsAccount = e.statusCode === "account_required";
            row.message=switchMessages[e.statusCode]||"조회 실패";
          }
        }
        seen.add(canonical);
        if(id!==generation||!dialog.open)break;
        row.selected=row.status==="review";
        results.push(row);
        body.append(resultRow(row));
        updateSelection();
      }
      busy=false;lookup.disabled=account.disabled=false;updateSelection();
      if(id!==generation || !dialog.open)return;
      const success = results.filter(r=>r.status==="review").length;
      const counts = `성공 ${success}대 · 조회 불가 ${results.length-success}대`;
      account.hidden = !needsAccount && (success > 0 || Boolean(S.st.credentials?.shared));
      note.textContent = success ? `조회 완료 · ${counts}. 등록할 장비를 선택하세요.` :
        `${counts}. ${needsAccount ? switchMessages.account_required : "각 행의 확인 결과를 확인하세요."}`;
    };
    register.onclick=async()=>{
      if(busy)return;const selected=selectedRows();
      if(!selected.length||!confirm(selected.length+"대만 등록하시겠습니까? 등록 직전에 장비 정보를 재확인합니다."))return;
      busy=true;lookup.disabled=true;const id=++generation;let count=0;
      input.disabled=true;render();
      try{
        for(const row of selected){
          if(id!==generation||!dialog.open)break;
          let latest;
          try{latest=await apiRow("preview",row.host);if(id!==generation||!dialog.open||latest.identity_status!=="verified"||latest.detected_hostname!==row.detected_hostname||latest.detected_model_label!==row.detected_model_label||latest.detected_role!==row.detected_role){await cancel(latest.receipt);row.status="stale";row.message="장비 정보 변경: 다시 조회";continue;}
            await apiRow("confirm",row.host,{receipt:latest.receipt,label:latest.detected_hostname||row.host});count++;row.status="registered";row.message="등록됨";
          }catch(e){await cancel(latest?.receipt);row.status="failed";row.message=switchMessages[e.statusCode]||"등록 확인 필요";}
        }
      }finally{
        // The ordinary Settings save serializes the actual roster DOM. A
        // state-only refresh leaves freshly registered rows absent from that
        // form and the following save treats them as removals.
        await refreshState();
        if(count&&S.tab==="settings"&&!S.devDirty){
          $("#devBody").innerHTML=devTableRows(S.st.config.devices,S.st.baseline_times||{});
          settingsBase.devices=settingsCopy(S.st.config.devices);
          bindDevRows();renderDeviceAccountStates();renderBar();renderVerdict();renderTopo();
        }
        busy=false;input.disabled=false;lookup.disabled=false;render();note.textContent=count+"대 등록 완료";
      }
    };
    dialog.showModal();
    input.focus();
  }
  function showSwitchPreview(preview,temporary=false){
    if(preview.status!=="review")throw new Error("unexpected preview");
    switchRetry=null;temporarySwitchForm.hidden=true;
    switchReceipt=preview;
    $("#switchAlternateOptions").hidden=!temporary;$("#switchOpenAccountAfter").checked=false;
    $("#switchDetected").textContent =
      [preview.host, "SSH 22", preview.detected_hostname || "호스트명 미확인", preview.detected_model_label || "모델 미확인", preview.detected_role || "BB",preview.detected_os||"",preview.detected_version||""].filter(Boolean).join(" · ");
    $("#switchRecommended").textContent=preview.recommended_commands?.length
      ? "등록된 모델의 점검 항목 (추천만, 현재 실행하지 않음): "+preview.recommended_commands.join(" · ")
      : "등록된 모델별 명령 추천 없음";
    const group=$("#switchGroup");
    group.replaceChildren(new Option("기본 소속","auto"),new Option("미분류",""),
      ...(S.st.config.topology ? window.NetcheckTopology?.groupOptions(S.st.config.topology) || [] : [])
        .map(([id,label])=>new Option(label,id)));
    $("#switchName").value = (preview.detected_hostname || preview.host).slice(0,40);
    $("#switchModel").value = preview.detected_model_label || "";
    switchPreviewForm.hidden=true;switchConfirmForm.hidden=false;
    switchStatus.textContent=preview.identity_status==="partial"?"모델을 확인할 때까지 점검에서 제외됩니다.":"표시값을 검토한 뒤 등록하세요.";
  }
  temporarySwitchForm.addEventListener("submit",async e=>{
    e.preventDefault();
    if(REMOTE||!switchDialog.open||switchBusy||!switchRetry)return;
    const {receipt,host,port}=switchRetry;
    if(host!==$("#switchHost").value.trim()||port!==22){
      await discardSwitchPreview();return;
    }
    const username=$("#switchTemporaryUser").value.trim(),password=$("#switchTemporaryPassword").value;
    temporarySwitchForm.reset();temporarySwitchForm.hidden=true;switchRetry=null;
    switchLock(true);
    try{
      showSwitchPreview(await api("/api/switch-registration",{
        action:"retry_temporary",window:switchWindow,receipt,host,port,username,password}),true);
    }catch(err){
      switchStatus.textContent=err.statusCode==="auth_rejected"?"임시 계정 인증이 거부됐습니다. 등록하지 않았습니다.":
        switchMessages[err.statusCode]||"이번 조회를 확인하지 못했습니다. 등록하지 않았습니다.";
    }finally{switchLock(false);$(switchReceipt?"#switchName":"#switchHost").focus();}
  });
  switchPreviewForm.addEventListener("submit", async e => {
    e.preventDefault();
    if (!switchDialog.open || REMOTE || switchBusy || switchReceipt) return;
    if(switchRetry)await discardSwitchPreview();
    const host = $("#switchHost").value.trim(), port = 22;
    switchStatus.textContent = "스위치 정보를 확인 중입니다.";
    const currentWindow=switchWindow, lookup=++switchLookupGeneration;
    const current=()=>switchDialog.open&&currentWindow===switchWindow&&lookup===switchLookupGeneration;
    switchPreviewPending=true;switchLock(true);
    // Input edits or closing the dialog revoke this pending result. No
    // changed IP may inherit the old result or approval receipt.
    $("#switchHost").disabled=$("#switchCancel").disabled=false;
    try {
      const preview = await api("/api/switch-registration", {action:"preview",window:currentWindow,host,port,allow_temporary:true});
      if(!current()){
        try{await api("/api/switch-registration",{action:"cancel",window:currentWindow,receipt:preview.receipt});}catch{}
        return;
      }
      showSwitchPreview(preview);
    } catch (e) {
      if(!current()){
        if(e.switchRetryReceipt)try{await api("/api/switch-registration",{action:"cancel",window:currentWindow,receipt:e.switchRetryReceipt});}catch{}
        return;
      }
      $("#switchAccount").hidden = e.statusCode !== "account_required";
      if(e.switchRetryReceipt){
        switchRetry={receipt:e.switchRetryReceipt,host,port};
        temporarySwitchForm.hidden=false;
      }
      switchStatus.textContent = switchMessages[e.statusCode] || "장비 정보를 확인하지 못했습니다. 등록하지 않았습니다.";
    } finally {
      switchPreviewPending=false;switchLock(false);
      if(switchDialog.open){
        if(!current())switchStatus.textContent="입력이 변경되었습니다. 새 IP의 정보를 조회하세요.";
        $(switchReceipt ? "#switchName" : switchRetry?"#switchTemporaryUser":"#switchHost").focus();
      }
    }
  });
  switchConfirmForm.addEventListener("submit", async e => {
    e.preventDefault();
    if (!switchDialog.open || REMOTE || switchBusy || !switchReceipt) return;
    // Require the separate confirm button, not implicit Enter while editing a display field.
    if (e.submitter !== $("#switchConfirm")) return;
    const {receipt,host,port} = switchReceipt;
    const label = $("#switchName").value.trim(), model_label = $("#switchModel").value.trim();
    const defaultModel = switchReceipt.detected_model_label || "";
    const openAccount=!$("#switchAlternateOptions").hidden&&$("#switchOpenAccountAfter").checked;
    switchStatus.textContent = "등록 중입니다.";
    switchLock(true);
    try {
      const reply = await api("/api/switch-registration", {action:"confirm",window:switchWindow,receipt,host,port,label,
        ...(model_label !== defaultModel ? {model_label} : {}),
        ...($("#switchGroup").value!=="auto"?{group_id:$("#switchGroup").value}:{})});
      if (reply.status !== "registered") throw new Error("unexpected registration");
      switchReceipt = null;
      switchWindow = "";
      await refreshState();
      switchDialog.close();
      if (S.tab === "settings") {
        // Refresh just the roster; leave other Settings fields untouched.
        $("#devBody").innerHTML = devTableRows(S.st.config.devices, S.st.baseline_times || {});
        settingsBase.devices=settingsCopy(S.st.config.devices);
        bindDevRows(); renderDeviceAccountStates();
        $("#addDev")?.focus();
      }
      const added=S.st.config.devices.find(d=>d.id===reply.device_id);
      toast(added?.registration_hold ? "점검에서 제외한 상태로 등록했습니다. 모델과 계정을 확인한 뒤 ‘다음 점검’을 켜세요." : "장비 한 대를 등록했습니다.");
      if(openAccount&&added?.registration_hold==="account")await openAccountReview(added.id);
    } catch (e) {
      switchReceipt = null;
      switchPreviewForm.hidden = false; switchConfirmForm.hidden = true;
      switchStatus.textContent = switchMessages[e.statusCode] || "등록 응답을 확인하지 못했습니다. 장비 목록을 먼저 확인하세요.";
    }
    finally { switchLock(false); if (switchDialog.open) $("#switchHost").focus(); }
  });
  switchConfirmForm.addEventListener("keydown", e => {
    if (e.key === "Enter" && e.target instanceof HTMLInputElement && !e.isComposing) e.preventDefault();
  });

  // A model review receipt is bound to this window, selected device, item
  // and exact tested command. UI edits cannot change a pending review.
  const modelDialog = $("#modelCommandDialog");
  let modelGroups=[], modelWindow="", modelReceipt=null, modelBusy=false, modelMode="", modelVerified=false;
  let modelLoading=false, modelOpenRevision=0, modelOpenNotice=null;
  const modelGroup = $("#modelCommandGroup"), modelItem = $("#modelCommandItem"), modelDevice = $("#modelCommandDevice");
  const modelText = $("#modelCommandText"), modelStatus=$("#modelCommandStatus"), modelTargets=$("#modelCommandTargets");
  const modelApi = (action, extra={})=>api("/api/model-command",{action,window:modelWindow,...extra});
  const modelBlankRow = ()=>$$("#devBody tr:not(.fixed-row):not(.group-row)")
    .find(tr=>!$("[data-f=host]",tr)?.value.trim());
  function modelOpenBlock(){
    if(REMOTE)return ["읽기 전용 화면에서는 모델을 편집할 수 없습니다."];
    if(historicalRun())return [S.run?.trigger === "device-recheck" ? "단독 재점검 결과를 보고 있습니다. 전체 점검 결과에서 다시 확인하세요." : "과거 점검 결과를 보고 있습니다. 최신 결과에서 다시 확인하세요.","최신 결과로 돌아가기",async()=>{
      if(await loadRun(null))void openModelCommand();}];
    const blank=modelBlankRow();
    if(blank)return ["장비 목록에 IP를 입력하지 않은 빈 행이 있습니다. 입력을 마치거나 해당 행만 제거하세요.","빈 행 확인",()=>{
      const row=modelBlankRow();if(row){row.scrollIntoView({block:"center"});$("[data-f=host]",row)?.focus();}}];
    if(S.devDirty)return ["저장하지 않은 장비 설정이 있습니다. 입력을 마치고 자동 저장 실패 시 ‘장비 저장 다시 시도’를 누르세요.","장비 설정 확인",()=>{
      $("#devBody")?.scrollIntoView({block:"start"});$("#devBody [data-f=host]")?.focus();}];
    if(S.st?.engine?.running)return ["다른 점검이 진행 중입니다. 완료 후 다시 조회하세요.","다시 조회",async()=>{
      await refreshState();void openModelCommand();}];
    if(S.st?.model_command_available!==true||S.offlineMessage)
      return ["모델 정보를 사용할 수 없습니다. 프로그램 연결 상태를 확인하세요.","다시 열기",async()=>{
        await refreshState();void openModelCommand();}];
    return null;
  }
  function syncModelOpenNotice(){
    const status=$("#modelCommandOpenStatus"),action=$("#modelCommandOpenAction");
    if(!status||!action)return;
    status.textContent=modelOpenNotice?.[0]||"";
    action.hidden=!modelOpenNotice?.[1];action.textContent=modelOpenNotice?.[1]||"";
    action.onclick=modelOpenNotice?.[2]||null;
  }
  function showModelOpenNotice(notice){modelOpenNotice=notice;syncModelOpenNotice();}
  const modelCanOpen = ()=>!modelOpenBlock();
  const modelSelection=()=>{
    const group=modelGroups[Number(modelGroup.value)];
    const item=group?.items.find(x=>x.item===modelItem.value);
    const device=group?.devices.find(x=>x.id===modelDevice.value);
    return group&&item&&device?{group,item,device}:null;
  };
  function modelOptions(control, rows) {
    control.replaceChildren(...rows.map(([value,label])=>new Option(label,value)));
  }
  function modelButtons() {
    const selection=modelSelection();
    const current=modelDialog.open&&modelCanOpen()&&!modelBusy&&!modelLoading;
    const locked=!!modelReceipt;
    for(const node of $$("[data-model-trial], #modelCommandActions button:not(#modelCommandClose)",modelDialog)){
      node.hidden=!modelGroups.length;
    }
    $("#modelCommandInspect").disabled=$("#modelCommandRetry").disabled=modelBusy||modelLoading;
    [modelGroup,modelItem,modelDevice,modelText,...$$("button",$("#modelCommandExamples"))].forEach(node=>node.disabled=!current||locked);
    $("#modelCommandPrepare").disabled=!current||locked||!selection||selection.item.restore_only||!modelText.value.trim();
    modelText.readOnly=!!selection?.item.extra;
    $("#modelCommandRestore").textContent=selection?.item.extra?"추가 명령 적용 해제 확인":"기본값 복원 확인";
    $("#modelCommandRestoreConfirm").textContent=selection?.item.extra?"적용 해제 확정":"기본값 복원 확정";
    $("#modelCommandTrial").disabled=!current||!locked||modelMode!=="trial"||modelVerified;
    $("#modelCommandApply").disabled=!current||!locked||modelMode!=="trial"||!modelVerified;
    $("#modelCommandRestore").disabled=!current||locked||!selection?.device.overrides?.[selection.item.item];
    $("#modelCommandRestoreConfirm").disabled=!current||!locked||modelMode!=="restore";
    $("#modelCommandCancel").disabled=modelBusy;
    $("#modelCommandClose").disabled=modelBusy;
    for(const id of ["Maker","Name","Role","Platform","Device","Register"]){
      const node=$("#modelCatalog"+id);if(node)node.disabled=!current||locked;
    }
    for(const id of ["Model","Item","Title","Command","Mode","Save","Delete"]){
      const node=$("#modelDraft"+id);if(node)node.disabled=!current||locked||!modelCatalogDrafts.length;
    }
    const deleteDraft=$("#modelDraftDelete");if(deleteDraft)deleteDraft.disabled||=!selectedModelDraft();
    for(const id of ["modelExecutionItem","modelExecutionMode","modelExecutionSave"]){
      const el=$("#"+id);if(el)el.disabled=!current||locked||!selectedDraftModel()?.execution_items?.length;
    }
    modelDialog.setAttribute("aria-busy",String(modelBusy||modelLoading));
  }
  function modelInput() {
    const chosen=modelSelection();
    modelText.value=chosen?(chosen.device.overrides?.[chosen.item.item]||chosen.item.default):"";
    $("#modelCommandDefault").textContent=chosen?(chosen.item.extra?"원본 보관용 추가 명령 (판정 제외): ":"기본 우선 명령: ")+chosen.item.default:"검증된 모델 정보가 없습니다. 기존 점검을 먼저 실행하세요.";
    if(chosen?.device.inactive_overrides?.includes(chosen.item.item))$("#modelCommandDefault").textContent+=" · 계정 변경 또는 승인 재확인 필요 (저장값 미실행)";
    $("#modelCommandScope").textContent=chosen?chosen.group.role+" / "+chosen.group.platform+" · 현재 확인 "+chosen.group.devices.length+"대":"";
    const examples=$("#modelCommandExamples");examples.replaceChildren();
    if(chosen)for(const example of chosen.item.examples){
      const button=document.createElement("button");button.type="button";button.className="btn small";
      button.textContent=example;button.onclick=()=>{if(!modelReceipt&&!modelBusy){modelText.value=example;modelButtons();}};
      examples.append(button);
    }
    modelTargets.replaceChildren();modelButtons();
  }
  function modelSelectGroup(){
    const group=modelGroups[Number(modelGroup.value)];
    modelOptions(modelItem,(group?.items||[]).map(item=>[item.item,item.extra?(item.label||item.default)+" · 추가 조회":(item.label||item.item)]));
    modelOptions(modelDevice,(group?.devices||[]).map(d=>[d.id,d.name+" · "+d.firmware]));
    modelInput();
  }
  let modelCatalogDrafts=[];
  const selectedDraftModel=()=>modelCatalogDrafts[Number($("#modelDraftModel").value)];
  const selectedModelDraft=()=>selectedDraftModel()?.drafts?.find(r=>r.id===$("#modelDraftItem").value);
  function draftInputs(){
    const row=selectedModelDraft();
    $("#modelDraftTitle").value=row?.title||"";
    $("#modelDraftCommand").value=row?.command||"";
    $("#modelDraftMode").value=row?.mode||"once";
    const criteria=row?.criteria;
    $("#modelMetricEnabled").checked=!!criteria;
    $("#modelMetricFields").hidden=!criteria;
    for(const [id,key] of [["Label","label"],["Unit","unit"],["Direction","direction"],["Warning","warning"],["Critical","critical"]])$("#modelMetric"+id).value=criteria?.[key]||(key==="direction"?"gte":"");
    modelButtons();
  }
  function modeInput(){
    const selected=selectedDraftModel()?.execution_items?.find(row=>row.id===$("#modelExecutionItem").value);
    $("#modelExecutionMode").value=selected?.mode||"required";
  }
  function modeItems(preferred){
    const m=selectedDraftModel();modelOptions($("#modelExecutionItem"),(m?.execution_items||[]).map(r=>[r.id,r.label]));
    if(preferred&&m?.execution_items?.some(r=>r.id===preferred))$("#modelExecutionItem").value=preferred;
    modeInput();
  }
  async function saveMode(){
    const m=selectedDraftModel(),item=$("#modelExecutionItem").value,mode=$("#modelExecutionMode").value;
    if(!m||!item||modelBusy||modelLoading||modelReceipt||!modelCanOpen())return;
    const key=[m.manufacturer,m.model,m.role,m.platform],status=$("#modelExecutionStatus");
    modelBusy=true;modelButtons();
    try{
      const response=await modelApi("execution_mode_save",{model_key:key,item,mode});
      if(response.status!=="saved")throw Error("mode save");
      await Promise.all([modelRefresh(), refreshState()]);
      const index=modelCatalogDrafts.findIndex(x=>[x.manufacturer,x.model,x.role,x.platform].every((v,i)=>v===key[i]));
      if(index>=0){$("#modelDraftModel").value=String(index);draftItems();modeItems(item);}
      status.textContent="실행 분류를 저장했습니다.";
    }catch(e){status.textContent="저장하지 못했습니다. 기존 설정을 확인하세요.";}
    finally{modelBusy=false;modelButtons();}
  }
  function draftItems(preferred){
    const m=selectedDraftModel();
    modelOptions($("#modelDraftItem"),[["","새 초안"],...(m?.drafts||[]).map(r=>[r.id,r.title+" · "+(r.applied?"적용":r.previous_applied?"이전 명령 적용 중":!r.supported?"미적용 (지원 확인 필요)":"미적용")])]);
    if(preferred&&m?.drafts?.some(r=>r.id===preferred))$("#modelDraftItem").value=preferred;
    draftInputs();modeItems();
  }
  async function editCatalogDraft(remove=false){
    const m=selectedDraftModel(),current=selectedModelDraft(),status=$("#modelDraftStatus");
    if(!m||modelBusy||modelLoading||modelReceipt||!modelCanOpen()||remove&&!current)return;
    if(remove&&(current.applied||current.previous_applied)){status.textContent="시험 명령 목록에서 현재 적용된 추가 명령을 먼저 검토 후 해제하세요.";return;}
    if(remove&&!window.confirm(current.title+" 초안만 삭제합니다. 적용된 명령은 변경하지 않습니다. 계속할까요?"))return;
    const title=$("#modelDraftTitle").value,command=$("#modelDraftCommand").value,mode=$("#modelDraftMode").value;
    if(!remove&&(!title.trim()||!command.trim())){status.textContent="초안 이름과 조회 명령을 입력하세요.";return;}
    const key=[m.manufacturer,m.model,m.role,m.platform];
    modelBusy=true;modelButtons();
    try{
      const fields={model_key:key,draft_id:current?.id||null,revision:current?.revision??null};
      if(!remove){
        Object.assign(fields,{title,command,mode});
        if($("#modelMetricEnabled").checked)fields.criteria={
          label:$("#modelMetricLabel").value.trim(),unit:$("#modelMetricUnit").value.trim(),
          direction:$("#modelMetricDirection").value,warning:$("#modelMetricWarning").value,critical:$("#modelMetricCritical").value};
      }
      const result=await modelApi(remove?"draft_delete":"draft_save",fields);
      if(result.status!==(remove?"deleted":"saved"))throw Error("draft not saved");
      await modelRefresh();
      const index=modelCatalogDrafts.findIndex(x=>[x.manufacturer,x.model,x.role,x.platform].every((v,i)=>v===key[i]));
      if(index>=0){$("#modelDraftModel").value=String(index);draftItems(result.draft?.id);}
      status.textContent=remove?"초안만 삭제했습니다.":result.draft?.id?"초안을 저장했습니다. 실제 명령은 아직 적용하지 않았습니다. 상단의 검증된 모델 명령 목록에서 추가 조회를 선택해 시험하세요.":"초안을 저장했습니다.";
    }catch(error){
      status.textContent=error.statusCode==="draft_invalid_or_stale"?"중복 이름·명령, 허용되지 않는 조회 명령 또는 변경된 초안을 확인하세요.":"저장하지 못했습니다. 기존 값과 입력을 유지합니다.";
    }finally{modelBusy=false;modelButtons();}
  }
  function renderModelCatalog(catalog){
    const rows=$("#modelCatalogRows"),device=$("#modelCatalogDevice");
    if(!rows||!device)return;
    rows.replaceChildren();
    const models=Array.isArray(catalog?.models)?catalog.models:[];
    const unknown=Array.isArray(catalog?.unknown)?catalog.unknown:[];
    const previous=selectedDraftModel(),previousDraft=selectedModelDraft()?.id;
    modelCatalogDrafts=models;
    $("#modelDraftFields").hidden=!models.length;
    modelOptions($("#modelDraftModel"),models.map((m,i)=>[String(i),m.manufacturer+" "+m.model+" · "+m.role]));
    if(previous){
      const index=models.findIndex(m=>m.manufacturer===previous.manufacturer&&m.model===previous.model&&m.role===previous.role&&m.platform===previous.platform);
      if(index>=0)$("#modelDraftModel").value=String(index);
    }
    draftItems(previousDraft);
    for(const m of models){
      const p=document.createElement("p");
      const origin={manual:"수동",automatic:"자동",both:"자동·수동"}[m.origin]||"미확인";
      p.textContent=m.manufacturer+" "+m.model+" · "+m.role+" / "+m.platform+" · "+origin+" · 연결 "+m.devices.length+"대";
      rows.append(p);
      for(const d of m.devices){
        const detail=document.createElement("p");detail.className="note";
        detail.textContent=d.name+" · "+(d.firmware||"펌웨어 미확인")+" · "+({verified:"현재 확인",pending:"재확인 대기",manual:"수동 지정 · 미확인",conflict:"관측값 불일치 · 재확인 필요"}[d.state]||"모델 미확인");
        if(d.conflict_review&&d.observed_model){
          detail.append(document.createTextNode(" · 현재 관측 "+d.observed_model+" / "+d.observed_firmware+" "));
          const resolve=document.createElement("button");resolve.type="button";resolve.className="btn small";
          resolve.textContent="관측 모델로 재확인";
          resolve.onclick=async()=>{
            if(modelBusy||modelLoading||modelReceipt||!modelCanOpen())return;
            if(!window.confirm(d.name+"의 기존 "+m.model+" 연결을 관측된 "+d.observed_model+"로 바꿉니다. 이 장비의 이전 승인 명령은 해제되며 재시험이 필요합니다. 기록은 보존됩니다. 계속할까요?"))return;
            modelBusy=true;modelButtons();resolve.disabled=true;
            try{
              const result=await modelApi("resolve_model_conflict",{device_id:d.id,presented_scope:d.conflict_review});
              if(result.status!=="resolved")throw Error("stale");
              await modelRefresh();
              $("#modelCatalogStatus").textContent="이 장비만 관측 모델로 재확인했습니다. 기존 승인 명령은 재시험이 필요합니다.";
            }catch(error){$("#modelCatalogStatus").textContent="관측 근거가 바뀌었거나 저장할 수 없습니다. 다시 조회 후 확인하세요.";}
            finally{modelBusy=false;resolve.disabled=false;modelButtons();}
          };detail.append(resolve);
        }
        rows.append(detail);
      }
    }
    for(const d of unknown){
      const p=document.createElement("p");p.className="note";p.textContent=d.name+" · 모델 미확인";rows.append(p);
    }
    if(!models.length&&!unknown.length){const p=document.createElement("p");p.textContent="저장된 모델이 없습니다.";rows.append(p);}
    modelOptions(device,[["","장비 없이 모델 저장"],...unknown.map(d=>[d.id,d.name+" · "+d.role])]);
    device.onchange=()=>{
      const d=unknown.find(x=>x.id===device.value);if(d){
        $("#modelCatalogRole").value=d.role;$("#modelCatalogPlatform").value=d.platform;
      }
    };
  }
  async function registerCatalogModel(){
    if(modelBusy||modelLoading||modelReceipt||!modelCanOpen())return;
    const status=$("#modelCatalogStatus");
    const maker=$("#modelCatalogMaker").value.trim(),model=$("#modelCatalogName").value.trim();
    if(!maker||!model){status.textContent="제조사와 모델명을 입력하세요.";return;}
    modelBusy=true;modelButtons();
    try{
      const result=await modelApi("register_model",{manufacturer:maker,model,
        role:$("#modelCatalogRole").value,platform:$("#modelCatalogPlatform").value,
        device_id:$("#modelCatalogDevice").value||null});
      if(result.status!=="registered")throw new Error("not saved");
      status.textContent="모델을 저장했습니다. 명령 적용에는 실제 장비 재확인이 필요합니다.";
      await modelRefresh();
    }catch(error){
      status.textContent=error.statusCode==="model_conflict"?"기존 모델 또는 장비 구분·OS와 다릅니다. 연결을 확인하세요.":"저장하지 못했습니다. 기존 값과 입력을 유지합니다.";
    }finally{modelBusy=false;modelButtons();}
  }
  async function modelRefresh(revision=modelOpenRevision) {
    const previous=modelSelection();
    const data=await modelApi("status");
    if(revision!==modelOpenRevision||!modelDialog.open)return false;
    if(data.status!=="ready"||!Array.isArray(data.groups))throw new Error("model scope unavailable");
    modelGroups=data.groups;
    $("#modelCommandRetry").hidden=$("#modelCommandInspect").hidden=!!modelGroups.length;
    if(!modelGroups.length){
      const {active,needsSetup}=accountReadiness();
      $("#modelCommandInspect").textContent=!active?"장비 목록으로 이동":needsSetup?"계정 입력으로 이동":"지금 점검으로 이동";
      modelStatus.textContent="아직 검증된 모델이 없습니다. "+(!active?"장비를 추가하거나 점검 대상을 ON으로 바꾼 뒤 점검하세요.":
        needsSetup?"접속 계정을 저장한 뒤 점검하세요.":"점검에서 모델이 확인되면 여기서 명령을 시험할 수 있습니다.");
    }else if(!previous)modelStatus.textContent="시험할 장비와 명령을 확인하세요.";
    renderModelCatalog(data.catalog);
    modelOptions(modelGroup,modelGroups.map((g,i)=>[String(i),g.model+" · "+g.role+" · "+g.devices.length+"대"]));
    if(previous){
      const index=modelGroups.findIndex(g=>g.model===previous.group.model&&g.role===previous.group.role&&g.platform===previous.group.platform);
      if(index>=0)modelGroup.value=String(index);
    }
    modelSelectGroup();
    if(previous){
      if([...modelItem.options].some(o=>o.value===previous.item.item))modelItem.value=previous.item.item;
      if([...modelDevice.options].some(o=>o.value===previous.device.id))modelDevice.value=previous.device.id;
      modelInput();
    }
    return true;
  }
  async function modelLoadChoices(){
    if(modelBusy||modelLoading||!modelDialog.open)return;
    const revision=modelOpenRevision,block=modelOpenBlock();
    const retry=$("#modelCommandRetry"),inspect=$("#modelCommandInspect");
    if(block){modelStatus.textContent=block[0];retry.hidden=false;modelButtons();return;}
    modelLoading=true;retry.hidden=true;inspect.hidden=true;
    modelStatus.textContent="검증된 모델을 확인 중입니다.";modelButtons();
    try{
      if(!await modelRefresh(revision)||revision!==modelOpenRevision)return;
      showModelOpenNotice(null);
    }catch(error){
      if(revision!==modelOpenRevision||!modelDialog.open)return;
      modelStatus.textContent=error.statusCode==="busy"?"다른 점검이 진행 중입니다. 완료 후 다시 조회하세요.":"모델 정보를 확인하지 못했습니다. 기존 설정은 유지됩니다.";
      showModelOpenNotice([modelStatus.textContent,"다시 열기",()=>void openModelCommand()]);
      retry.hidden=false;
    }finally{
      if(revision===modelOpenRevision&&modelDialog.open){
        modelLoading=false;modelButtons();
        if(!inspect.hidden)inspect.focus();
        else if(!retry.hidden)retry.focus();
        else if(!modelGroup.disabled)modelGroup.focus();
      }
    }
  }
  async function openModelCommand(){
    if(modelDialog.open)return;
    const block=modelOpenBlock();
    if(block){showModelOpenNotice(block);return;}
    showModelOpenNotice(null);
    try{
      modelOpenRevision++;
      modelWindow=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,"0")).join("");
      modelReceipt=null;modelMode="";modelVerified=false;modelGroups=[];modelLoading=false;
      modelOptions(modelGroup,[]);modelSelectGroup();
      modelDialog.showModal();
      await modelLoadChoices();
    }catch{
      modelLoading=false;modelWindow="";
      if(modelDialog.open)modelDialog.close();
      showModelOpenNotice(["모델 명령어 창을 열지 못했습니다. 기존 설정은 유지됩니다.","다시 열기",()=>void openModelCommand()]);
      $("#modelCommandOpen")?.focus();
    }
  }
  function modelFields(){
    const selected=modelSelection();
    return selected?{device_id:selected.device.id,item:selected.item.item,command:modelText.value.trim()}:null;
  }
  function modelShowTargets(ids, fields, restore){
    const current=modelSelection();
    if(!current||!Array.isArray(ids)||!ids.length||ids.some(id=>typeof id!=="string"))throw new Error("invalid target roster");
    modelTargets.replaceChildren();
    const summary=document.createElement("p");
    summary.textContent=(restore?(current.item.extra?"추가 명령 적용 해제 대상 ":"기본값 복원 대상 "):"적용 대상 ")+ids.length+"대 · "+current.group.model+" / "+fields.item.toUpperCase();
    modelTargets.append(summary);
    const previous=document.createElement("p");
    previous.textContent="현재: "+(current.device.overrides?.[fields.item]||(current.item.extra?"미적용":current.item.default))+" → "+(restore?(current.item.extra?"미사용":current.item.default):fields.command);
    modelTargets.append(previous);
    const list=document.createElement("ul");
    for(const id of ids){
      const exact=current.group.devices.find(d=>d.id===id);
      const saved=S.st?.config.devices.find(d=>d.id===id);
      const li=document.createElement("li");
      li.textContent=(exact?.name||saved?.name||id)+" · "+(exact?.site||saved?.site||"사업장 미확인")+" · "+(exact?.firmware||"현재 버전 미확인")+(id===fields.device_id&&!restore?" · 시험 장비":"");
      list.append(li);
    }
    modelTargets.append(list);
    if(new Set(current.group.devices.map(d=>d.firmware)).size>1){
      const warning=document.createElement("p");warning.textContent="펌웨어가 다릅니다. 선택 장비의 해석 결과만 확인됩니다.";modelTargets.append(warning);
    }
  }
  async function modelDiscard(){
    if(modelBusy)return;
    const receipt=modelReceipt,mode=modelMode;
    modelReceipt=null;modelMode="";modelVerified=false;
    if(receipt){
      modelBusy=true;modelButtons();
      try{await modelApi(mode==="restore"?"restore_cancel":"cancel",{receipt});}catch{}
      finally{modelBusy=false;}
    }
    modelInput();
  }
  async function modelClose(){
    if(modelBusy)return;
    modelOpenRevision++;modelLoading=false;
    await modelDiscard();
    modelWindow="";modelDialog.close();$("#modelCommandOpen")?.focus();
  }
  async function modelPrepare(restore){
    if(modelBusy||modelLoading||modelReceipt||!modelCanOpen())return;
    const fields=modelFields();if(!fields||(!restore&&!fields.command))return;
    modelBusy=true;modelButtons();modelStatus.textContent="대상을 확인 중입니다.";
    try{
      const scope=modelSelection()?.group.presented_scope;
      if(!restore&&!/^[a-f0-9]{64}$/.test(scope||""))throw new Error("unverified presentation");
      const body=restore?{device_id:fields.device_id,item:fields.item}:{...fields,presented_scope:scope};
      const reply=await modelApi(restore?"restore_prepare":"prepare",body);
      if(reply.status!=="ready"||!reply.receipt)throw new Error("scope changed");
      modelReceipt=reply.receipt;modelMode=restore?"restore":"trial";modelVerified=false;
      modelShowTargets(reply.device_ids,fields,restore);
      modelStatus.textContent=restore?"대상을 확인한 뒤 기본값 복원을 확정하세요.":"선택한 한 대에서만 시험합니다. 아직 적용하지 않았습니다.";
    }catch(e){
      modelStatus.textContent="대상 모델 또는 명령을 확인할 수 없습니다. 설정은 변경하지 않았습니다.";
      if(!restore&&e.statusCode==="stale"){
        try{
          await modelRefresh();
          modelStatus.textContent="시험 대상을 다시 확인하세요. 이전 대상 또는 명령으로 시험하지 않았으며 설정은 그대로입니다.";
        }catch{
          modelGroups=[];modelOptions(modelGroup,[]);modelSelectGroup();
          modelStatus.textContent="현재 대상을 확인할 수 없습니다. 창을 닫고 다시 열어 확인하세요. 설정은 그대로입니다.";
        }
      }
    }
    finally{modelBusy=false;modelButtons();}
  }
  async function modelTrial(){
    if(modelBusy||!modelReceipt||modelMode!=="trial"||modelVerified||!modelCanOpen())return;
    const fields=modelFields();if(!fields)return;
    modelBusy=true;modelButtons();modelStatus.textContent="선택 장비 한 대에서 조회 시험 중입니다.";
    try{
      const reply=await modelApi("trial",{...fields,receipt:modelReceipt});
      const metric=reply.metric;
      const item=modelSelection()?.item;
      const extra=item?.extra===true;
      const resource=!extra&&["cpu","memory"].includes(item?.item);
      const validMetric=(resource||item?.criteria)?Number.isFinite(metric?.value)&&["ok","warn","crit"].includes(metric?.level):metric?.level==="info"&&metric?.value===null;
      if(!item||reply.status!=="verified"||metric?.parsed!==true||!validMetric)throw new Error("unverified");
      modelVerified=true;
      modelStatus.textContent=extra&&metric.value==null?"조회 시험 성공 · 원본 보관 전용 (자동 판정 제외) · 아직 적용하지 않았습니다.":resource||metric.value!=null?"해석 성공 · "+metric.value+(metric.unit||"%")+" · "+({ok:"정상",warn:"주의",crit:"장애"})[metric.level]+" · 아직 적용하지 않았습니다.":"해석 성공 · 점검 응답 확인 · 아직 적용하지 않았습니다.";
    }catch(e){
      modelMode="failed";
      const why={permission_denied:"명령 또는 조회 권한 거부",timeout:"응답 시간 초과",incomplete:"응답 불완전",unparsed:"출력 해석 불가",inconsistent:"값 불일치",unit_unverified:"단위 미확인",auth_rejected:"공통 계정 인증 실패"};
      modelStatus.textContent="확인 불가 · "+(why[e.modelMetric?.reason]||"시험 또는 대상 검증 실패")+" · 설정 유지. 입력 취소 후 다시 시도하세요.";
    }finally{modelBusy=false;modelButtons();}
  }
  async function modelConfirm(restore){
    if(modelBusy||!modelReceipt||!modelCanOpen()||(restore?modelMode!=="restore":modelMode!=="trial"||!modelVerified))return;
    const fields=modelFields();if(!fields)return;
    const request=restore?{device_id:fields.device_id,item:fields.item}:fields;
    modelBusy=true;modelButtons();
    try{
      const reply=await modelApi(restore?"restore_confirm":"commit",{...request,receipt:modelReceipt});
      if(reply.status!==(restore?"restored":"applied"))throw new Error("scope changed");
      modelReceipt=null;modelMode="";modelVerified=false;
      await Promise.all([modelRefresh(), refreshState()]);
      modelStatus.textContent=restore?(fields.item.startsWith("extra_")?"추가 명령 적용을 해제했습니다.":"기본값을 복원했습니다. 다음 점검부터 적용됩니다."):"확인된 모델 대상에 적용했습니다. 다음 점검의 실행 분류를 따릅니다.";
    }catch{modelStatus.textContent="처리 결과를 확인하지 못했습니다. 입력 취소 후 모델 정보를 다시 확인하세요.";}
    finally{modelBusy=false;modelButtons();}
  }
  modelGroup.addEventListener("change",modelSelectGroup);
  modelItem.addEventListener("change",modelInput);modelDevice.addEventListener("change",modelInput);
  modelText.addEventListener("input",modelButtons);
  $("#modelCatalogRegister").onclick=()=>void registerCatalogModel();
  $("#modelDraftModel").onchange=()=>draftItems();
  $("#modelMetricEnabled").onchange=()=>{$("#modelMetricFields").hidden=!$("#modelMetricEnabled").checked;};
  $("#modelExecutionItem").onchange=modeInput;
  $("#modelExecutionSave").onclick=saveMode;
  $("#modelDraftItem").onchange=draftInputs;
  $("#modelDraftSave").onclick=()=>void editCatalogDraft(false);
  $("#modelDraftDelete").onclick=()=>void editCatalogDraft(true);
  $("#modelCommandPrepare").onclick=()=>void modelPrepare(false);
  $("#modelCommandTrial").onclick=()=>void modelTrial();
  $("#modelCommandApply").onclick=()=>void modelConfirm(false);
  $("#modelCommandRestore").onclick=()=>void modelPrepare(true);
  $("#modelCommandRestoreConfirm").onclick=()=>void modelConfirm(true);
  $("#modelCommandCancel").onclick=()=>void modelDiscard();
  $("#modelCommandClose").onclick=()=>void modelClose();
  $("#modelCommandRetry").onclick=async()=>{await refreshState();void modelLoadChoices();};
  $("#modelCommandInspect").onclick=async()=>{
    await modelClose();
    if(!modelDialog.open)($("#runBtn").disabled ? $("#addDev") : $("#runBtn"))?.focus();
  };
  modelDialog.addEventListener("cancel",e=>{e.preventDefault();void modelClose();});

  function bindPortableSettings() {
    const root=$("#portableConfig"); if(!root)return;
    const action=(name,body={})=>api("/api/portable-config",{action:name,...body});
    const el=id=>root.querySelector("#"+id), info=el("portableInfo"), content=el("portableContent"), diff=el("portableDiff");
    let text=null,receipt=null,revision=null,rows=[],busy=false,restoreAvailable=false,restoreRevision=null;
    let bootstrapping=true,queuedFile=null;
    const currentPanel=()=>root.isConnected&&S.tab==="settings";
    function note(v){info.textContent=v;}
    function controls(){
      root.setAttribute("aria-busy",String(busy));
      for(const id of ["portableScope","portablePreviewExport","portableFile"])el(id).disabled=busy;
      el("portableModel").disabled=busy||el("portableScope").value!=="models";
      el("portableDownload").disabled=busy||!text;
      el("portableApply").disabled=busy||!receipt;
      el("portableRestore").disabled=busy||!restoreAvailable;
      for(const node of root.querySelectorAll("#portableDiff select,#portablePending button"))node.disabled=busy;
    }
    function clear(){text=null;receipt=null;revision=null;rows=[];content.textContent="";diff.replaceChildren();controls();}
    function acknowledge(result){
      if(!result?.config||!Array.isArray(result.config.devices))throw Error("저장 결과를 확인하지 못했습니다.");
      // A pending poll from before the write cannot overwrite the acknowledged
      // local config, even if its response arrives after the mutation.
      S.stateRequest=(S.stateRequest||0)+1;
      S.st.config=result.config;
      renderSettings();renderBar();renderVerdict();renderTopo();
    }
    async function status(){const x=await action("status");if(!root.isConnected)return;restoreRevision=x.revision;restoreAvailable=x.restore_available===true;const models=el("portableModel");models.replaceChildren(new Option("전체 모델",""),...x.models.map(k=>new Option(k.join(" · "),JSON.stringify(k))));
      const pending=el("portablePending");pending.replaceChildren();
      for(const d of x.pending_devices||[]){const row=document.createElement("p");row.textContent=`${d.id} · ${d.review_supported===false?"Telnet은 신뢰된 접속 시험 미지원 · SSH 또는 별도 확인 필요 (기존 Telnet 유지)":"로컬 연결 확인 필요"} · ${d.desired?.platform||""} ${d.desired?.device_type||""} · 파일의 점검 대상 설정 ${d.enabled?"포함":"제외"}`;pending.append(row);}
      for(const model of x.pending_models||[])for(const item of model.commands){const row=document.createElement("p");row.textContent=`${model.key.join(" · ")} · ${item.command} · ${item.mode} · 로컬 검증 전 미적용`;const button=document.createElement("button");button.type="button";button.className="btn small";button.textContent="모델별 명령어에서 검토";button.onclick=async()=>{await openModelCommand();if(item.kind==="mode"){const index=modelCatalogDrafts.findIndex(m=>[m.manufacturer,m.model,m.role,m.platform].every((v,i)=>v===model.key[i]));if(index>=0&&!modelReceipt){$("#modelDraftModel").value=String(index);draftItems();modeItems(item.id);$("#modelExecutionMode").value=item.mode;modelButtons();$("#modelExecutionMode").focus();}return;}const i=modelGroups.findIndex(g=>g.model===model.key[1]&&g.role===model.key[2]&&g.platform===model.key[3]);if(i>=0&&!modelReceipt){modelGroup.value=String(i);modelSelectGroup();if([...modelItem.options].some(o=>o.value===item.id)){modelItem.value=item.id;modelInput();if(!modelText.readOnly){modelText.value=item.command;modelButtons();}}}};row.append(button);pending.append(row);}
    }
    async function run(fn,{allowDirty=false}={}){if(busy)return;if(S.devDirty&&!allowDirty){note("장비 입력을 마치고 자동 저장을 확인하세요.");return;}busy=true;controls();try{await fn();}catch(e){note(e.message);}finally{busy=false;controls();}}
    el("portableScope").onchange=()=>{if(!busy)clear();};
    el("portableModel").onchange=()=>{if(!busy)clear();};
    el("portablePreviewExport").onclick=()=>run(async()=>{clear();const scope=el("portableScope").value,key=el("portableModel").value;
      const r=await action("export",{devices:scope!=="models",commands:scope!=="devices",topology:scope==="all",model_keys:scope==="models"&&key?[JSON.parse(key)]:null});
      text=r.text;content.textContent=text;const sections=JSON.parse(text).sections;const models=sections.models||[];
      note(`장비 ${sections.devices?.length||0}대 · 모델 ${models.length}개 · 명령 ${models.reduce((n,m)=>n+m.commands.length,0)}개 · 그룹 ${sections.topology?.groups?.length||0}개 · 계정 정보 0건`);controls();});
    el("portableDownload").onclick=()=>{if(!text||busy)return;const url=URL.createObjectURL(new Blob([text],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="Netcheck-settings.nccfg";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
    function previewFile(f){return run(async()=>{if(!currentPanel())return;clear();if(!f)return;if(f.size>2*1024*1024)throw Error("설정 파일이 너무 큽니다.");
      const contents=await f.text();
      if(!currentPanel())return;
      const r=await action("preview",{text:contents});if(!currentPanel())return;
      receipt=r.receipt;revision=r.revision;rows=r.differences;
      for(const [i,row] of rows.entries()){
        const card=document.createElement("div");card.className="note";const title=document.createElement("b");title.textContent=`${{devices:"장비",models:"모델",commands:"명령어",topology:"구성도"}[row.section]} · ${Array.isArray(row.id)?row.id.join(" · "):row.id} · ${{new:"신규",same:"동일",changed:"변경",local_only:"이 PC에만 있음"}[row.status]}`;card.append(title);
        const detail=document.createElement("details"),summary=document.createElement("summary"),data=document.createElement("pre");summary.textContent="차이 보기";data.style.whiteSpace="pre-wrap";data.textContent=JSON.stringify({"이 PC":row.local,"파일":row.file},null,2);detail.append(summary,data);card.append(detail);
        if(row.status==="changed"||row.status==="new"){const label=document.createElement("label");label.textContent=" 적용 값 ";const select=document.createElement("select");select.className="input";select.dataset.row=i;select.append(new Option("이 PC 값 유지","local"),new Option("파일 값 적용","file"));select.value=row.default;label.append(select);card.append(label);}diff.append(card);
      }
      const counts=Object.fromEntries(["devices","models","commands","topology"].map(k=>[k,rows.filter(r=>r.section===k&&r.file!==null).length]));
      note(`변경 전 차이를 확인하세요. 파일 장비 ${counts.devices}대 · 모델 ${counts.models}개 · 명령 ${counts.commands}개. 새 장비·변경 접속 정보 및 명령어는 이 PC에서 검증하기 전 실행하지 않습니다.`);controls();});}
    el("portableFile").onchange=()=>{
      if(!currentPanel())return;
      const f=el("portableFile").files[0]||null;
      // A chooser can deliver its selection after a read-only bootstrap or
      // rerender has disabled the control. Retain only the latest file for
      // review; it can never apply until a separate explicit confirmation.
      if(bootstrapping){queuedFile=f;if(f)note("설정 상태를 확인한 뒤 선택한 파일의 차이를 표시합니다.");return;}
      if(busy){el("portableFile").value="";return;}
      void previewFile(f);
    };
    el("portableApply").onclick=()=>run(async()=>{if(!receipt)return;const choices=[...diff.querySelectorAll("select")].map(s=>({section:rows[Number(s.dataset.row)].section,id:rows[Number(s.dataset.row)].id,choice:s.value}));const token=receipt;receipt=null;el("portableApply").disabled=true;
      if(!confirm("선택한 설정만 적용할까요? 기존 계정과 점검 이력은 유지합니다.")){el("portableFile").value="";note("취소했습니다. 파일을 다시 선택하면 차이를 확인할 수 있습니다.");return;}
      let result;
      try{result=await action("apply",{receipt:token,revision,choices});}
      catch(e){el("portableFile").value="";throw Error((e.message||"적용하지 못했습니다.")+" 파일을 다시 선택해 새 미리보기를 확인하세요.");}
      acknowledge(result);toast("설정 파일 적용 완료. 접속 확인 대상은 별도로 검토하세요.");});
    el("portableRestore").onclick=()=>run(async()=>{
      if(!restoreAvailable||restoreRevision===null)return;
      const expected=restoreRevision;
      if(!confirm("적용 직전 이 PC 설정으로 복원할까요? 기존 점검 이력과 계정 저장소는 변경하지 않습니다."))return;
      let result;
      try{result=await action("restore",{revision:expected,confirmed:true});}
      catch(e){
        // Stale scope never authorizes a retry. Only refresh the read-only
        // availability; a new operator click must explicitly confirm again.
        await status().catch(()=>{restoreAvailable=false;restoreRevision=null;});
        throw e;
      }
      acknowledge(result);toast("설정 복원 완료");
    });
    void (async()=>{
      await run(status,{allowDirty:true});
      const file=queuedFile;queuedFile=null;bootstrapping=false;
      if(currentPanel()&&file)await previewFile(file);
    })();
  }
  function bindDeviceActions() {
    const dialog = $("#addDeviceDialog");
    function showLookup(open) {
      $("#addMethods").hidden = open;
      $("#lookupMethods").hidden = !open;
      $("#lookupAccountGuide").hidden = Boolean(S.st.credentials?.shared);
      $("#backToMethods").hidden = !open;
      $("#addDeviceTitle").textContent = open ? "IP 조회 후 등록" : "장비 추가";
    }
    $("#lookupAccount").onclick = () => {
      dialog.close();
      requestLookupAccount("choose");
    };
    for (const button of $$("[data-no-lookup]", dialog)) {
      button.onclick = () => {
        showLookup(false);
        $("#" + button.dataset.noLookup).click();
      };
    }
    $("#cancelLookupReturn").onclick = () => {
      lookupDraft = null;
      $("#lookupReturnNote").hidden = true;
      $("#addDev").focus();
    };
    $("#addDev").onclick = () => {
      lookupDraft = null;
      $("#lookupReturnNote").hidden = true;
      showLookup(false);
      dialog.showModal();
    };
    $("#cancelAdd").onclick = () => dialog.close();
    $("#lookupDev")?.addEventListener("click", () => {
      showLookup(true);
      $("#switchReviewOpen").focus();
    });
    $("#backToMethods").onclick = () => {
      showLookup(false);
      $("#lookupDev").focus();
    };
    for (const [selector, open] of [["#switchReviewOpen", openSwitchReview], ["#bulkLookupOpen", openBulkSwitchLookup]]) {
      $(selector).onclick = () => {
        dialog.close();
        $("#addDev").focus();
        if (S.st.switch_registration_available) open();
      };
    }
    $("#bulkDev").onclick = () => {
      dialog.close();
      $("#bulkBox").hidden = false;
      $("#bulkText").focus();
    };
    $("#addFixed").onclick = () => {
      dialog.close();
      $("#bulkBox").hidden = true;
      $("#accountFilter").value = "all";
      S.showTemplates = true;
      renderDeviceAccountStates();
      const first = devTrs().find(isEmptyTemplate);
      if (first) $("[data-f=host]", first).focus();
    };
    $("#closeFixed").onclick = () => {
      S.showTemplates = false;
      renderDeviceAccountStates();
      $($("#deleteActions").hidden ? "#addDev" : "#cancelDelete").focus();
    };
    $("#pasteClose").onclick = () => {
      if (!appliedPasteEdit) clearPasteDraft(false);
      $("#bulkBox").hidden = true;
      $("#addDev").focus();
    };
    $("#deleteDevices").onclick = () => setDeleteMode(true);
    $("#cancelDelete").onclick = () => setDeleteMode(false);
    $("#bulkDelete").onclick = () => deleteDeviceRows(selectedDeviceRows());
  }

  // An applied list is already in the editable table. Keep the source text
  // for recovery until that table revision is acknowledged, without replay.
  let appliedPasteEdit = 0;
  function clearPasteDraft(saved) {
    appliedPasteEdit = 0;
    $("#bulkText").value = "";
    $("#bulkText").readOnly = false;
    $("#bulkApply").disabled = false;
    $("#pasteRoles").replaceChildren();
    $("#bulkNote").textContent = saved ? "목록을 저장했습니다." : "";
    $("#bulkNote").classList.remove("paste-error");
    $("#pasteClose").textContent = "입력 취소";
  }

  function capturePasteDraft() {
    const input = $("#bulkText");
    if (!input?.value) return null;
    const note = $("#bulkNote");
    return {text:input.value, start:input.selectionStart, end:input.selectionEnd, scroll:input.scrollTop,
      hidden:$("#bulkBox").hidden, message:note.textContent, error:note.classList.contains("paste-error"),
      roles: $$("#pasteRoles select").map(el => ({line:Number(el.dataset.line),
        label:el.previousElementSibling.textContent, role:el.value}))};
  }

  function restorePasteDraft(draft) {
    if (!draft) return;
    const input = $("#bulkText");
    input.value = draft.text;
    $("#bulkBox").hidden = draft.hidden;
    $("#bulkNote").textContent = draft.message;
    $("#bulkNote").classList.toggle("paste-error", draft.error);
    renderPasteRoles(draft.roles);
    input.setSelectionRange(draft.start, draft.end);
    input.scrollTop = draft.scroll;
    if (appliedPasteEdit) lockAppliedPaste();
  }

  function lockAppliedPaste() {
    $("#bulkApply").disabled = true;
    $("#bulkText").readOnly = true;
    $("#pasteClose").textContent = "닫기";
  }

  function renderPasteRoles(rows) {
    const target = $("#pasteRoles");
    target.innerHTML = rows.map(row => `<label>
      <span>${esc(row.label ?? ((row.line + 1) + "행 · " + (row.name ? row.name + " · " : "") + row.host))}</span>
      <select class="input" data-line="${row.line}"><option value="">구분 선택</option>
        <option value="BB">백본</option><option value="MM">MM</option><option value="WLC">WLC</option>
      </select></label>`).join("");
    $$("select", target).forEach((el, i) => { el.value = rows[i].role || ""; });
  }

  function renderSettings() {
    const el = $("#tab-settings");
    const st = S.st; if (!st) return;
    const cfg = st.config;
    // Keep drafts local to this window, including while a completed run opens.
    const draft = captureSettingsDraft();
    if (!settingsBase) settingsBase = settingsCopy(cfg);
    if (!S.devDirty) settingsBase.devices = settingsCopy(cfg.devices);
    if (!pendingSchedule) settingsBase.schedule = settingsCopy(cfg.schedule);
    for (const key of Object.keys(manualSections)) {
      if (!draft.manual.has(key)) settingsBase[key] = settingsCopy(cfg[key]);
    }
    const creds = st.credentials || {};
    const credCard = Object.entries(st.credential_profiles).map(([p, label]) => {
      const c = creds[p];
      return `<form class="cred" data-profile="${p}" data-version="${esc(st.credential_version)}">
        <div class="cred-head"><b>${esc(label)}</b><span class="badge unknown" ${p === "shared" ? 'id="sharedStorageBadge"' : ""}>${c ? `입력됨: ${esc(c.username)}` : "미입력"}</span></div>
        <div class="note" role="alert" data-account-conflict hidden>
          다른 창에서 공통 계정이 변경됐습니다. 저장하거나 지우지 않았습니다.
          다시 불러오면 이 창의 공통 계정 입력만 초기화됩니다.
          <button type="button" class="btn small" data-reload-account>다시 불러오기</button>
        </div>
        <p class="note" data-account-draft role="status" hidden></p>
        <div class="form-row">
          <div class="field"><label for="user-${esc(p)}">아이디</label><input id="user-${esc(p)}" class="input" name="username" autocomplete="username" value="${esc(c?.username || "")}"></div>
          <div class="field"><label for="pass-${esc(p)}">비밀번호</label><input id="pass-${esc(p)}" class="input" name="password" type="password" autocomplete="current-password" placeholder="${c ? "변경할 때만 입력" : ""}"></div>
        </div>
        <label class="check"><input type="checkbox" name="remember" ${c?.remembered || (!c && st.keyring) ? "checked" : ""} ${st.keyring ? "" : "disabled"}> Windows 자격 증명 관리자에 저장 (재시작 후에도 자동 점검 유지)</label>
        ${st.keyring ? "" : `<p class="note">이 PC에는 keyring 패키지가 없어 프로그램이 켜져 있는 동안만 기억합니다.</p>`}
        <div class="actions" style="margin-top:0">${c ? `<button type="button" class="btn ghost small danger" data-clear>계정 지우기</button>` : ""}<button class="btn small primary">계정 저장</button></div>
      </form>`;
    }).join("");

    const bt = st.baseline_times || {};
    const advancedOpen = $("#advancedSettings")?.open;
    const devList = S.devDirty && $("#devBody") ? readDevRows({forRender:true}) : cfg.devices;  // 저장 전 입력은 화면을 다시 그려도 유지
    const devRows = devTableRows(devList, bt);
    const sc = pendingSchedule || cfg.schedule, th = cfg.thresholds;
    const intervals = [15, 30, 60, 120, 180, 240, 360, 720];
    if (!intervals.includes(sc.interval_minutes)) intervals.push(sc.interval_minutes);
    el.innerHTML = `<div class="settings">
      <nav class="settings-nav" aria-label="설정 바로가기">
        <button class="btn small" data-section="accessSettings">접속 계정</button>
        <button class="btn small" data-section="deviceSettings">점검 장비</button>
        <button class="btn small" data-section="scheduleSettings">자동 점검</button>
        <button class="btn small" data-section="reportSettings">보고서·알림</button>
        <button class="btn small" data-section="displaySettings">화면·보관 기간</button>
        ${!REMOTE ? '<button class="btn small" data-section="portableConfig">설정 파일</button>' : ""}
        <button class="btn small" data-section="advancedSettings">고급 설정</button>
      </nav>
      <div class="card" id="accessSettings"><h3>접속 계정</h3><p>장비별로 별도 계정을 지정하지 않으면 이 계정으로 접속합니다. 비밀번호는 설정 파일, 점검 기록, 보고서 어디에도 저장하지 않습니다.</p><div id="lookupReturnNote" ${lookupDraft ? "" : "hidden"}>공통 계정을 저장하면 IP 조회로 돌아갑니다. 조회는 직접 시작하세요. <button type="button" class="btn small" id="cancelLookupReturn">조회 취소</button></div><div class="cred-grid">${credCard}</div><p id="credentialWait" class="note" role="status" hidden>점검 중에는 계정을 변경할 수 없습니다. 점검이 끝나면 직접 저장해 주세요.</p></div>

      <div class="card" id="deviceSettings">
        <div class="device-toolbar">
          <div><h3>점검 장비</h3><p class="note" id="deviceCounts"></p></div>
          <div class="action-group" id="deviceActions">
            <button type="button" class="btn small primary" id="addDev" aria-haspopup="dialog">장비 추가</button>
            <button type="button" class="btn small danger" id="deleteDevices">장비 삭제</button>
          </div>
          <div class="action-group" id="deleteActions" hidden>
            <button type="button" class="btn small" id="cancelDelete">취소</button>
            <button type="button" class="btn small danger" id="bulkDelete" disabled>선택한 0대 삭제</button>
          </div>
        </div>
        <p id="deviceModeHint" class="note" role="status"></p>
        <dialog id="addDeviceDialog" aria-labelledby="addDeviceTitle">
          <h2 id="addDeviceTitle">장비 추가</h2>
          <div id="addMethods">
            <button type="button" id="addManual" aria-label="직접 입력"><b>직접 입력</b><span>장비에 접속하지 않고 구분, 이름, IP를 입력합니다.</span></button>
            <button type="button" id="bulkDev" aria-label="목록 붙여넣기"><b>목록 붙여넣기</b><span>엑셀 등에서 복사한 목록을 접속 없이 등록합니다.</span></button>
            ${!REMOTE && st.switch_registration_available ? '<button type="button" id="lookupDev" aria-label="IP 조회 후 등록"><b>IP 조회 후 등록</b><span>공통 계정으로 접속해 호스트명과 모델을 확인합니다.</span></button>' : ""}
            <button type="button" id="addFixed" aria-label="현장별 기본 장비 양식" aria-controls="devBody" hidden><b>현장별 기본 장비 양식</b><span>현장별로 미리 정해진 장비의 IP만 입력합니다. 빈 양식은 점검에서 제외됩니다.</span></button>
            ${!REMOTE && !st.switch_registration_available ? '<p class="note" id="switchLookupUnavailable">자동 조회를 사용할 수 없습니다. ‘장비 추가’에서 직접 입력하세요.</p>' : ""}
          </div>
          <div id="lookupMethods" hidden>
            <div id="lookupAccountGuide" hidden>
              <p>호스트명과 모델을 읽으려면 장비에 접속할 공통 계정이 필요합니다.</p>
              <button type="button" id="lookupAccount"><b>공통 계정 설정</b></button>
              <p class="note">접속 없이 등록하려면 아래 방법을 선택하세요.</p>
              <button type="button" data-no-lookup="addManual">직접 입력</button>
              <button type="button" data-no-lookup="bulkDev">목록 붙여넣기</button>
            </div>
            <button type="button" id="switchReviewOpen" aria-label="한 대 조회"><b>한 대 조회</b><span>관리 IP를 입력하고 조회 버튼 또는 Enter를 누르세요. SSH 22번을 사용합니다.</span></button>
            <button type="button" id="bulkLookupOpen" aria-label="여러 대 조회"><b>여러 대 조회</b><span>IP 목록을 입력하고 조회를 누르세요. 공통 계정과 SSH 22번 포트를 사용합니다.</span></button>
          </div>
          <div class="actions"><button type="button" class="btn small" id="backToMethods" hidden>이전</button>
            <button type="button" class="btn small" id="cancelAdd">취소</button></div>
        </dialog>
        <button class="btn small" id="closeFixed" type="button" aria-controls="devBody" hidden>양식 닫기</button>
        <label>계정 상태 <select id="accountFilter" class="input"><option value="all">전체 장비</option><option value="common">공통 계정</option><option value="exception">예외 계정</option><option value="needs_account">계정 확인 필요</option>
          <option value="background" ${!st.windows || st.engine.demo ? "hidden" : ""}>${LOCAL ? "프로그램" : "창"} 종료 후 계정 확인 필요</option></select></label>
        <span id="accountFilterEmpty" class="note" role="status" hidden>해당하는 장비가 없습니다.</span>
        <datalist id="clusterNames"><option value="IN"><option value="OUT"></datalist>
        <div id="bulkBox" class="bulk" hidden>
          <label for="bulkText">한 줄에 장비 한 대씩 구분(백본/MM/WLC), 이름, IP, WLC 클러스터(IN/OUT)를 붙여넣으세요. SSH 22번을 사용합니다. 같은 IP의 장비는 갱신됩니다. 기존 장비는 IP 뒤에 IN/OUT을 적을 때만 소속이 바뀝니다. 잘못된 IP가 있으면 전체 저장을 보류합니다.</label>
          <textarea class="input mono" id="bulkText" rows="7" spellcheck="false" placeholder="백본	백본 1호기	10.10.0.1&#10;MM	MM-01	10.10.1.10&#10;WLC	WLC-IN-01	10.10.2.11	IN&#10;WLC	WLC-OUT-01	10.10.3.11	OUT&#10;서울 백본	10.20.0.1&#10;태평 백본	10.30.0.1"></textarea>
          <div id="pasteRoles"></div>
          <div class="actions" style="justify-content:flex-start;margin-top:8px"><button class="btn small primary" id="bulkApply">목록 적용</button><button type="button" class="btn small" id="pasteClose">입력 취소</button><span class="note" id="bulkNote" role="status"></span></div>
        </div>
        <p class="note warn-t" id="addressConflicts" role="status" hidden></p>
        <div class="table-scroll" role="region" aria-label="점검 장비 설정 표" tabindex="0"><table class="dev-table"><thead><tr><th id="targetHeading">다음 점검</th><th>구분</th><th>이름</th><th>접속 IP</th><th class="wlc-fields">WLC 클러스터</th><th>접속 방식 · 추가 설정</th><th>접속 관리</th></tr></thead><tbody id="devBody">${devRows}</tbody></table></div>
        <p class="note" id="devAutoNote" role="status" style="font-weight:600"></p>
        <button type="button" class="btn primary small" id="applyAddresses" hidden>주소 변경 적용</button>
        <button type="button" class="btn small" id="retryDeviceSave" hidden>장비 저장 다시 시도</button>
      </div>

      <div class="card" id="scheduleSettings"><h3>자동 점검</h3><p>일정은 변경 즉시 자동 저장됩니다. 켜면 점검 대상 장비를 정해진 주기로 점검합니다.</p>
        <p id="firstCheckHint" class="note" hidden></p>
        <div class="form-row" style="max-width:720px">
          <label class="check"><input type="checkbox" id="sEnabled" ${sc.enabled ? "checked" : ""}> 자동 점검 켜기</label>
          <div class="field"><label for="sInterval">주기</label><select class="input" id="sInterval">${intervals.sort((a, b) => a - b).map((m) => `<option value="${m}" ${m === sc.interval_minutes ? "selected" : ""}>${m < 60 ? `${m}분` : `${m / 60}시간`}마다</option>`).join("")}</select></div>
          <label class="check"><input type="checkbox" id="sAlign" ${sc.align_to_clock ? "checked" : ""}> 정각에 맞춰 실행 (예: 1시간마다 → 매시 00분, 4시간마다 → 0·4·8·12·16·20시)</label>
          <label class="check"><input type="checkbox" id="sBackground" ${sc.background !== false ? "checked" : ""}> ${LOCAL ? "프로그램 종료 후에도 예약 점검" : "창을 닫아도 자동 점검"} (Windows 작업 스케줄러)</label>
        </div>
        <p id="bgNote" class="note" style="margin-top:12px">${bgNote(st)}</p>
        <button class="btn small" type="button" id="backgroundReview" aria-controls="accountFilter" ${backgroundWarning(st) ? "" : "hidden"}>해당 장비 확인</button></div>

      <div class="card" id="reportSettings"><h3>보고서·알림</h3><p>점검이 끝나면 실행할 동작을 선택하고 ‘변경사항 저장’을 누르세요.</p>
        <div class="report-options">
          <label class="check"><input type="checkbox" id="rExcel" aria-describedby="excelModeHint" ${cfg.report.excel_auto ? "checked" : ""}> 점검마다 엑셀 보고서 자동 저장</label>
          <div class="report-child">
            <label class="check"><input type="checkbox" id="rOpenAfter" aria-describedby="excelModeHint" ${cfg.report.excel_auto && cfg.report.open_after !== false ? "checked" : ""}> 저장한 엑셀 보고서 자동으로 열기</label>
            <p class="note" id="excelModeHint" role="status"></p>
          </div>
          <label class="check"><input type="checkbox" id="rNotify" ${cfg.report.notify ? "checked" : ""}> 점검 완료 알림 (화면 오른쪽 아래)</label>
        </div>
        <div class="form-row" style="max-width:860px;margin-top:10px">
          <div class="field" style="grid-column: 1 / -1"><label for="rFolder">보고서 저장 폴더 (비우면 기본 폴더)</label>
            <input class="input" id="rFolder" value="${esc(cfg.report.folder || "")}" placeholder="${esc(st.report_folder || "")}" spellcheck="false"></div>
        </div>
        <div class="actions" style="justify-content:flex-start">
          <button class="btn small" id="rOpen">보고서 폴더 열기</button>
          <button class="btn small" id="rTest">알림 테스트</button><span class="note" id="rNote"></span></div>
        <p class="note">엑셀 시트: 요약 · 백본 CPU·메모리(Last 5 sec / 1 min / 5 min, Free) · 컨트롤러 CPU·메모리(user / system / used) · 백본 로그 · 백본 VRRP · 점검 항목 · 원본 출력.
          파일 이름은 무선망점검_날짜_시각_r회차.xlsx입니다. 보관 기간이 지나면 생성 기록과 내용이 일치하는 원본만 정리합니다. 직접 편집한 파일과 이름을 바꾼 사본은 보존됩니다.</p></div>

      <div class="card" id="displaySettings"><h3>화면·보관 기간</h3>
        <div class="form-row" style="max-width:560px">
          <div class="field"><label for="sSite">화면 제목(사업장 이름)</label><input class="input" id="sSite" value="${esc(cfg.site_name)}"></div>
          ${numField("retention_days", "점검 기록 보관 (일)", cfg.retention_days, "sRetention")}
        </div></div>

      ${!REMOTE?`<div class="card" id="portableConfig"><h3>설정 파일 관리</h3><p>계정과 점검 이력은 제외하고 장비·모델 명령어·구성도 설정만 공유합니다.</p>
        <div class="form-row"><label>내보내기 범위 <select class="input" id="portableScope"><option value="all">전체 설정</option><option value="devices">장비만</option><option value="models">모델별 명령어만</option></select></label><label>모델 <select class="input" id="portableModel" disabled><option value="">전체 모델</option></select></label></div>
        <div class="actions"><button class="btn small" id="portablePreviewExport">1. 내보낼 내용 확인</button><button class="btn small primary" id="portableDownload" disabled>2. 파일 저장 (.nccfg)</button></div>
        <details><summary>실제 파일 내용</summary><pre id="portableContent" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto"></pre></details>
        <div class="actions"><label>설정 불러오기 <input type="file" id="portableFile" accept=".nccfg"></label><button class="btn small primary" id="portableApply" disabled>선택 적용</button><button class="btn small" id="portableRestore" disabled>적용 직전 복원</button></div><p class="note" id="portableInfo" role="status"></p><div id="portableDiff"></div><div id="portablePending" aria-label="로컬 검증 필요 설정"></div></div>`:""}
      <details id="advancedSettings" ${advancedOpen ? "open" : ""}>
        <summary>고급 설정 <span class="note">${LOCAL ? "" : "원격 보기 · "}접속 대기 · 판단 기준 · 초기화 명령 · 모델별 명령어 · 비교 기준</span></summary>
        <div class="settings">
      ${LOCAL ? "" : remoteCard(st)}

      <div class="card"><h3>접속 대기 시간</h3><p>백본과 컨트롤러(MM·WLC)를 따로 정합니다. ‘응답 없음’이나 ‘시간 초과’가 나오는 쪽만 늘리세요. 응답 없는 장비는 이 시간만큼 기다린 뒤 ‘확인 불가’로 표시합니다. 장비 한 대가 ‘접속 대기×2 + 명령 대기×3’(최소 5분)을 넘기면 그 장비만 중단하고 점검을 끝내, ‘점검 중’에 멈춰 있지 않습니다.</p>
        <div class="table-scroll" role="region" aria-label="접속 대기 시간 설정 표" tabindex="0"><table class="dev-table" style="max-width:760px"><thead><tr><th></th><th>접속 대기 (SSH 연결·로그인)</th><th>명령 응답 대기 (명령 1개당)</th></tr></thead><tbody>
          <tr><td><b>백본</b></td>
            <td><select class="input" id="sBbConn" aria-label="백본 접속 대기">${timeoutOpts([30, 60, 90, 120, 180, 240, 300, 600], cfg.ssh.bb_connect_timeout, 120)}</select></td>
            <td><select class="input" id="sBbCmd" aria-label="백본 명령 응답 대기">${timeoutOpts([30, 60, 90, 120, 180, 300, 600], cfg.ssh.bb_command_timeout, 120)}</select></td></tr>
          <tr><td><b>컨트롤러</b><div class="note">MM·WLC</div></td>
            <td><select class="input" id="sCtrlConn" aria-label="컨트롤러 접속 대기">${timeoutOpts([30, 60, 90, 120, 180, 240, 300, 600], cfg.ssh.ctrl_connect_timeout, 60)}</select></td>
            <td><select class="input" id="sCtrlCmd" aria-label="컨트롤러 명령 응답 대기">${timeoutOpts([30, 60, 90, 120, 180, 300, 600], cfg.ssh.ctrl_command_timeout, 60)}</select></td></tr>
        </tbody></table></div>
        <div class="form-row" style="max-width:360px;margin-top:12px">
          <div class="field"><label for="sRetry">접속 실패 시 재시도 (공통)</label><select class="input" id="sRetry">${[0, 1, 2, 3].map((n) => `<option value="${n}" ${n === cfg.ssh.retries ? "selected" : ""}>${n ? `${n}회` : "안 함"}</option>`).join("")}</select></div>
        </div></div>

      <div class="card"><h3>판단 기준</h3><p>CPU·메모리는 주의/장애 두 단계로 판단합니다. Client 분배는 한 WLC의 Active Client가 다른 WLC 중앙값의 일정 비율보다 낮을 때 주의로 봅니다.</p>
        <div class="form-row">
          ${numField("cpu_warn", "CPU 주의 (%)", th.cpu_warn)}${numField("cpu_crit", "CPU 장애 (%)", th.cpu_crit)}
          ${numField("mem_warn", "메모리 주의 (%)", th.mem_warn)}${numField("mem_crit", "메모리 장애 (%)", th.mem_crit)}
          ${numField("client_ratio_pct", "Client 낮음 비율 (%)", th.client_ratio_pct)}${numField("client_min_total", "판단 최소 전체 Client", th.client_min_total)}
        </div>
        <p style="margin-top:14px">포트·RADIUS: 백본 링크 CRC가 아래 개수 이상 늘거나, RADIUS 서버의 Tmout이 Acc + Rej보다 크면 주의로 보고 포트·RADIUS 목록에 올립니다.</p>
        <div class="form-row">
          ${numField("crc_min", "링크 CRC (개)", th.crc_min ?? 30)}
        </div></div>

      <div class="card"><h3>포트·RADIUS · 카운터 초기화 명령</h3><p>포트·RADIUS에서 ‘장비 카운터 초기화’를 실행할 때 장비에 보낼 명령입니다. <span class="mono">{target}</span> 자리에 인터페이스·서버·포트 이름이 들어갑니다.
        카운터를 지우는 <span class="mono">reset counters …</span> / <span class="mono">clear …</span> 한 줄 명령만 허용합니다. 비우면 ‘앱 비교 기준 갱신’으로 바뀌며 장비에 초기화 명령을 보내지 않습니다.</p>
        <div class="form-row" style="max-width:900px">
          ${[["crc_comware", "백본 CRC (Comware)", "reset counters interface {target}"], ["crc_aoss", "백본 카운터 (3810M: 서울·태평·개발망)", "clear statistics global"],
             ["radius", "RADIUS 통계 (WLC)", "장비 상세 → 직접 확인에서 명령 확인 후 입력"], ["port", "포트 링크 이벤트 (WLC)", "장비 상세 → 직접 확인에서 명령 확인 후 입력"]]
            .map(([k, lab, ph]) => `<div class="field"><label for="ac_${k}">${lab}</label><input class="input mono" id="ac_${k}" value="${esc((cfg.admin_clear || {})[k] || "")}" placeholder="${esc(ph)}" spellcheck="false"></div>`).join("")}
        </div>
        <p class="note">고정 포트나 서버명은 지정할 수 없습니다. {target}을 생략하면 한 행만 선택해도 해당 장비의 같은 종류 카운터를 모두 초기화합니다. 3810M은 <span class="mono">clear statistics global</span>만 지원합니다.</p></div>

      ${!REMOTE ? '<div class="card" id="modelCommandCard"><h3>모델별 점검 명령어</h3><p>확인된 모델을 등록하고 점검 명령을 관리합니다. 조회 명령은 한 장비에서 시험한 뒤 동일 모델에 적용하고, 필수·일회성·미사용을 구분할 수 있습니다.</p><button class="btn small" type="button" id="modelCommandOpen" aria-describedby="modelCommandOpenStatus">모델별 점검 명령어 열기</button><p id="modelCommandOpenStatus" class="note" role="status" aria-live="polite"></p><button type="button" class="btn small" id="modelCommandOpenAction" hidden></button></div>' : ""}
      ${Object.values(cfg.extra_commands || {}).some(items=>items.length) ? `<div class="card"><h3>이전 설정에서 가져온 미적용 명령</h3><p class="note">역할 전체에 자동 실행하지 않습니다. 해당 모델을 확인하고 모델별 점검 명령어에서 시험 후 적용하세요.</p>${Object.entries(cfg.extra_commands).filter(([,items])=>items.length).map(([role,items])=>`<details><summary>${esc(ROLE[role] || role)} · ${items.length}개</summary><pre>${esc(items.join("\n"))}</pre></details>`).join("")}</div>` : ""}

      <div class="card"><h3>점검 결과 비교 기준</h3>
        <p>백본의 UP 인터페이스·LACP·OSPF·VRRP 역할·전원·팬과 WLC Connection-Type의 변화를 감지합니다. 계획 작업을 마친 뒤 실제 구성을 확인하고 필요한 장비만 ‘점검 장비’에서 다시 설정하세요.</p>
        <button class="btn small danger" id="resetAll">전체 비교 기준 초기화</button>
      </div></div></details>
      <div class="actions settings-save"><span class="err" id="saveErr" role="alert"></span><span id="settingsPending" role="status" hidden></span><button class="btn primary" id="saveCfg" disabled>변경사항 저장</button></div>
    </div>`;

    for (const button of $$(".settings-nav button", el)) {
      button.onclick = () => {
        const target = document.getElementById(button.dataset.section);
        if (target.matches("details")) target.open = true;
        const title = $("h3,summary", target);
        if (!title.matches("summary")) title.tabIndex = -1;
        title.focus({preventScroll:true});
        target.style.scrollMarginTop = ($(".bar").offsetHeight + 12) + "px";
        target.scrollIntoView({block:"start"});
      };
    }
    restoreSettingsDraft(draft);
    function syncReportOptions() {
      const enabled = $("#rExcel").checked;
      const opening = $("#rOpenAfter");
      if (!enabled) opening.checked = false;
      opening.disabled = !enabled;
      $("#excelModeHint").textContent = enabled
        ? (LOCAL ? "프로그램 종료 후 Windows 예약 점검은 파일만 저장합니다." : "프로그램 창을 닫은 상태에서 예약 점검을 실행하면 파일만 저장합니다.")
        : "상단 엑셀 버튼으로 원하는 회차만 저장할 수 있습니다.";
      updateSettingsSave();
    }
    $("#rExcel").addEventListener("change", syncReportOptions);
    syncReportOptions();
    updateCredentialControls();
    bindPortableSettings();
    updateScheduleAvailability();
    for (const form of $$(".cred", el)) {
      form.onsubmit = event => { event.preventDefault(); void changeCredential(form, false); };
      form.oninput = () => updateCredentialControls();
      $("[data-reload-account]", form).onclick = reloadSharedAccount;
      const clear = $("[data-clear]", form);
      if (clear) clear.onclick = () => changeCredential(form, true);
    }
    bindDeviceActions();
    $("#modelCommandOpen")?.addEventListener("click",openModelCommand);
    syncModelOpenNotice();
    $("#accountFilter")?.addEventListener("change",renderDeviceAccountStates);
    $("#backgroundReview").onclick = () => {
      const filter = $("#accountFilter");
      filter.value = "background";
      renderDeviceAccountStates();
      filter.focus({preventScroll:true});
      filter.scrollIntoView({block:"center"});
    };
    renderDeviceAccountStates();
    // Validate the whole paste before touching a live row or queuing autosave.
    function pastedDevice(line, existing, selectedRole) {
      const fields = line.split(/[\s,;]+/).filter(Boolean);
      const addresses = fields.filter(s => /\d+\.\d+\.\d+\./.test(s));
      if (addresses.length !== 1) return {error:"관리 IP를 한 개 입력하세요."};
      const address = addresses[0], index = fields.indexOf(address);
      const [host, inlinePort, ...extra] = address.split(":");
      if (!validIPv4(host)) {
        return {error:"올바른 IPv4 주소를 입력하세요."};
      }
      const tail = fields.slice(index+1);
      const ports = tail.filter(s => !/^(IN|OUT)$/i.test(s));
      if (inlinePort !== undefined) ports.push(inlinePort);
      if (extra.length || ports.length > 1 || (ports.length && ports[0] !== "22")) {
        return {error:"SSH 포트는 22만 사용할 수 있습니다."};
      }
      const matches = existing.get(host) || [];
      if (matches.length > 1) return {error:"기존 장비에 중복 IP가 있습니다. 먼저 장비 목록의 중복을 해소하세요."};
      const same = matches[0];
      const labels = fields.slice(0,index);
      const roleTokens = labels.filter(s => /^(백본|BB|backbone|MM|mobility|WLC|컨트롤러|controller)$/i.test(s));
      const roles = new Set(roleTokens.map(s => /^(백본|BB|backbone)$/i.test(s) ? "BB" : /^(MM|mobility)$/i.test(s) ? "MM" : "WLC"));
      const clusters = new Set((same ? tail : fields).filter(s => /^(IN|OUT)$/i.test(s)).map(s => s.toUpperCase()));
      if (roles.size > 1 || clusters.size > 1) return {error:"한 장비에 서로 다른 구분이나 클러스터가 입력되었습니다."};
      const roleTok = roleTokens[0];
      const roleIndex = labels.indexOf(roleTok);
      const name = labels.filter((s, i) => i !== roleIndex && (same || !/^(IN|OUT)$/i.test(s))).join(" ");
      const clusterToken = tail.find(s => /^(IN|OUT)$/i.test(s)) ||
        (!same && (line.match(/(?:^|[\s,;\t-])(IN|OUT)(?=$|[\s,;\t-])/i) || [])[1]);
      // 현장명은 장비 이름에도 쓰인다. 기본 양식은 전체 이름으로만 식별한다.
      const templateName = labels.slice(roleIndex === 0 ? 1 : 0).join(" ").toLowerCase();
      const fx = fixedDevs().find(f => f.name.toLowerCase() === templateName);
      // A hostname alone is not evidence that the endpoint is a WLC.
      const knownRole = roleTok ? [...roles][0] : same ? $("[data-f=role]", same).value : fx?.role;
      const role = knownRole || selectedRole;
      const cluster = role === "WLC" && clusterToken ? clusterToken.toUpperCase() : "";
      if ((fx && (fx.role !== role || (cluster && !fx.cluster?.endsWith(" " + cluster)))) ||
          (same && role !== $("[data-f=role]", same).value)) {
        return {error:"등록된 장비 또는 기본 양식과 장비 구분·클러스터가 다릅니다. IP와 이름을 확인하세요."};
      }
      const tr = fx ? $('#devBody tr[data-slot="' + fx.slot + '"]') : same;
      if (fx && !tr) return {error:"삭제한 기본 양식 1개는 건너뛰었습니다. 직접 입력하세요."};
      if (same && same !== tr) return {error:"다른 장비에 등록된 IP입니다."};
      if (tr) {
        const legacy = $("[data-f=protocol]",tr).value !== "ssh" || Number($("[data-f=port]",tr).value) !== 22;
        if (legacy && (ports.length || tr !== same || role !== $("[data-f=role]",tr).value)) {
          return {error:"기존 접속 방식 또는 포트와 다릅니다. 장비 설정을 확인하세요."};
        }
      }
      return {host, tr, role, name, cluster, chooseRole:!knownRole};
    }

    $("#bulkText").addEventListener("input", () => {
      $("#pasteRoles").replaceChildren();
      $("#bulkNote").textContent = "";
    });
    $("#bulkApply").addEventListener("click", async () => {
      const input = $("#bulkText"), note = $("#bulkNote"), body = $("#devBody");
      const choices = new Map($$("#pasteRoles select").map(el => [Number(el.dataset.line), el.value]));
      const ambiguous = [];
      const existing = addressGroups(devTrs(), rowAddress);
      const devices = [], errors = [], hosts = new Set(), targets = new Set();
      const lines = input.value.split("\n");
      let firstError = -1;
      lines.forEach((raw, i) => {
        const line = raw.trim();
        if (!line) return;
        const device = pastedDevice(line, existing, choices.get(i));
        const {host, tr} = device;
        if (device.error || hosts.has(host) || targets.has(tr)) {
          if (firstError === -1) firstError = i;
          errors.push((i+1) + "행 · " + line + " · " + (device.error || "목록에서 중복된 IP 또는 기본 양식입니다."));
          return;
        }
        hosts.add(host);
        if (tr) targets.add(tr);
        if (device.chooseRole) ambiguous.push({...device, line:i});
        devices.push(device);
      });
      note.setAttribute("role", "status");
      note.classList.toggle("paste-error", errors.length > 0);
      if (errors.length || !devices.length) {
        note.textContent = errors.length
          ? "전체 저장 보류 · " + errors.join(" / ")
          : "등록할 장비 목록을 입력하세요.";
        input.focus();
        if (firstError !== -1) {
          const start = lines.slice(0, firstError).reduce((n, line) => n + line.length + 1, 0);
          input.setSelectionRange(start, start + lines[firstError].length);
          input.scrollTop = (firstError + 0.5) * parseFloat(getComputedStyle(input).lineHeight) - input.clientHeight / 2;
          input.scrollLeft = 0;
        }
        return;
      }
      if (ambiguous.some(d => !d.role)) {
        renderPasteRoles(ambiguous);
        note.classList.add("paste-error");
        note.textContent = "전체 저장 보류 · 새 장비의 구분을 선택한 뒤 목록 적용을 누르세요.";
        $$("#pasteRoles select").find(el => !el.value)?.focus();
        return;
      }
      const moves = [];
      for (const {tr, host, cluster} of devices) {
        if (!tr?.dataset.id || !cluster || tr.dataset.slot) continue;
        const before = $("[data-f=cluster]",tr).value.trim();
        if (before === cluster || !$("[data-f=cluster_primary]",tr).checked) continue;
        moves.push(host + " · " + (before || "미지정") + " → " + cluster);
      }
      if (moves.length) {
        const edit = deviceEdit;
        const accepted = await choose("대표 WLC 소속을 변경할까요?\n" + moves.join("\n"), [
          {label:"취소",value:false,initial:true}, {label:"소속 변경 적용",value:true,primary:true}
        ]);
        if (!accepted) return;
        if (!body.isConnected || deviceEdit !== edit) { toast("장비 목록이 변경되었습니다. 다시 확인하세요."); return; }
      }
      $("#pasteRoles").replaceChildren();
      for (const {host, tr, role, name, cluster} of devices) {
        if (!tr) {
          body.insertAdjacentHTML("beforeend", devRow({id:"", name:name || host, role, host, port:22, protocol:"ssh", enabled:true, cluster_primary:false, cluster}, body.children.length, null));
        } else if (tr.dataset.slot) {
          $("[data-f=host]", tr).value = host;
        } else {
          $("[data-f=role]", tr).value = role;
          if (name) $("[data-f=name]", tr).value = name;
          if (cluster) $("[data-f=cluster]", tr).value = cluster;
        }
      }
      bindDevRows();
      clearTimeout(devSaveTimer);
      deviceEdit++; S.devDirty = true;
      $("#accountFilter").value = "all";
      renderDeviceAccountStates();
      note.textContent = "새로 " + (devices.length - targets.size) + "대, 갱신 " + targets.size + "대 · 장비 목록에서 저장 상태를 확인하세요.";
      appliedPasteEdit = deviceEdit;
      lockAppliedPaste();
      saveDevices();
    });
    $("#addManual").addEventListener("click", () => {
      $("#addDeviceDialog").close();
      $("#bulkBox").hidden = true;
      $("#accountFilter").value = "all";
      const body = $("#devBody");
      body.insertAdjacentHTML("beforeend", devRow({ id: "", name: "", role: "", host: "", port: 22, protocol: "ssh", enabled: false, cluster_primary: false }, body.children.length, null));
      bindDevRows(); deviceEdit++; S.devDirty = true;
      renderDeviceAccountStates();
      reviewAddresses();
      const tr = body.lastElementChild;
      tr.scrollIntoView({ behavior: "smooth", block: "center" });
      $("[data-f=role]", tr).focus();
      toast("장비 구분, 이름, IP를 입력하면 자동으로 저장됩니다.");
    });
    $("#resetAll").addEventListener("click", async () => {
      const baselines = S.st.baseline_times || {};
      const count = Object.keys(baselines).filter(id => id !== "__cluster__").length;
      const scope = `장비 ${count}대${baselines.__cluster__ ? "와 WLC 클러스터" : ""}`;
      if (!count && !baselines.__cluster__) { toast("아직 저장된 비교 기준이 없습니다."); return; }
      if (!await choose(`${scope}의 비교 기준을 모두 지울까요? 다음 점검 결과가 새 기준이 됩니다. 장비 카운터와 점검 이력은 유지됩니다.`, [
        {label:"취소",value:false,primary:true}, {label:"전체 비교 기준 초기화",value:true}
      ])) return;
      try { await api("/api/baseline/reset", {}); toast("다음 점검 결과를 새 기준값으로 저장합니다."); await refreshState(); renderSettings(); } catch (err) { toast(err.message); }
    });
    $("#saveCfg").addEventListener("click", saveSettings);
    $("#rOpen").addEventListener("click", async () => { try { const r = await api("/api/open_reports", {}); $("#rNote").textContent = r.path; } catch (e) { toast(e.message); } });
    if (!LOCAL) wireRemote(el);
    $("#rTest").addEventListener("click", async () => {
      $("#rNote").textContent = "알림을 보내는 중…";
      try { const r = await api("/api/test_notify", {}); $("#rNote").textContent = r.ok ? "알림을 보냈습니다. 화면 오른쪽 아래를 확인하세요." : (r.error || "이 PC에서는 Windows 알림을 띄울 수 없습니다."); }
      catch (e) { $("#rNote").textContent = e.message; }
    });
    bindDevRows();
    bindAutoSave();
  }

  function timeoutOpts(list, cur, def) {
    const all = [...new Set([...list, cur])].sort((a, b) => a - b);
    const fmt = (v) => (v < 60 ? `${v}초` : v % 60 ? `${Math.floor(v / 60)}분 ${v % 60}초` : `${v / 60}분`);
    return all.map((v) => `<option value="${v}" ${v === cur ? "selected" : ""}>${fmt(v)}${v === def ? " (기본)" : ""}</option>`).join("");
  }

  function numField(key, label, val, id) {
    const percent = /^(cpu_|mem_|client_ratio_pct)/.test(key);
    const min = ["crc_min", "retention_days"].includes(key) ? 1 : 0;
    const max = percent ? 'max="100"' : key === "retention_days" ? 'max="365"' : "";
    return `<div class="field"><label for="${id || `t_${key}`}">${label}</label><input class="input num" type="number" required min="${min}" ${max} step="${percent ? "any" : "1"}" id="${id || `t_${key}`}" value="${esc(val)}"></div>`;
  }
  // 고정 장비(서울·태평 백본, 개발망 백본·컨트롤러): 사업장·OS·클러스터는 정해져 있고 처음 등록할 때 IP만 입력
  const fixedDevs = () => S.st?.fixed_devices || [];
  const devTrs = () => $$("#devBody tr:not(.group-row)");
  const remoteBBs = () => fixedDevs().filter((f) => f.role === "BB" && f.site !== f.dev_site);
  const fixedOf = (d) => fixedDevs().find((f) => f.slot === d.slot) || (d.role === "BB" && remoteBBs().find((f) => f.site === d.site));
  function devTableRows(list, bt) {
    const main = list.filter((d) => !fixedOf(d));
    const order = { BB: 0, MM: 1, WLC: 2 };
    const sorted = main.map((d, i) => [d, i]).sort((a, b) => order[a[0].role] - order[b[0].role] || a[1] - b[1]).map(([d]) => d);
    const row = (f) => {
      const device = list.find((d) => fixedOf(d) === f);
      return device || !(S.st.config.removed_fixed_slots || []).includes(f.slot) ? fixedRow(f, device, bt) : "";
    };
    const bbs = sorted.filter((d) => d.role === "BB"), rest = sorted.filter((d) => d.role !== "BB");
    const devSite = fixedDevs().filter((f) => f.site === f.dev_site);
    return bbs.map((d, i) => devRow(d, i, bt[d.id])).join("") + remoteBBs().map(row).join("") + rest.map((d, i) => devRow(d, i, bt[d.id])).join("")
      + (devSite.length ? `<tr class="group-row"><td colspan="7"><b>${esc(devSite[0].site)}</b> <span class="note">서초와 같이 운영 · 백본 ArubaOS-Switch, 컨트롤러는 MM 관리 밖 단독 운영 · IP만 넣으면 됩니다</span></td></tr>`
        + devSite.map(row).join("") : "");
  }
  function targetCell(device) {
    const included = device.enabled !== false;
    return `<td class="c device-target">
      <label class="target-switch">
        <input type="checkbox" role="switch" data-f="enabled" ${included ? "checked" : ""}
          ${device.id ? "data-device-enabled" : ""} aria-label="${esc(device.name || device.host || "새 장비")} 다음 점검에 포함">
        <span>${included ? "포함" : "제외"}</span>
      </label>
      <input type="checkbox" data-select-delete aria-label="삭제 대상 선택" hidden>
    </td>`;
  }

  const deviceNameExample = role => ({BB:"예: 백본 3호기", MM:"예: MM-01", WLC:"예: WLC-IN-01"})[role] || "장비 이름";
  function deviceBaseline(id, time) {
    if (!id || !time) return '<span class="note">기준값 · 첫 점검 후 생성</span>';
    return `<button type="button" class="btn small ghost" data-reset="${esc(id)}" title="저장 ${full(time)}">기준값 다시 잡기</button>`;
  }
  function connectionLabel(protocol, port) {
    return (protocol === "telnet" ? "Telnet " : "SSH ") + (port || "22");
  }
  function deviceFields(d, btime, fixed = null) {
    const role = fixed?.role || d.role;
    const wlcEditable = role === "WLC" && !fixed;
    const model = fixed ? `<div class="hint">${esc(fixed.site)} · ${esc(fixed.model)} · ${esc(fixed.version)}</div>`
      : `<div class="hint" data-model-label-row>
          <span class="note" data-detected-hostname>최근 조회 호스트명: ${esc(d.detected_hostname || "미확인")}</span>
          ${rereadAllowed(d) ? '<button type="button" class="btn small ghost" data-switch-reread>이 장비 정보 다시 조회</button>' : ""}
          ${d.id ? `<button type="button" class="btn small ghost" data-restore-hostname="${esc((d.detected_hostname || d.host).slice(0,40))}">호스트명 자동값 복원</button>` : ""}
          <label>표시용 모델명 <input class="input" data-f="model_label" maxlength="80"
            value="${esc(d.model_label || "")}" placeholder="${esc(d.detected_model_label || "모델 확인 전")}"></label>
          ${d.id ? '<button type="button" class="btn small ghost" data-restore-model>모델명 자동값 복원</button>' : ""}
          <span class="note" data-detected-model-label>최근 조회 모델: ${esc(d.detected_model_label || "미확인")}</span>
        </div>`;
    return `<td><input class="input mono" data-f="host" value="${esc(d.host || "")}" placeholder="${fixed ? "IP 입력" : "10.0.0.1"}"><div class="note" data-address-note hidden></div></td>
      <td class="wlc-fields"><div class="wlc-options">
        <input class="input" data-f="cluster" list="clusterNames" aria-label="WLC 클러스터" placeholder="IN / OUT"
          value="${esc((fixed || d).cluster || "")}" ${wlcEditable ? "" : "disabled"} title="모델이 다른 WLC는 클러스터를 따로(예: IN, OUT)">
        <label title="클러스터마다 한 대에서 클러스터 명령을 실행합니다"><input type="checkbox" data-f="cluster_primary"
          ${(fixed ? fixed.primary : d.cluster_primary) ? "checked" : ""} ${wlcEditable ? "" : "disabled"} aria-label="대표 WLC">대표</label>
      </div></td>
      <td class="device-options"><details>
        <summary><span data-transport>${esc(connectionLabel(d.protocol,d.port))}</span> · 추가 설정</summary>
        <div class="connection-fields">
          <label>접속 방식<select class="input" data-f="protocol" ${role === "BB" ? "" : "disabled"}>
            <option value="ssh" ${d.protocol !== "telnet" ? "selected" : ""}>SSH</option>
            <option value="telnet" ${d.protocol === "telnet" ? "selected" : ""}>Telnet</option>
          </select></label>
          <label>포트<input class="input num" data-f="port" type="number" min="1" max="65535" value="${esc(d.port || 22)}"></label>
        </div>
        ${model}
        <div data-baseline>${deviceBaseline(d.id,btime)}</div>
      </details></td>
      <td><span class="note" data-account-state></span><button type="button" class="btn small" data-device-account hidden>계정 설정</button></td>`;
  }

  function fixedRow(r, d, bt) {
    d = d || { id: "", name: r.name, host: "", port: 22, protocol: "ssh", enabled: true };
    return `<tr class="fixed-row" data-row-key="${esc(d.row_key || ++rowRenderSeq)}" data-slot="${esc(r.slot)}" data-id="${esc(d.id || "")}" data-device-type="${esc(d.device_type || "")}">
      ${targetCell(d)}
      <td><span class="fixed-role">${r.role === "BB" ? "백본" : "WLC"}</span><input type="hidden" data-f="role" value="${r.role}"></td>
      <td><input class="input" data-f="name" value="${esc(d.name || r.name)}" placeholder="${esc(r.name)}"></td>
      ${deviceFields(d,bt[d.id],r)}</tr>`;
  }
  const rereadDialog = $("#switchRereadDialog");
  const rereadCancel = $("#switchRereadCancel");
  const rereadConfirm = $("#switchRereadConfirm");
  const rereadStatus = $("#switchRereadStatus");
  let rereadSelection = null, rereadBusy = false;
  function rereadAllowed(d) {
    return !REMOTE && S.st?.switch_registration_available && d?.id && !d.slot
      && ["BB","WLC","MM"].includes(d.role) && d.protocol === "ssh" && (d.detected_model_label || d.registration_hold==="model");
  }
  function openSwitchReread(tr, trigger) {
    if (S.devDirty) { toast("장비 입력을 마치고 자동 저장을 확인하세요."); return; }
    const d = S.st?.config.devices.find(device => device.id === tr.dataset.id);
    if (!rereadAllowed(d) || rereadDialog.open || switchDialog.open || rereadBusy) return;
    rereadSelection = {tr, trigger, id:d.id, host:d.host, port:d.port,
      window:Array.from(crypto.getRandomValues(new Uint8Array(16)), b=>b.toString(16).padStart(2,"0")).join("")};
    $("#switchRereadTarget").textContent = `${d.name} · ${d.host}:${d.port}`;
    rereadStatus.textContent = "";
    rereadDialog.showModal();
    rereadCancel.focus();
  }
  function closeSwitchReread() {
    if (rereadBusy) return;
    const trigger = rereadSelection?.trigger;
    rereadSelection = null;
    rereadDialog.close();
    if (trigger?.isConnected) trigger.focus();
  }
  rereadCancel.addEventListener("click", closeSwitchReread);
  rereadDialog.addEventListener("cancel", e => { e.preventDefault(); closeSwitchReread(); });
  rereadConfirm.addEventListener("click", async () => {
    const selected = rereadSelection;
    if (!selected || !rereadDialog.open || rereadBusy || S.devDirty) return;
    const {id,host,port,window,tr} = selected;
    const device = S.st?.config.devices.find(d => d.id === id);
    if (!rereadAllowed(device) || device.host !== host || device.port !== port || !tr.isConnected) {
      rereadStatus.textContent = "장비 설정이 바뀌었습니다. 창을 닫고 장비를 다시 선택하세요.";
      return;
    }
    rereadBusy = rereadCancel.disabled = rereadConfirm.disabled = true;
    rereadDialog.setAttribute("aria-busy","true");
    rereadStatus.textContent = "선택한 한 대의 정보를 조회 중입니다.";
    try {
      const reply = await api("/api/switch-registration",{action:"refresh_display",window,device_id:id,host,port});
      if (reply.status !== "updated" || reply.device_id !== id) throw new Error("unexpected device");
      const hostname = reply.detected_hostname || "";
      const model = reply.detected_model_label || "";
      // Toggle and delete compare the displayed snapshot. Only advance fields verified by this read.
      for (const rows of [S.st.config.devices, settingsBase.devices]) {
        const cached = rows.find(d => d.id === id && d.host === host && d.port === port && d.protocol === "ssh");
        if (!cached) continue;
        cached.detected_hostname = hostname;
        cached.detected_model_label = model;
        if (cached.registration_hold === "model") delete cached.registration_hold;
      }
      if (tr.isConnected && tr.dataset.id === id) {
        $("[data-detected-hostname]",tr).textContent = `최근 조회 호스트명: ${hostname || "미확인"}`;
        $("[data-detected-model-label]",tr).textContent = `최근 조회 모델: ${model || "미확인"}`;
        $("[data-restore-hostname]",tr).dataset.restoreHostname = (hostname || host).slice(0,40);
        $("[data-f=model_label]",tr).placeholder = model || "모델 확인 전";
      }
      rereadBusy = false;
      closeSwitchReread();
      toast("선택한 장비의 최근 조회 정보를 갱신했습니다.");
    } catch (e) {
      rereadStatus.textContent = ({
        auth_rejected:"공통 계정 인증이 거부됐습니다. 기존 정보는 유지했습니다.",
        timeout:"응답 시간이 초과됐습니다. 기존 정보는 유지했습니다.",
        recheck_required:"최근 확인한 모델과 달라 기존 정보를 유지했습니다.",
        account_review_required:"계정 확인이 필요한 장비입니다. 기존 정보는 유지했습니다.",
      })[e.statusCode] || "장비 정보를 확인하지 못했습니다. 목록을 다시 확인하세요.";
    } finally {
      rereadBusy = rereadCancel.disabled = rereadConfirm.disabled = false;
      rereadDialog.setAttribute("aria-busy","false");
      if (rereadDialog.open) rereadCancel.focus();
    }
  });
  function devRow(d, i, btime) {
    return `<tr data-row-key="${esc(d.row_key || ++rowRenderSeq)}" data-id="${esc(d.id)}" data-device-type="${esc(d.device_type || "")}">
      ${targetCell(d)}
      <td><select class="input" data-f="role" aria-label="장비 구분" required>
        ${d.role ? "" : '<option value="" disabled selected>구분 선택</option>'}
        ${["BB", "MM", "WLC"].map((r) => `<option value="${r}" ${d.role === r ? "selected" : ""}>${ROLE[r]}</option>`).join("")}</select></td>
      <td><input class="input" data-f="name" value="${esc(d.name)}" placeholder="${deviceNameExample(d.role)}" ${d.restore_detected_hostname ? 'data-restore-detected="1"' : ""}></td>
      ${deviceFields(d,btime)}</tr>`;
  }
  function applyDeviceIdentity(tr, device) {
    const id = device?.id || "";
    if (tr.dataset.id === id) return;
    tr.dataset.id = id;
    const control = $("[data-f=enabled]", tr);
    control.toggleAttribute("data-device-enabled", !!id);
    control.setAttribute("aria-label", (device?.name || device?.host || "새 장비") + " 다음 점검에 포함");
    if (device) control.checked = device.enabled;
    $("[data-baseline]",tr).innerHTML = deviceBaseline(id,S.st.baseline_times?.[id]);
  }
  function renderDeviceAccountStates(){
    const count=$("#deviceCounts");const devices=S.st?.config?.devices||[];
    if (count) count.textContent=`등록 ${devices.length}대 · 점검 대상 ${devices.filter(d=>d.enabled&&d.host).length}대 · 제외 ${devices.filter(d=>!d.enabled).length}대`;
    const addFixed=$("#addFixed");
    if (addFixed) {
      addFixed.hidden = !devTrs().some(isEmptyTemplate);
      $("#closeFixed").hidden = addFixed.hidden || !S.showTemplates;
    }
    const filter=$("#accountFilter")?.value||"all";
    const byId = new Map(devices.map(d => [d.id,d]));
    const current = currentAccounts();
    const shared = S.st?.credentials?.shared;
    const badge = $("#sharedStorageBadge");
    if (badge && shared) {
      const storage = current ? sharedStorage : "unknown";
      badge.className = "badge " + (storage === "unknown" ? "unknown" : "ok");
      const note = storage === "saved" ? "PC에 저장" : storage === "session" ? "이번 실행만" : "저장 상태 확인 필요";
      badge.textContent = `입력됨: ${shared.username} (${note})`;
    }
    let matched = 0;
    for(const tr of devTrs()){
      const device = byId.get(tr.dataset.id);
      const info = device && deviceReadiness(device, current);
      const active = device?.enabled && device.host;
      const matches = filter === "all" || (filter === "exception" && info?.exception)
        || (filter === "common" && info?.common) || (filter === "needs_account" && active && info.review)
        || (filter === "background" && active && backgroundProblem(info));
      tr.hidden = isEmptyTemplate(tr) ? !S.showTemplates : !matches;
      if (!tr.hidden && device) matched++;
      const cell=$("[data-account-state]",tr);
      if(cell) {
        cell.textContent = info?.label || "";
        cell.classList.toggle("account-attention", !!(active && (info.review || filter === "background")));
      }
      const button=$("[data-device-account]",tr);
      if(button)button.hidden=!accountTargets.some(row=>row.id===tr.dataset.id);
    }
    const empty = $("#accountFilterEmpty");
    if (empty) empty.hidden = filter === "all" || matched > 0;
    updateRosterControls();
    const group = $("#devBody .group-row");
    if (group?.parentElement) {
      group.hidden = !devTrs().some(tr => tr.dataset.slot?.startsWith("dev-") && !tr.hidden);
    }
  }
  function isEmptyTemplate(tr) {
    return tr.dataset.slot && !tr.dataset.id && !$("[data-f=host]",tr).value.trim();
  }
  let deletingDevices = false;
  let changingTarget = false;
  function selectedDeviceRows() {
    return devTrs().filter(tr => !tr.hidden && $("[data-select-delete]", tr).checked);
  }

  function setDeleteMode(active) {
    $("#deviceActions").hidden = active;
    $("#deleteActions").hidden = !active;
    $("#targetHeading").textContent = active ? "삭제 선택" : "다음 점검";
    if (active) $("#bulkBox").hidden = true;
    updateRosterControls();
    if (active) {
      $("#devBody").closest(".table-scroll").scrollLeft = 0;
      $("#cancelDelete").focus();
    } else $("#deleteDevices").focus({preventScroll:true});
  }

  function updateRosterControls() {
    const actions = $("#deleteActions");
    if (!actions) return;
    const selecting = !actions.hidden;
    const running = !!(S.st.engine.running || S.manualCheck || S.startCheckRequest);
    const busy = running || changingTarget || deletingDevices;
    let count = 0, visible = 0;
    for (const tr of devTrs()) {
      const pick = $("[data-select-delete]", tr);
      const control = $("[data-f=enabled]", tr);
      if (!selecting || tr.hidden) pick.checked = false;
      pick.hidden = !selecting;
      pick.disabled = deletingDevices;
      if (pick.checked) count++;
      if (!tr.hidden) visible++;
      control.parentElement.hidden = selecting;
      const needsRole = !$("[data-f=role]",tr).value;
      control.disabled = busy || deviceSaving || needsRole;
      control.nextElementSibling.textContent = needsRole ? "대기" : control.checked ? "포함" : "제외";
    }
    $("#bulkDelete").textContent = `선택한 ${count}대 삭제`;
    $("#bulkDelete").disabled = !count || busy || deviceSaving;
    $("#deleteDevices").disabled = !visible || busy;
    $("#cancelDelete").disabled = deletingDevices;
    $("#deviceModeHint").textContent = running ? "점검이 끝나면 점검 대상을 변경하거나 장비를 삭제할 수 있습니다."
      : selecting ? "삭제할 행을 선택하세요. 필터로 가린 행은 선택에서 빠지며 과거 점검 이력은 유지됩니다."
      : "장비 정보는 자동 저장됩니다. 다음 점검에서 제외해도 장비와 이력은 그대로 남습니다.";
  }

  async function changeDeviceTarget(tr) {
    if (changingTarget || deletingDevices || deviceSaving || S.devDirty) {
      toast("장비 정보를 입력하고 자동 저장이 끝난 뒤 다시 시도하세요.");
      return;
    }
    // Compare the exact device shown, even if a background poll has newer data.
    const row = settingsBase.devices.find(d => d.id === tr.dataset.id);
    if (!row) return;
    changingTarget = true;
    updateRosterControls();
    try {
      const res = await api("/api/config", {action:"device_enabled", row, enabled:!row.enabled});
      const saved = res.config.devices.find(d => d.id === row.id);
      const current = devTrs().find(el => el.dataset.id === row.id);
      if (current) $("[data-f=enabled]", current).checked = saved.enabled;
      const base = settingsBase.devices.find(d => d.id === row.id);
      if (base) base.enabled = saved.enabled;
      acceptDeviceConfig(res.config);
      renderBar(); renderVerdict(); renderTopo(); renderDeviceAccountStates();
      toast(saved.enabled ? "다음 점검에 포함합니다." : "다음 점검에서 제외합니다.");
    } catch (e) {
      toast(e.message);
    } finally {
      changingTarget = false;
      updateRosterControls();
    }
  }

  async function deleteDeviceRows(rows) {
    if (!rows.length || deletingDevices || changingTarget || $("#deleteActions").hidden) return;
    if(deviceSaving){toast("자동 저장 중입니다. 저장이 완료된 뒤 삭제하세요.");return;}
    const savedRows = rows.map(tr => settingsBase.devices.find(d => d.id === tr.dataset.id));
    const names = rows.map((tr, i) => {
      const name = savedRows[i]?.name ?? $("[data-f=name]",tr).value;
      const host = savedRows[i]?.host ?? $("[data-f=host]",tr).value;
      return `${name || "이 장비"} (${host || "IP 미입력"})`;
    });
    const selected = savedRows.filter(Boolean);
    if (selected.length !== rows.filter(tr => tr.dataset.id).length) {
      toast("장비 목록이 변경되었습니다. 다시 확인하세요.");
      return;
    }
    const slots = rows.map(tr => tr.dataset.slot).filter(Boolean);
    const notice = slots.length ? " 선택한 기본 양식도 삭제됩니다." : "";
    if (!window.confirm(`${rows.length}대 삭제: ${names.join(", ")}. 과거 점검 이력은 유지됩니다.${notice} 계속할까요?`)) {
      setDeleteMode(false);
      return;
    }
    setDeleteMode(false);
    const pendingEdits=S.devDirty;
    clearTimeout(devSaveTimer);
    // Draft-only removal needs confirmation too, but no server deletion.
    if (!selected.length && !slots.length) {
      rows.forEach(tr=>tr.remove());
      renderDeviceAccountStates();
      reviewAddresses(false);
      if(pendingEdits) devSaveTimer=setTimeout(saveDevices,1200);
      else $("#devAutoNote").textContent="✓ 자동 저장됨";
      return;
    }
    deletingDevices=true;
    updateRosterControls();
    try {
      const res=await api("/api/config",{action:"delete_devices",rows:selected,slots});
      acceptDeviceConfig(res.config);
      settingsBase.devices=settingsBase.devices.filter(d=>!selected.some(r=>r.id===d.id));
      // A tab change while the request was pending can replace the DOM rows.
      const keys = new Set(rows.map(tr => tr.dataset.rowKey));
      for (const tr of devTrs()) {
        if (keys.has(tr.dataset.rowKey) || selected.some(d => d.id === tr.dataset.id)
            || (!tr.dataset.id && slots.includes(tr.dataset.slot))) tr.remove();
      }
      renderBar();renderVerdict();renderTopo();renderDeviceAccountStates();
      reviewAddresses(false);
      $("#devAutoNote").textContent=res.cleanup_warning || "✓ 자동 저장됨";
    } catch(e) {showSaveError(e.message);}
    finally {
      deletingDevices = false;
      updateRosterControls();
      if (pendingEdits) devSaveTimer=setTimeout(saveDevices,1200);
    }
  }
  function bindDevRows() {
    const reviewable = new Set(S.st.config.devices.filter(d => d.host && d.protocol === "ssh").map(d => d.id));
    devTrs().forEach((tr) => {
      const control = $("[data-f=enabled]", tr);
      control.onclick = event => {
        if (!tr.dataset.id) return;
        // The server verifies the account, driver and device identity before inclusion.
        event.preventDefault();
        void changeDeviceTarget(tr);
      };
      control.onchange = () => { control.nextElementSibling.textContent = control.checked ? "포함" : "제외"; };
      $("[data-select-delete]", tr).onchange = updateRosterControls;
      const accountButton=$("[data-device-account]",tr);
      if(accountButton&&!accountButton.dataset.bound){accountButton.dataset.bound="1";accountButton.onclick=()=>openAccountReview(tr.dataset.id);}
      // Autosave assigns IDs in place. Offer the same driver review without requiring a reload.
      const driverButton=$("[data-driver-review]",tr);
      if (REMOTE || !reviewable.has(tr.dataset.id)) driverButton?.remove();
      else if (!driverButton) {
        const review = document.createElement("button");
        review.type = "button";
        review.className = "btn small";
        review.dataset.driverReview = "";
        review.textContent = "접속 설정";
        accountButton.after(review);
        review.onclick=()=>{
          if(S.devDirty){toast("장비 입력을 마치고 자동 저장을 확인하세요.");return;}
          const row=S.st.config.devices.find(d=>d.id===tr.dataset.id);
          if(row)window.openDriverReview(row,api,async()=>{await refreshState();renderSettings();});
        };
      }
      const role = $("[data-f=role]", tr);
      const proto = $("[data-f=protocol]", tr);
      const port = $("[data-f=port]", tr);
      const showConnection = () => {
        port.readOnly = proto.value === "ssh";
        $("[data-transport]",tr).textContent = connectionLabel(proto.value,port.value);
      };
      function showRole() {
        const chosen = tr.dataset.role === "" && !!role.value;
        tr.dataset.role = role.value;
        if (role.value) role.removeAttribute("aria-invalid");
        if (chosen) {
          control.checked = true;
          updateRosterControls();
        }
        if (!tr.dataset.slot) $("[data-f=name]",tr).placeholder = deviceNameExample(role.value);
        const rd = $("[data-f=cluster_primary]", tr), cl = $("[data-f=cluster]", tr);
        rd.disabled = cl.disabled = !!tr.dataset.slot || role.value !== "WLC";
        if (role.value !== "WLC") { rd.checked = false; cl.value = ""; }
        proto.disabled = role.value !== "BB";
        if (proto.disabled && proto.value === "telnet") { proto.value = "ssh"; port.value = "22"; }
        showConnection();
      }
      role.onchange = showRole;
      port.oninput = showConnection;
      proto.onchange = () => {
        if (proto.value === "telnet" && port.value === "22") port.value = "23";
        if (proto.value === "ssh") port.value = "22";
        showConnection();
      };
      showRole();
      const reread = $("[data-switch-reread]", tr);
      if (reread && !reread.dataset.bound) {
        reread.dataset.bound = 1;
        reread.addEventListener("click", () => openSwitchReread(tr,reread));
      }
      const restoreHost = $("[data-restore-hostname]", tr);
      if (restoreHost && !restoreHost.dataset.bound) {
        restoreHost.dataset.bound = 1;
        const name = $("[data-f=name]", tr);
        restoreHost.addEventListener("click", () => {
          name.value = restoreHost.dataset.restoreHostname;
          name.dataset.restoreDetected = "1";
          queueDeviceSave();
          name.focus();
        });
        name.addEventListener("input", () => { delete name.dataset.restoreDetected; });
      }
      const restoreModel = $("[data-restore-model]", tr);
      if (restoreModel && !restoreModel.dataset.bound) {
        restoreModel.dataset.bound = 1;
        const label = $("[data-f=model_label]", tr);
        restoreModel.addEventListener("click", () => {
          label.value = "";
          queueDeviceSave();
          label.focus();
        });
      }
      const prim = $("[data-f=cluster_primary]", tr);
      if (!prim.dataset.bound) { prim.dataset.bound = 1; prim.addEventListener("change", () => {
        if (!prim.checked) return;  // 같은 클러스터의 다른 대표 표시는 해제(클러스터마다 1대)
        const mine = $("[data-f=cluster]", tr).value.trim();
        devTrs().forEach((o) => { if (o !== tr && $("[data-f=cluster]", o).value.trim() === mine) $("[data-f=cluster_primary]", o).checked = false; });
      }); }
      const rs = $("[data-reset]", tr);
      if (rs && !rs.dataset.bound) {
        rs.dataset.bound = 1;
        rs.addEventListener("click", async () => {
          if (S.devDirty) { toast("장비 입력을 마치고 자동 저장을 확인하세요."); return; }
          try { await api("/api/baseline/reset", { device: rs.dataset.reset }); toast("다음 점검 결과를 이 장비의 새 기준값으로 저장합니다."); if (S.st.baseline_times) delete S.st.baseline_times[rs.dataset.reset]; rs.parentElement.innerHTML = deviceBaseline("",null); } catch (err) { toast(err.message); }
        });
      }
    });
  }

  let savingCredential = false;
  function credentialEdited(form) {
    const {username, password, remember} = form.elements;
    return username.value !== username.defaultValue || !!password.value || remember.checked !== remember.defaultChecked;
  }
  function sharedAccountDraft(form) {
    if (REMOTE || S.st.engine.demo || !S.st.credentials?.shared || !credentialEdited(form)) return false;
    const current = currentAccounts();
    return S.st.config.devices.some(d => d.enabled && d.host && !deviceReadiness(d, current).exception);
  }
  function updateCredentialControls() {
    const wait = $("#credentialWait");
    if (!wait) return;
    const running = !!(S.st.engine.running || S.startCheckRequest || S.manualCheck);
    wait.hidden = !running;
    for (const form of $$("#tab-settings .cred")) {
      const stale = form.dataset.conflict || form.dataset.version !== S.st.credential_version;
      $("[data-account-conflict]", form).hidden = !stale;
      const draft = $("[data-account-draft]", form);
      draft.hidden = !!stale || savingCredential || !sharedAccountDraft(form);
      if (!draft.hidden) {
        const message = `저장 전입니다. 현재 공통 계정은 ${S.st.credentials.shared.username}입니다. 새 계정을 사용하려면 ‘계정 저장’을 누르세요.`;
        if (draft.textContent !== message) draft.textContent = message;
      }
      for (const button of $$("button", form)) {
        button.disabled = savingCredential || (!button.hasAttribute("data-reload-account") && (running || !!stale));
      }
    }
    for (const field of $$("#tab-settings .cred input:not([name=remember])")) field.readOnly = savingCredential;
    for (const field of $$("#tab-settings .cred [name=remember]")) field.disabled = savingCredential || !S.st.keyring;
  }

  async function reloadSharedAccount() {
    if (savingCredential) return;
    savingCredential = true;
    updateCredentialControls();
    try {
      await refreshState();
      if (S.failCount) { toast("연결 후 계정을 다시 불러오세요."); return; }
      for (const form of $$("#tab-settings .cred")) form.reset();
      renderSettings();
      $("#user-shared")?.focus();
    } finally {
      savingCredential = false;
      updateCredentialControls();
    }
  }

  async function changeCredential(form, clear, forCheck = false) {
    if (savingCredential || S.st.engine.running || (S.startCheckRequest && !forCheck) || S.manualCheck) return;
    if (form.dataset.conflict || form.dataset.version !== S.st.credential_version) {
      updateCredentialControls();
      return;
    }
    const profile = form.dataset.profile;
    const fields = new FormData(form);
    // Polling can refresh S.st while an older form is still visible.
    const payload = {profile, clear, credential_version:form.dataset.version};
    if (!clear) {
      payload.username = fields.get("username").trim();
      payload.password = fields.get("password");
      payload.remember = fields.has("remember");
      if (!payload.username || !payload.password) {
        toast("아이디와 비밀번호를 입력한 뒤 저장하세요.");
        if (forCheck) gotoCredentials();
        return;
      }
    }
    savingCredential = true;
    updateCredentialControls();
    try {
      const result = await api("/api/credentials", payload);
      // A device autosave can invalidate the following state refresh.
      if (result.credentials) {
        S.st.credentials = result.credentials;
        S.st.credential_version = result.credential_version;
      }
      accountRead++;
      clearAccountReadiness();
      accountReadAt = 0;
      for (const item of $$("#tab-settings .cred")) {
        if (item.dataset.profile === profile) item.reset();
      }
      await refreshState();
      renderSettings();
      if (forCheck) {
        if (result.note) { toast(result.note); return; }
        return result.credential_version;
      }
      if (profile === "shared" && !clear && lookupDraft) {
        $("#lookupReturnNote").hidden = true;
        resumeLookup();
      }
      toast(result.note || (clear ? "계정을 지웠습니다." : "계정을 저장했습니다. 상단에서 점검을 시작하세요."));
    } catch (e) {
      if (e.statusCode === "credential_changed") {
        for (const item of $$("#tab-settings .cred")) {
          if (item.dataset.version === payload.credential_version) item.dataset.conflict = "true";
        }
      }
      toast(e.message);
    } finally {
      savingCredential = false;
      updateCredentialControls();
    }
  }

  // 장비 표 → 장비 목록(저장 전 입력값 포함)
  function readDevRows({forRender=false} = {}) {
    return devTrs().filter((tr) => tr.dataset.id || !tr.dataset.slot || $("[data-f=host]", tr).value.trim()).map((tr) => {
      const g = (f) => $(`[data-f=${f}]`, tr);
      const fx = fixedDevs().find((r) => r.slot === tr.dataset.slot);
      const role = g("role").value, host = g("host").value.trim();
      const port = Number(g("port").value || 22), protocol = g("protocol").value;
      const saved = (S.st?.config?.devices || []).find((d) => d.id === tr.dataset.id);
      const sameEndpoint = saved && saved.role === role && saved.host.toLowerCase() === host.toLowerCase()
        && saved.port === port && saved.protocol === protocol;
      return { id: tr.dataset.id || "", slot: fx ? fx.slot : "", enabled: g("enabled").checked, role: g("role").value, name: g("name").value.trim() || (fx ? fx.name : ""), host: g("host").value.trim(),
        site: fx ? fx.site : "", platform: sameEndpoint ? saved.platform : (fx ? fx.platform : ""),
        // Trusted automatic labels are presentation-only, for this exact saved endpoint.
        ...(forRender ? {row_key:tr.dataset.rowKey} : {}),
        ...(forRender && sameEndpoint ? {detected_hostname:saved.detected_hostname, detected_model_label:saved.detected_model_label} : {}),
        ...(g("name").dataset.restoreDetected === "1" ? {restore_detected_hostname:true} : {}),
        ...(!fx && g("model_label") ? {model_label:g("model_label").value.trim()} : {}),
        port, protocol, cluster_primary: g("cluster_primary").checked, cluster: g("cluster").value.trim(),
        device_type: (tr.dataset.deviceType || "").replace(/_telnet$/, "") + ((tr.dataset.deviceType || "") && g("protocol").value === "telnet" ? "_telnet" : "") };
    });
  }

  function showSaveError(msg) {
    $("#saveErr").textContent = msg;
    toast(`저장하지 못했습니다: ${msg}`);
    devTrs().forEach((tr) => tr.classList.remove("row-err"));
    let tr = null;
    const m = msg.match(/(\d+)번째 장비/);
    if (m) tr = devTrs().filter((x) => { const g = (f) => $(`[data-f=${f}]`, x); return g("host").value.trim() || g("name").value.trim(); })[Number(m[1]) - 1];
    if (!tr) tr = devTrs().find((x) => { const n = $("[data-f=name]", x).value.trim(); return n && msg.startsWith(n + ":"); });
    if (tr) { tr.classList.add("row-err"); tr.scrollIntoView({ behavior: "smooth", block: "center" }); $("[data-f=host]", tr).focus(); }
    else $("#saveErr").scrollIntoView({ behavior: "smooth", block: "center" });
  }

  // Only these controls belong to “변경사항 저장”. Track the values actually
  // rendered, so a poll or another window cannot silently rebase a draft.
  const manualSections = {
    report: "#rExcel, #rOpenAfter, #rNotify, #rFolder",
    remote: "#mEnabled, #mPort",
    ssh: "#sBbConn, #sBbCmd, #sCtrlConn, #sCtrlCmd, #sRetry",
    thresholds: "input[id^=t_]",
    admin_clear: "input[id^=ac_]",
    site_name: "#sSite",
    retention_days: "#sRetention",
  };
  let savingSettings = false;
  const inputValue = field => field.type === "checkbox" ? String(field.checked) : field.value;
  function manualEdits() {
    const edits = new Map();
    for (const [key, selector] of Object.entries(manualSections)) {
      const fields = $$(selector, $("#tab-settings"));
      if (fields.some(field => inputValue(field) !== field.dataset.saved)) {
        edits.set(key, fields.map(field => ({id:field.id, value:inputValue(field), saved:field.dataset.saved})));
      }
    }
    return edits;
  }

  function captureSettingsDraft() {
    const credentials = new Map();
    for (const form of $$("#tab-settings .cred")) {
      const {username, password, remember} = form.elements;
      if (credentialEdited(form)) {
        credentials.set(form.dataset.profile, {username:username.value, password:password.value,
          remember:remember.checked, version:form.dataset.version, conflict:form.dataset.conflict});
      }
    }
    return {manual:manualEdits(), credentials, paste:capturePasteDraft(), remotePassword:$("#mPw")?.value,
      retry:$("#retryDeviceSave")?.hidden === false, deviceNote:$("#devAutoNote")?.textContent};
  }

  function updateSettingsSave() {
    const count = [...manualEdits().values()].flat().filter(item => item.value !== item.saved).length;
    $("#saveCfg").disabled = savingSettings || !count;
    const note = $("#settingsPending");
    note.hidden = !count;
    note.textContent = count ? (savingSettings ? "저장 중…" : "저장하지 않은 변경 " + count + "개") : "";
  }

  function restoreSettingsDraft(draft) {
    restorePasteDraft(draft.paste);
    for (const selector of Object.values(manualSections)) {
      for (const field of $$(selector, $("#tab-settings"))) {
        field.dataset.saved = inputValue(field);
        field.oninput = field.onchange = updateSettingsSave;
      }
    }
    for (const fields of draft.manual.values()) {
      for (const {id, value, saved} of fields) {
        const field = $("#" + id);
        if (!field) continue;
        field.dataset.saved = saved;
        if (field.type === "checkbox") field.checked = value === "true";
        else field.value = value;
      }
    }
    for (const form of $$("#tab-settings .cred")) {
      const values = draft.credentials.get(form.dataset.profile);
      if (!values) continue;
      form.dataset.version = values.version;
      if (values.conflict) form.dataset.conflict = values.conflict;
      form.elements.username.value = values.username;
      form.elements.password.value = values.password;
      form.elements.remember.checked = values.remember;
    }
    if (draft.remotePassword && $("#mPw")) $("#mPw").value = draft.remotePassword;
    if (S.devDirty) {
      $("#retryDeviceSave").hidden = !draft.retry;
      $("#devAutoNote").textContent = draft.deviceNote || "";
    }
    updateSettingsSave();
  }

  async function saveSettings() {
    const edits = manualEdits();
    if (savingSettings || !edits.size) return;
    const base = settingsCopy(settingsBase);
    const cfg = settingsCopy(base);
    const showError = field => {
      if (field.closest("#advancedSettings")) $("#advancedSettings").open = true;
      field.reportValidity();
    };
    for (const field of $$('#tab-settings input[type="number"][required]')) {
      if (!field.checkValidity()) { showError(field); return; }
    }
    Object.keys(cfg.thresholds).forEach((k) => { const i = $(`#t_${k}`); if (i) cfg.thresholds[k] = Number(i.value); });
    for (const key of ["cpu", "mem"]) {
      if (cfg.thresholds[`${key}_warn`] >= cfg.thresholds[`${key}_crit`]) {
        const field = $(`#t_${key}_warn`);
        field.setCustomValidity("주의 기준은 장애 기준보다 작아야 합니다.");
        showError(field); field.setCustomValidity("");
        return;
      }
    }
    cfg.admin_clear = { ...(cfg.admin_clear || {}) };
    ["crc_comware", "crc_aoss", "radius", "port"].forEach((k) => { const i = $(`#ac_${k}`); if (i) cfg.admin_clear[k] = i.value.trim(); });
    cfg.ssh = { ...cfg.ssh, bb_connect_timeout: Number($("#sBbConn").value), bb_command_timeout: Number($("#sBbCmd").value),
      ctrl_connect_timeout: Number($("#sCtrlConn").value), ctrl_command_timeout: Number($("#sCtrlCmd").value), retries: Number($("#sRetry").value) };
    if ($("#mEnabled")) cfg.remote = { ...cfg.remote, enabled: $("#mEnabled").checked, port: Number($("#mPort").value || 8780) };
    cfg.report = { excel_auto: $("#rExcel").checked, open_after: $("#rExcel").checked && $("#rOpenAfter").checked, notify: $("#rNotify").checked, folder: $("#rFolder").value.trim() };
    cfg.site_name = $("#sSite").value.trim() || "무선망 통합 점검";
    cfg.retention_days = Number($("#sRetention").value || 30);
    savingSettings = true;
    updateSettingsSave();
    try {
      const res = await settingsPatch(cfg, [...edits.keys()], base);
      S.stateRequest = (S.stateRequest || 0) + 1;
      for (const [key, fields] of edits) {
        settingsBase[key] = settingsCopy(res.config[key]);
        S.st.config[key] = res.config[key];
        for (const {id, value} of fields) {
          const field = $("#" + id);
          if (field) field.dataset.saved = value;
        }
      }
      $("#saveErr").textContent = "";
      await refreshState();
      renderAll();
      renderSettings();
      toast(res.backup_write_failed || res.backup_protected
        ? "변경사항은 저장됐지만 복구용 사본을 갱신하지 못했습니다." : "변경사항을 저장했습니다.");
    } catch (e) {
      showSaveError(e.message);
    } finally {
      savingSettings = false;
      updateSettingsSave();
    }
  }

  // ------------------------------------------------------------------ 모바일·다른 PC에서 보기
  function remoteCard(st) {
    const cfg = st.config, rm = st.remote || {}, rc = cfg.remote || { enabled: false, port: 8780 };
    let status;
    if (rm.running && rm.urls?.length) {
      status = `<div class="remote-on">${rm.qr ? `<div class="qr" aria-label="휴대폰으로 찍으면 접속 주소가 열립니다">${rm.qr}</div>` : ""}
        <div><b>✓ 켜져 있습니다.</b> 같은 사내망(회사 Wi-Fi·유선)에 연결된 휴대폰·PC 브라우저에서 아래 주소로 접속하세요.
          ${rm.urls.map((u) => `<div class="mono url">${esc(u)}</div>`).join("")}
          <div class="note">휴대폰 카메라로 QR을 찍어도 됩니다. 지금 로그인 ${rm.sessions || 0}명.</div></div></div>`;
    } else if (rc.enabled && !rm.has_password) status = `<p class="note warn-t">보기 비밀번호를 먼저 정하세요.</p>`;
    else if (rm.error) status = `<p class="note warn-t">⚠ ${esc(rm.error)}</p>`;
    else status = `<p class="note">꺼져 있습니다. 켜면 같은 사내망의 휴대폰·다른 PC에서 로그인해 점검 결과를 볼 수 있습니다.</p>`;
    return `<div class="card" id="remoteCard"><h3>모바일·다른 PC에서 보기</h3>
      <p>휴대폰에서 점검 결과와 원본 출력, VRRP 이력을 보고, 지금 점검과 VRRP 확인 및 기준 재설정을 할 수 있습니다. 설정·접속 계정·직접 명령은 이 PC에서만 됩니다.</p>
      <div class="form-row" style="max-width:860px">
        <label class="check"><input type="checkbox" id="mEnabled" ${rc.enabled ? "checked" : ""}> 모바일·다른 PC에서 보기 켜기</label>
        <div class="field"><label for="mPort">포트</label><input class="input" id="mPort" type="number" min="1024" max="65535" value="${rc.port || 8780}"></div>
        <div class="field"><label for="mPw">보기 비밀번호 ${rm.has_password ? "(정해져 있음 · 바꾸려면 입력)" : "(6자 이상)"}</label>
          <div style="display:flex;gap:6px"><input class="input" id="mPw" type="password" autocomplete="new-password" placeholder="${rm.has_password ? "새 비밀번호" : "비밀번호"}"><button class="btn small" id="mPwSave">보기 비밀번호 저장</button></div></div>
      </div>
      ${status}
      <div class="actions" style="justify-content:flex-start">${st.windows ? `<button class="btn small" id="mFw">Windows 방화벽 허용 (관리자)</button>` : ""}<span class="note" id="mNote"></span></div>
      <p class="note">켜기·포트 변경은 아래 ‘변경사항 저장’을 누르면 바로 적용됩니다. 휴대폰이 접속되지 않으면: ① 휴대폰이 LTE가 아닌 회사망에 연결됐는지 ② 방화벽 허용 ③ 사내 보안 정책상 PC 간 접속이 막혀 있지 않은지 확인하세요.
        통신은 암호화되지 않은 http이므로 사내망에서만 쓰고, 비밀번호는 다른 곳과 다르게 정하세요. 프로그램 창을 닫으면 모바일 보기도 꺼지니, 계속 보려면 <b>웹_버전_실행.bat</b>으로 켜 두세요.</p></div>`;
  }

  function wireRemote(el) {
    $("#mPwSave", el)?.addEventListener("click", async () => {
      const pw = $("#mPw").value;
      try {
        await api("/api/remote/password", { password: pw });
        $("#mPw").value = "";
        toast("보기 비밀번호를 저장했습니다. 기존 모바일 로그인은 다시 로그인해야 합니다.");
        await refreshState(); renderSettings();
      } catch (e) { toast(e.message); }
    });
    $("#mFw", el)?.addEventListener("click", async () => {
      try { const r = await api("/api/remote/firewall", {}); $("#mNote").textContent = r.message; } catch (e) { $("#mNote").textContent = e.message; }
    });
  }

  // ------------------------------------------------------------------ 상세 서랍
  function openDrawer(id, saved = false) {
    S.drawerSaved = saved === true;
    S.drawerOrigin = document.activeElement;
    $("#drawerManage").open = false;
    S.drawer = id;
    S.drawerTarget = !REMOTE && !historicalRun()
      ? inspectionTarget(S.st.config.devices.find(d => d.id === id)) : null;
    S.dtab = "checks";
    S.rawCmd = S.diag = S.consoleOut = null;
    const dr = $("#drawer");
    dr.inert = false;
    dr.classList.add("open");
    dr.setAttribute("aria-hidden", "false");
    renderDrawer();
    $(".drawer-head [data-close]")?.focus?.();
  }

  function closeDrawer() {
    if (!S.drawer) return;
    S.trendObserver?.disconnect();
    S.trendObserver = null;
    const id = S.drawer;
    const dr = $("#drawer");
    S.drawerSaved = false;
    S.drawer = S.drawerTarget = S.consoleOut = S.diag = null;
    dr.classList.remove("open");
    dr.inert = true;
    dr.setAttribute("aria-hidden", "true");
    $("#drawerContent").replaceChildren?.();
    // A refresh can replace the original row while the drawer stays open.
    const origin = S.drawerOrigin;
    S.drawerOrigin = null;
    const selector = origin?.dataset?.device ? "#topo [data-device]" : ".panel:not([hidden]) [data-dev]";
    const fallback = $$(selector).find(b =>
      (b.dataset.dev || b.dataset.device) === id && b.getClientRects().length);
    const target = origin?.isConnected && origin.getClientRects().length && origin !== document.body
      ? origin : fallback || $('.tabs [aria-selected="true"]');
    target?.focus?.({preventScroll: true});
  }

  function selectDetail(tab, focusInput = false) {
    if (!S.drawer) return;
    S.dtab = tab;
    renderDrawer();
    $("#drawerContent").scrollTop = 0;
    const target = focusInput && S.dtab === "console" ? $("#cCmd") : $(`#detail-${S.dtab}`);
    target?.focus();
  }

  $$("#drawer [data-close]").forEach(b => b.addEventListener("click", closeDrawer));
  $("#drawer").addEventListener("keydown", e => {
    if (!S.drawer || e.isComposing) return;
    if (e.key === "Escape") { e.preventDefault(); closeDrawer(); return; }
    if (e.key === "Tab") {
      const focusable = $$('.drawer-body :is(button,input,select,summary,[tabindex]):not([disabled]):not([tabindex="-1"])')
        .filter(b => b.getClientRects().length);
      const first = focusable[0], last = focusable.at(-1);
      if (e.shiftKey ? e.target === first : e.target === last) {
        e.preventDefault();
        (e.shiftKey ? last : first)?.focus();
      }
    }
    if (!e.target.dataset.dtab || !["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
    e.preventDefault();
    const tabs = $$(".drawer-tabs button:not([hidden])");
    const step = e.key === "ArrowLeft" ? -1 : 1;
    const index = e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 :
      (tabs.indexOf(e.target) + tabs.length + step) % tabs.length;
    selectDetail(tabs[index].dataset.dtab);
  });
  $$(".drawer-tabs button").forEach(b =>
    b.addEventListener("click", () => selectDetail(b.dataset.dtab, true)));

  function renderDrawer() {
    if (!S.drawer) return;
    S.trendObserver?.disconnect();
    S.trendObserver = null;
    const cfgDev = S.st.config.devices.find(d => d.id === S.drawer);
    const live = drawerDevice();
    if (!live) {
      S.drawerTarget = S.diag = S.consoleOut = null;
      if (["console", "diag"].includes(S.dtab)) {
        S.dtab = "checks";
        $("#detail-checks")?.focus?.();
      }
    }
    const r = S.drawerSaved ? S.run?.devices?.[S.drawer] : devResult(S.drawer);
    const name = r?.name || cfgDev?.name || S.drawer;
    const lvl = r?.status || "unknown";
    $("#drawerTitle").innerHTML = `${esc(name)} <span class="badge ${lvl}">${r ? LV[lvl] : "기록 없음"}</span>`;
    const m = r?.metrics || {};
    const manage = $("#drawerManage");
    manage.hidden = !live || !S.st.config.topology || !window.NetcheckTopology?.editDevice;
    if (manage.hidden) manage.open = false;
    $("#drawerTopology").onclick = () => {
      const dev = drawerDevice();
      if (!dev) return;
      closeDrawer();
      legacyTopology = false;
      S.topoCollapsed = false;
      renderTopo();
      window.NetcheckTopology?.editDevice(dev.id);
    };
    const notice = $("#drawerLiveNotice");
    notice.hidden = !!live;
    notice.textContent = live ? "" : REMOTE ? "직접 확인과 접속 진단은 점검 PC의 최신 결과에서 사용할 수 있습니다."
      : historicalRun() ? "직접 확인과 접속 진단을 사용하려면 최신 결과로 돌아가세요."
      : r ? "점검 당시 기록입니다. 현재 점검 대상이나 접속 정보가 달라 저장된 결과만 볼 수 있습니다."
      : "직접 확인과 접속 진단을 사용하려면 설정에서 점검 대상과 접속 정보를 확인하세요.";
    $("#drawerSub").textContent = [ROLE[r?.role || cfgDev?.role] || "", r?.host || cfgDev?.host, m.model,
      m.version ? `v${m.version}` : "", m.uptime != null ? `가동 ${fmtUp(m.uptime)}` : "",
      r && S.run ? `${full(S.run.started)} 점검` : ""].filter(Boolean).join("  |  ");
    $$(".drawer-tabs button").forEach(b => {
      b.hidden = ["console", "diag"].includes(b.dataset.dtab) && !live;
      b.tabIndex = b.dataset.dtab === S.dtab ? 0 : -1;
      b.setAttribute("aria-selected", String(b.dataset.dtab === S.dtab));
    });
    const box = $("#drawerContent");
    box.setAttribute("aria-labelledby", `detail-${S.dtab}`);
    if (S.dtab === "console") return renderConsole(box, live);
    if (S.dtab === "diag") return drawDiag(box);
    if (!r) {
      const message = !live && !REMOTE && !historicalRun()
        ? "접속 정보가 바뀌었습니다. 현재 장비 목록을 확인하고 다시 점검하세요."
        : historicalRun() ? "이 회차에 저장된 장비 정보가 없습니다." : "장비를 점검하면 결과와 원본 출력이 저장됩니다.";
      box.innerHTML = `<div class="empty"><b>저장된 점검 결과가 없습니다</b>${message}</div>`;
      return;
    }
    if (S.dtab === "checks") return drawChecks(box, r);
    if (S.dtab === "raw") return drawRaw(box, r);
    return drawTrend(box);
  }

  function drawChecks(box, r) {
    const icon = { ok: "✓", info: "i", excluded: "—", warn: "!", crit: "✕", unknown: "?" };
    const sorted = displayChecks(r).sort((a, b) => RANK[b.level] - RANK[a.level]);
    const durs = Object.fromEntries((r.commands || []).map((x) => [x.cmd_id, x.duration]));
    const dur = (id) => (durs[id] != null ? ` <span class="${durs[id] >= 10 ? "slow" : ""}">· ${durs[id]}초</span>` : "");
    const showError = r.error && !sorted.some(c => c.summary === r.error);
    // Suggest only successful read commands collected from this same device.
    // The server validates the command and endpoint again at explicit execution.
    const reads = new Map((r.commands || []).filter(cmd => cmd.ok && /^(show|display) [a-z0-9 ._|/-]{1,192}$/i.test(cmd.command))
      .map(cmd => [cmd.cmd_id, cmd.command]));
    const canInspect = !REMOTE && drawerDevice() && r.connected && !S.failCount && !S.runError;
    box.innerHTML = failureGuidance(r) + (showError ? `<p class="err">${esc(r.error)}</p>` : "") +
      sorted.map((c) => `<div class="chk">
      <span class="ic ${c.level}" aria-label="${LV[c.level]}">${icon[c.level]}</span>
      <span class="lab">${esc(c.label)}</span>
      <div class="sum-col"><div class="sum">${esc(c.summary)}</div>
        ${RANK[c.level] >= 1 ? whenHtml(c.logs?.find((x) => x.ts)?.ts, c.last_ok, c.since, null, c.key === "uptime") : ""}
        ${c.table ? miniTable(c.table) : ""}
        ${c.logs?.length ? `<details class="logs"><summary>관련 장비 로그 ${c.logs.length}건</summary><div class="evid">${c.logs.map((x) => esc(x.text)).join("\n")}</div></details>` : ""}
        ${c.evidence?.length ? `<div class="evid">${c.evidence.map(esc).join("\n")}</div>` : ""}
        ${c.command ? `<div class="src mono">${esc(c.command)}${dur(c.cmd_id)}</div>` : c.source ? `<div class="src">출처: ${esc(c.source)}</div>` : ""}</div>
      <span class="act">${c.cmd_id ? `<button class="btn small" data-raw="${esc(c.cmd_id)}">저장된 원본</button>` : ""}
        ${canInspect && RANK[c.level] >= 1 && c.command && reads.get(c.cmd_id) === c.command
          ? `<button class="btn small" data-check-live="${esc(c.cmd_id)}" title="조회 명령만 입력합니다. 실행하려면 조회 실행을 누르세요.">직접 확인</button>` : ""}</span>
    </div>`).join("");
    $$("[data-raw]", box).forEach((b) => b.addEventListener("click", () => { S.rawCmd = b.dataset.raw; selectDetail("raw"); }));
    $$("[data-check-live]", box).forEach(b => b.addEventListener("click", () => {
      const command = reads.get(b.dataset.checkLive);
      if (command && devResult(S.drawer) === r) prepareInspection(command);
    }));
    $("[data-gocred]", box)?.addEventListener("click", () => {
      if (!drawerDevice() || S.failCount || S.runError) return;
      closeDrawer();
      gotoCredentials();
    });
    $("[data-goaccount]", box)?.addEventListener("click", async event => {
      if (!canReviewFailure(event.currentTarget.dataset.goaccount)) return;
      const id = S.drawer;
      closeDrawer();
      await openAccountReview(id);
      if (!accountDialog.open) toast("계정 확인 대상이 바뀌었습니다. 최신 점검 결과를 확인하세요.");
    });
    $("[data-godiag]", box)?.addEventListener("click", () => { selectDetail("diag"); runDiag(); });
  }

  const failureAdvice = {
    credential: ["계정 미입력", "설정에서 접속 계정을 저장한 뒤 다시 점검하세요."],
    auth: ["인증 실패", "공통 계정을 확인하세요. 이 장비만 다른 계정을 쓰면 장비별 예외 계정을 지정하세요."],
    exception_auth: ["장비별 계정 인증 실패", "이 장비에 지정한 예외 계정의 사용자 이름과 비밀번호를 확인하세요."],
    exception_required: ["장비별 계정 재입력 필요", "이 장비의 예외 계정을 다시 입력하세요."],
    blocked: ["접속 설정 확인 필요", "설정에서 장비의 IP와 계정 지정을 확인하세요."],
    timeout: ["접속 시간 초과", "장비 IP와 관리망 경로, 방화벽의 접속 허용 여부를 확인하세요."],
    refused: ["연결 거부", "장비에서 설정한 접속 서비스가 켜져 있는지, 포트 번호가 일치하는지 확인하세요."],
    connection: ["연결 실패", "점검 PC의 네트워크 연결과 장비 IP, 접속 포트를 확인하세요."],
    ssh_banner: ["SSH 응답 없음", "장비의 SSH 서비스와 포트 번호, 점검 PC의 접속 허용 여부를 확인하세요."],
    ssh: ["SSH 협상 실패", "장비와 점검 프로그램이 지원하는 SSH 버전과 암호 방식이 호환되는지 확인하세요."],
    driver_mismatch: ["드라이버 불일치", "설정에서 이 장비의 접속 설정을 열고 OS와 드라이버 조합을 확인하세요."],
    other: ["그 외 접속 실패", "아래 접속 오류와 장비의 접속 설정을 확인하세요."],
    partial: ["일부 항목 미수집 또는 해석 불가", "장비에 접속했습니다. 확인 불가 항목의 메시지와 저장된 원본을 확인하세요."],
  };
  function failureKind(device) {
    if (device.connected !== false) return "partial";
    const source = device.checks?.find(c => c.key === "ssh")?.source;
    if (source === "ssh_algo") return "ssh";
    return source !== "partial" && Object.hasOwn(failureAdvice, source) ? source : "other";
  }
  function canReviewFailure(kind) {
    if (REMOTE || !drawerDevice() || S.failCount || S.runError || S.runSelection || S.st.engine.demo || S.st.engine.running ||
        accountStateKey !== accountRosterKey()) return false;
    return accountTargets.some(row => row.id === S.drawer && (kind === "auth"
      ? row.action === "enroll" && row.run_id === S.run?.id
      : ["restore", "replace"].includes(row.action)));
  }
  function failureGuidance(r) {
    if (r.connected !== false && !r.checks.some(c => c.level === "unknown")) return "";
    const kind = failureKind(r);
    const [label, advice] = failureAdvice[kind];
    const hint = kind === "auth" && drawerDevice()
      ? `<span data-auth-advice>${needsFleetReview(S.drawer) ? fleetAdvice : advice}</span>` : advice;
    const message = `<p class="failure-guidance"><b>${label}</b> · ${hint}</p>`;
    if (kind === "partial" || REMOTE || !drawerDevice() || S.failCount || S.runError) return message;
    if (kind === "credential") return message + '<button class="btn primary small" data-gocred>계정 입력하기</button>';
    const account = ["auth", "exception_auth", "exception_required"].includes(kind);
    const review = account ? `<button class="btn primary small" data-goaccount="${kind}" ${canReviewFailure(kind) ? "" : "hidden"}>이 장비 계정 확인</button> ` : "";
    return message + review + `<button class="btn small${account ? "" : " primary"}" data-godiag>접속 진단 실행</button>`;
  }

  function displayChecks(r) {
    const checks = new Map(r.checks.map((c) => [c.key, c]));
    // A command can complete without producing usable measurements. Preserve
    // any observed alarm and add the missing evidence to this display only.
    const labels = {ifnet:"IFNET 변동", port:"포트 링크 이벤트", crc:"CRC·수신 오류", radius:"RADIUS 인증 서버"};
    for (const [key, state] of Object.entries(r.admin_coverage || {})) {
      if (state !== "unparsed" && state !== "unknown") continue;
      const current = checks.get(key);
      if (current?.unparsed || current?.partial || current?.recovery_pending?.length) continue;
      const alarm = ["warn","crit"].includes(current?.level);
      const raw = r.commands?.find(cmd => cmd.cmd_id === key);
      const problem = state === "unknown" ? "수집 근거 부족" : "출력 해석 불가";
      checks.set(key, {...current, key, label:current?.label || labels[key],
        level:alarm ? current.level : "unknown", cmd_id:current?.cmd_id || raw?.cmd_id,
        summary:alarm ? current.summary + " · 일부 " + problem : problem + (raw ? " · 저장된 원본을 확인하세요." : "")});
    }
    for (const [key, old] of Object.entries(r.unobserved_issues || {})) {
      if (old.level !== "warn" && old.level !== "crit") continue;
      const current = checks.get(key);
      if (current?.partial || current?.recovery_pending?.length || current?.not_applicable ||
          current?.excluded || ["ok","crit","warn","excluded"].includes(current?.level)) continue;
      const missing = Object.keys(r.target_alarms?.[key] || {}).map(t => ["cpu", "memory"].includes(key) ? "슬롯 " + t : t);
      const status = `마지막 측정 ${LV[old.level]} · 현재 확인 불가` +
        (missing.length ? " · " + missing.join(", ") + " 복구 미확인" : "");
      checks.set(key, {...current, key, label: current?.label || old.label, level: "unknown",
        summary: current?.summary ? `${status} (${current.summary})` : status});
    }
    return [...checks.values()];
  }

  // 점검 항목 안의 작은 표(RADIUS 서버별, 포트별, CRC 링크별)
  function miniTable(t) {
    if (!t?.rows?.length) return "";
    return `<div class="mini-wrap"><table class="mini"><thead><tr>${t.cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${t.rows.map((row, i) =>
      `<tr class="${t.levels?.[i] || ""}">${row.map((v) => `<td>${esc(v ?? "-")}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  }

  async function drawRaw(box, r) {
    const request = S.rawRequest = (S.rawRequest || 0) + 1;
    const cmds = r.commands || [];
    if (!cmds.length) { box.innerHTML = `<div class="empty"><b>원본 출력이 없습니다</b>${esc(r.error || "장비에 접속하지 못했습니다.")}</div>`; return; }
    if (!S.rawCmd || !cmds.find((c) => c.cmd_id === S.rawCmd)) S.rawCmd = cmds[0].cmd_id;
    box.innerHTML = `<div class="raw-wrap"><div class="raw-list" role="tablist">${cmds.map((c) => `<button data-c="${esc(c.cmd_id)}" aria-selected="${c.cmd_id === S.rawCmd}"><span>${esc(c.label)}</span>${c.ok ? "" : `<span class="fail">실패</span>`}</button>`).join("")}</div>
      <div class="raw-pane"><div class="raw-tools"><input class="input" id="rawFind" placeholder="출력에서 찾기" spellcheck="false"><button class="btn small" id="rawCopy">복사</button></div>
      <div class="raw-cmd" id="rawCmdLine"></div><pre class="raw" id="rawPre">불러오는 중…</pre></div></div>`;
    $$(".raw-list button", box).forEach((b) => b.addEventListener("click", () => { S.rawCmd = b.dataset.c; drawRaw(box, r); }));
    const runId = S.run.id, deviceId = S.drawer, cmdId = S.rawCmd;
    const key = JSON.stringify([runId, deviceId, cmdId]);
    let raw = S.rawCache[key];
    if (!raw) {
      try {
        raw = await api(`/api/raw?run=${runId}&device=${encodeURIComponent(deviceId)}&cmd=${encodeURIComponent(cmdId)}`);
      } catch (e) { raw = { output: "", error: e.message, command: "" }; }
      if (S.rawRequest !== request || S.dtab !== "raw" || S.run?.id !== runId ||
          S.drawer !== deviceId || S.rawCmd !== cmdId) return;
      if (!raw.error) S.rawCache[key] = raw;
    }
    const meta = cmds.find((c) => c.cmd_id === cmdId);
    $("#rawCmdLine").textContent = `> ${raw.command}${meta?.duration != null ? `   (${meta.duration}초)` : ""}${raw.error ? `   ${raw.error}` : ""}`;
    const show = (q) => {
      const text = raw.output || (raw.error ? `[출력 없음] ${raw.error}` : "");
      const output = $("#rawPre");
      if (!q) { output.textContent = text; return; }
      const re = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
      const parts = document.createDocumentFragment();
      let offset = 0;
      for (const match of text.matchAll(re)) {
        const mark = document.createElement("mark");
        mark.textContent = match[0];
        parts.append(text.slice(offset, match.index), mark);
        offset = match.index + match[0].length;
      }
      parts.append(text.slice(offset));
      output.replaceChildren(parts);
      $("#rawPre mark")?.scrollIntoView({ block: "center" });
    };
    show("");
    $("#rawFind").addEventListener("input", (e) => show(e.target.value));
    $("#rawCopy").addEventListener("click", () => copyText(raw.output || ""));
  }

  async function drawTrend(box) {
    S.trendObserver?.disconnect();
    S.trendObserver = null;
    const hours = S.trendHours, deviceId = S.drawer, runId = S.run.id;
    const request = S.trendRequest = (S.trendRequest || 0) + 1;
    const path = `/api/trends?run=${runId}&hours=${hours}&device=${encodeURIComponent(deviceId)}`;
    let data;
    if (S.trendCache?.path === path) data = S.trendCache.data;
    else {
      box.innerHTML = '<p class="note" role="status">추이를 불러오는 중입니다.</p>';
      try { data = await api(path); } catch { data = null; }
      if (request !== S.trendRequest || S.dtab !== "trend" || S.drawer !== deviceId
          || S.run?.id !== runId || S.trendHours !== hours) return;
    }
    const pts = data?.[deviceId] || [];
    const th = S.run.summary?.thresholds || {};
    const width = Math.max(280, (box.clientWidth || 680) - 40);
    let content;
    if (!data || !Array.isArray(pts)) {
      content = '<p role="alert">추이를 불러오지 못했습니다. 기간을 다시 선택해 주세요.</p>';
    } else if (!pts.length || pts.at(-1)?.run !== runId) {
      content = '<p class="note">선택한 회차의 장비 기록이 없습니다.</p>';
    } else {
      // Empty or unanchored responses must be retryable for the same period.
      S.trendCache = {path, data};
      content = trendProbe(pts) + `<div class="trend-box">${trendPlots(pts, th, width)}</div>`;
    }
    box.innerHTML = `<div class="actions trend-actions">
      <button class="btn small ${hours === 24 ? "primary" : ""}" data-h="24" aria-pressed="${hours === 24}">24시간</button>
      <button class="btn small ${hours === 168 ? "primary" : ""}" data-h="168" aria-pressed="${hours === 168}">7일</button>
      <span class="note">보고서 기준 #${runId} · ${full(S.run.started)}</span></div>${content}`;
    $$(".trend-probe", box).forEach(probe => bindTrendProbe(box, probe, pts, th, width));
    $$("[data-h]", box).forEach(b => b.addEventListener("click", async () => {
      // The old duration button disappears during the request. Keep Escape and Tab
      // within the drawer and only restore focus if the operator has not moved on.
      const tab = $("#detail-trend");
      tab.focus({preventScroll: true});
      S.trendHours = Number(b.dataset.h);
      await drawTrend(box);
      if (document.activeElement === tab && S.drawer === deviceId && S.run?.id === runId) {
        $(".trend-actions .primary", box)?.focus({preventScroll: true});
      }
    }));
  }

  function trendReading(point, key) {
    if (Number.isFinite(point[key])) return `${point[key]}%`;
    const partial = point[`${key}_partial`];
    if (Number.isFinite(partial)) return `일부 수집 ${partial}%`;
    return point.excluded?.includes(key) ? "제외" : "미수집";
  }

  function trendStamp(point) {
    return `#${point.run} · ${full(point.t)}${point.single ? " · 단독 재점검" : ""}`;
  }

  function trendProbe(pts) {
    const last = pts.at(-1);
    return `<section class="trend-probe" aria-label="회차별 수치 비교">
      <div class="trend-probe-head">
        <b>회차 미리보기 <span data-probe-run>${esc(trendStamp(last))}</span></b>
        <span>CPU <strong data-probe-value="cpu">${trendReading(last, "cpu")}</strong></span>
        <span>메모리 <strong data-probe-value="mem">${trendReading(last, "mem")}</strong></span>
      </div>
      ${pts.length > 1 ? `<div class="trend-probe-track">
        <button class="btn small" type="button" data-step="-1" aria-label="이전 관측 회차">‹</button>
        <input type="range" aria-label="미리 볼 관측 회차" min="0" max="${pts.length - 1}" value="${pts.length - 1}">
        <button class="btn small" type="button" data-step="1" aria-label="다음 관측 회차">›</button>
      </div><div class="note">${pts.length}개 기록 · 그래프나 슬라이더에서 회차를 골라도 보고서 기준은 유지됩니다.</div>`
      : '<div class="note">이 기간에 장비 기록이 1개 있습니다.</div>'}
    </section>`;
  }

  // Slider steps are recorded observations. SVG positions use elapsed time,
  // so irregular intervals and other devices' rechecks never invent readings.
  function trendScale(pts, W) {
    const L = 30, R = W - 12, T = 25, B = 154;
    const t0 = pts[0].t, duration = pts.at(-1).t - t0;
    const x = i => duration ? L + (pts[i].t - t0) * (R - L) / duration : (L + R) / 2;
    const y = v => T + (1 - Math.min(100, v) / 100) * (B - T);
    return {L, R, T, B, x, y};
  }

  function nearestTrendIndex(pts, x, position) {
    // The last observation wins at coincident timestamps. The range control
    // keeps every observation reachable even when several share one pixel.
    let lo = 0, hi = pts.length - 1;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (position < (x(mid) + x(mid + 1)) / 2) hi = mid;
      else lo = mid + 1;
    }
    return lo;
  }

  function trendPlots(pts, th, width) {
    try {
      return trendChart(pts, "cpu", "CPU 사용률", th.cpu_warn, th.cpu_crit, width)
        + trendChart(pts, "mem", "메모리 사용률", th.mem_warn, th.mem_crit, width);
    } catch {
      return '<p class="note" role="status">그래프를 표시할 수 없습니다. 위에서 회차별 수치를 확인하세요.</p>';
    }
  }

  function bindTrendProbe(box, probe, pts, th, width) {
    let {x, y} = trendScale(pts, width);
    const slider = $("input", probe), steps = $$("[data-step]", probe);
    const plots = $(".trend-box", box);
    function show(index) {
      const p = pts[index];
      if (!p) return;
      $("[data-probe-run]", probe).textContent = trendStamp(p);
      for (const value of $$("[data-probe-value]", probe))
        value.textContent = trendReading(p, value.dataset.probeValue);
      if (slider) {
        slider.value = String(index);
        slider.setAttribute("aria-valuetext", `${trendStamp(p)} · CPU ${trendReading(p, "cpu")} · 메모리 ${trendReading(p, "mem")}`);
        for (const step of steps) step.disabled = !pts[index + Number(step.dataset.step)];
      }
      for (const chart of $$(".trend-chart", plots)) {
        const key = chart.dataset.metric, marker = $(".trend-marker", chart);
        const dot = $("circle", marker), value = p[key] ?? p[`${key}_partial`];
        marker.dataset.probeId = p.run;
        marker.setAttribute("transform", `translate(${x(index)} 0)`);
        dot.setAttribute("visibility", Number.isFinite(value) ? "visible" : "hidden");
        dot.setAttribute("cy", Number.isFinite(value) ? y(value) : 0);
        dot.classList.toggle("hollow", !Number.isFinite(p[key]));
      }
    }
    show(pts.length - 1);
    // Only the plots depend on the available width. Keep the selected sample,
    // focused controls and cached measurements intact through a resize.
    const observer = S.trendObserver = new ResizeObserver(([entry]) => {
      if (S.trendObserver !== observer || !entry.contentRect.width) return;
      const next = Math.max(280, Math.round(entry.contentRect.width));
      if (width === next) return;
      width = next;
      ({x, y} = trendScale(pts, width));
      plots.innerHTML = trendPlots(pts, th, width);
      show(slider?.valueAsNumber ?? 0);
    });
    observer.observe(plots);
    if (!slider) return;
    slider.addEventListener("input", () => show(slider.valueAsNumber));
    for (const step of steps) step.addEventListener("click", () => {
      show(slider.valueAsNumber + Number(step.dataset.step));
      if (step.disabled) slider.focus({preventScroll:true});
    });
    plots.addEventListener("click", e => {
      const svg = e.target.closest(".trend-chart svg");
      if (!svg) return;
      const matrix = svg.getScreenCTM();
      if (!matrix) return;
      const point = svg.createSVGPoint();
      point.x = e.clientX;
      point.y = e.clientY;
      const position = point.matrixTransform(matrix.inverse()).x;
      if (Number.isFinite(position)) show(nearestTrendIndex(pts, x, position));
    });
  }

  function trendChart(pts, key, label, warn, crit, W) {
    const H = 180, {L, R, T, B, x, y} = trendScale(pts, W);
    const last = pts.at(-1), t0 = pts[0].t, t1 = last.t;
    const vals = pts.filter(p => Number.isFinite(p[key]));
    const measured = vals.at(-1);
    const isPartial = p => Number.isFinite(p[`${key}_partial`]);
    const partial = pts.some(isPartial);
    const missing = p => isPartial(p) ? "일부 수집" : p.excluded?.includes(key) ? "제외" : "미수집";
    const selected = measured === last ? `${last[key]}%` : missing(last);
    const stamp = t => `${md(t)} ${hm(t)}`;
    const prior = measured ? `${partial ? "마지막 전체 측정" : "마지막 측정 회차"} ${stamp(measured.t)} · ${measured[key]}%`
      : partial ? "이 기간에 전체 슬롯 측정값 없음" : "이 기간에 측정값 없음";
    let note = "";
    if (partial) {
      const device = S.run.devices?.[S.drawer];
      const checkKey = key === "mem" ? "memory" : key;
      const slots = new Map((device?.metrics?.[`${key}_detail`]?.slots || []).map(s => {
        const used = Number.isFinite(s.free_ratio) ? Math.round((100 - s.free_ratio) * 10) / 10 : null;
        return [String(s.slot), key === "mem" ? used : s["1m"]];
      }));
      const pending = device?.checks?.find(c => c.key === checkKey)?.recovery_pending || [];
      for (const id of [...pending, ...(device?.[`missing_${key}_slots`] || [])]) slots.set(String(id), null);
      const selectedSlots = isPartial(last) ? [...slots].map(([id, value]) =>
        `슬롯 ${esc(id)} ${Number.isFinite(value) ? value + "%" : "미수집"}`).join(" · ") : "";
      note = `<div class="note">${selectedSlots ? selectedSlots + "<br>" : ""}빈 점은 일부 슬롯만 수집한 값입니다. 전체 측정값만 선으로 연결합니다.</div>`;
    }
    const peak = vals.length ? `최고 ${vals.reduce((max, p) => Math.max(max, p[key]), 0)}% · ` : "";
    const limits = Number.isFinite(warn) && Number.isFinite(crit);
    let svg = "";
    // A gap occupies the interval between adjacent midpoints, never a missing device row.
    let labelEnd = 0;
    for (let i = 0; i < pts.length; i++) {
      if (Number.isFinite(pts[i][key])) continue;
      const start = i, reason = missing(pts[i]);
      while (i + 1 < pts.length && !Number.isFinite(pts[i+1][key]) && missing(pts[i+1]) === reason) i++;
      const left = start ? (x(start - 1) + x(start)) / 2 : L;
      const right = i + 1 < pts.length ? (x(i) + x(i + 1)) / 2 : R;
      const center = Math.max(L + 18, Math.min(R - 18, (left + right) / 2));
      svg += `<rect class="gap" x="${left}" y="${T}" width="${Math.max(1,right - left)}" height="${B-T}">
        <title>${stamp(pts[start].t)}${start !== i ? " ~ " + stamp(pts[i].t) : ""} ${reason}</title></rect>`;
      if (center >= labelEnd) {
        svg += `<text class="gap-label" x="${center}" y="16" text-anchor="middle">${reason}</text>`;
        labelEnd = center + 56;
      }
    }
    for (const v of [0,25,50,75,100]) svg += `<line class="gl" x1="${L}" x2="${R}" y1="${y(v)}" y2="${y(v)}"/>
      <text x="${L - 6}" y="${y(v)+4}" text-anchor="end">${v}</text>`;
    if (limits) svg += `<line class="th-w" x1="${L}" x2="${R}" y1="${y(warn)}" y2="${y(warn)}"/>
      <line class="th-c" x1="${L}" x2="${R}" y1="${y(crit)}" y2="${y(crit)}"/>`;
    const ticks = t0 === t1 ? 0 : Math.min(pts.length - 1, 6, Math.floor((R - L) / 95));
    for (let i = 0; i <= ticks; i++) {
      const f = ticks ? i / ticks : 0.5;
      const anchor = !f ? "start" : f === 1 ? "end" : "middle";
      const t = t0 + (t1 - t0) * f;
      svg += `<text x="${L + (R - L) * f}" y="${H-6}" text-anchor="${anchor}">${stamp(t)}</text>`;
    }
    return `<section class="trend-chart" data-metric="${key}">
      <div class="trend-heading"><b>기준 #${last.run} · ${label} · ${hm(t1)} ${selected}</b><span>${prior}</span></div>
      <div class="note">${peak}${limits ? `주의 ${warn}% · 장애 ${crit}%` : "당시 기준 미저장"}</div>
      <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${label} 추이 · 기준 회차 ${selected}">${svg}${trendLine(pts, key, x, y, "l1", 3)}
        <g class="trend-marker" aria-hidden="true"><line y1="${T}" y2="${B}"/><circle r="4.5"/></g>
      </svg>${note}</section>`;
  }


  // ------------------------------------------------------------------ 탭 / 전체
  function switchTab(tab) {
    if (!["devices", "cluster", "admin", "history", "settings"].includes(tab) || (REMOTE && tab === "settings")) return;
    if (tab !== "admin" && ["loading", "ready"].includes(S.bulk?.phase)) S.bulk = null;
    if (tab === "history" && !S.vrrpOpening) S.historyVrrp = false;
    if (tab !== "settings") lookupDraft = null;
    S.tab = tab;
    $$(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === tab)));
    $$(".panel").forEach((p) => (p.hidden = p.id !== `tab-${tab}`));
    renderTab();
  }
  $$(".tabs button").forEach((b) => {
    b.addEventListener("click", () => switchTab(b.dataset.tab));
    b.addEventListener("keydown", (e) => {
      const tabs = $$(".tabs button");
      const index = tabs.indexOf(b);
      const next = {ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1}[e.key];
      if (next === undefined) return;
      e.preventDefault();
      tabs[(next + tabs.length) % tabs.length].focus();
    });
  });
  document.addEventListener("click", (e) => { const g = e.target.closest("[data-goto]"); if (g) switchTab(g.dataset.goto); });

  function renderTab() {
    if (S.tab === "devices") renderDevices();
    else if (S.tab === "cluster") renderCluster();
    else if (S.tab === "history") renderHistory();
    else if (S.tab === "admin") renderAdmin();
    else if (S.tab === "settings") renderSettings();
  }

  function renderAll() {
    renderBar(); renderVerdict(); renderTopo(); renderAccountBanner();
    // 설정 탭은 입력 중인 값을 지우지 않도록 자동 갱신하지 않음
    if (S.tab !== "settings") renderTab();
    const banner = $("#historyBanner");
    const single = S.run?.trigger === "device-recheck";
    if (S.viewing && S.run && !(S.runSelection?.history && S.runError && S.latestId)) {
      banner.hidden = false;
      $("#historyText").textContent = single ? `${full(S.run.started)} · 장비 1대 단독 재점검 #${S.run.id}` +
        (S.latestId ? ` · 전체 점검 #${S.latestId} 유지` : " · 전체 점검 전")
        : `${full(S.run.started)} 회차 결과를 보고 있습니다. 최신 결과가 아닙니다.`;
      $("#backLatest").textContent = single ? (S.latestId ? "전체 결과로 돌아가기" : "장비 목록으로 돌아가기") : "최신 결과로 돌아가기";
    }
    else banner.hidden = true;
    const total = S.run?.summary?.total_devices;
    const devTab = $('.tabs [data-tab="devices"]');
    devTab.innerHTML = `장비 현황${total ? `<span class="device-total">${single ? "단독" : "전체"} ${total}대</span>` : ""}`;
    renderAdminTab();
    if (S.drawer) renderDrawer();
  }
  $("#showRecheck").addEventListener("click", async () => {
    const latest = S.st?.latest_history;
    if (latest?.trigger !== "device-recheck" || !await loadRun(latest.id)) return;
    closeDrawer();
    switchTab("devices");
    $("#backLatest").focus();
  });
  $("#backLatest").addEventListener("click", () => {
    if (S.latestId) return loadRun(null);
    S.runRequest = (S.runRequest || 0) + 1;
    S.viewing = S.run = S.runSelection = null;
    S.runError = "";
    switchTab("devices");
    renderAll();
  });

  function renderBackupStatus() {
    const banner = $("#backupBanner");
    const st = S.st;
    banner.hidden = REMOTE || !(st?.backup_write_failed || st?.backup_protected);
    if (banner.hidden) return;
    const message = st.backup_protected
      ? "현재 설정은 사용할 수 있습니다. 기존 사본을 읽을 수 없어 덮어쓰지 않았습니다. 원래 저장한 Windows 계정과 파일 상태를 확인하세요."
      : "원본은 저장됐지만 복구용 사본은 최신 상태가 아닙니다. 저장 공간과 쓰기 권한을 확인한 뒤 다시 저장하세요.";
    if ($("#backupMessage").textContent !== message) $("#backupMessage").textContent = message;
    $("#retryBackup").hidden = !!st.backup_protected;
  }
  $("#retryBackup").addEventListener("click", async ({currentTarget: button}) => {
    button.disabled = true;
    try {
      const result = await api("/api/config", {action:"retry_backup"});
      toast(result.ok ? "저장된 설정의 복구용 사본을 갱신했습니다." : "사본을 갱신하지 못했습니다. 원본은 유지됩니다.");
    } catch {
      toast("사본 저장 결과를 확인하지 못했습니다. 연결 상태를 확인하세요.");
    } finally {
      button.disabled = false;
    }
  });

  function settingsBusy() {
    return window.NetcheckTopology?.isSaving() || deviceSaving || deletingDevices || changingTarget || pendingSchedule ||
      savingSettings || savingCredential || accountBusy || $("#retryBackup").disabled;
  }
  $("#quitBtn").addEventListener("click", async ({currentTarget:button}) => {
    if (button.disabled || S.closed) return;
    if (settingsBusy()) return toast("저장 중입니다. 완료된 뒤 다시 종료하세요.");
    const draft = captureSettingsDraft();
    const unsaved = window.NetcheckTopology?.hasChanges() || draft.manual.size || draft.credentials.size || draft.remotePassword || (draft.paste && !appliedPasteEdit);
    const message = backgroundRegistered(S.st)
      ? "Windows 예약 등록됨 · " + (backgroundWarning(S.st) || (LOCAL ? "프로그램 종료 후에도 정해진 시간에 자동 점검합니다." : "창을 닫아도 정해진 시간에 자동 점검합니다."))
      : "끄면 이 프로그램의 자동 점검도 멈춥니다.";
    const prompt = unsaved ? "저장하지 않은 계정·설정·구성도 또는 붙여넣은 목록을 버리고 종료할까요? 입력을 유지하려면 취소하세요." : "프로그램을 끌까요?";
    const backup = S.st.backup_write_failed;
    if (!confirm([prompt, S.devDirty && "장비 목록은 저장한 뒤 종료합니다.",
      backup && "복구용 사본은 최신 상태가 아닙니다.", message].filter(Boolean).join("\n"))) return;
    button.disabled = true;
    document.body.inert = true;
    try {
      if (S.devDirty) {
        clearTimeout(devSaveTimer);
        await saveDevices();
        if (S.devDirty) {
          if (S.tab !== "settings") switchTab("settings");
          const target = $('#devBody [aria-invalid="true"]') || $("#applyAddresses:not([hidden])") || $("#retryDeviceSave");
          document.body.inert = false;
          target?.focus();
          return toast("장비 목록 저장이 끝나지 않아 종료를 보류했습니다. 설정에서 확인하세요.");
        }
        if (!backup && S.st.backup_write_failed)
          return toast("원본은 저장됐지만 사본을 갱신하지 못해 종료를 보류했습니다.");
      }
      if (settingsBusy()) return toast("저장이 끝난 뒤 다시 종료하세요.");
      await api("/api/quit", {});
    } catch (error) {
      return toast(error.message || "프로그램 종료를 확인할 수 없습니다.");
    } finally {
      document.body.inert = false;
      button.disabled = false;
    }
    S.closed = true;
    S.stateRequest = (S.stateRequest || 0) + 1;
    S.runRequest = (S.runRequest || 0) + 1;
    for (const timer of [pollTimer, devSaveTimer, S.retryTimer, toastTimer]) clearTimeout(timer);
    clearInterval(barTimer);
    clearInterval(heartbeatTimer);
    heights.disconnect();
    S.trendObserver?.disconnect();
    LOCAL?.dispose?.();
    if (LOCAL) {
      try { sessionStorage.removeItem("nc-refresh-once"); } catch { /* optional storage */ }
      document.title = "Netcheck Center · 종료됨";
      document.body.innerHTML = '<main class="empty setup-empty" role="status"><h2>프로그램을 종료했습니다.</h2><p>이 탭을 닫아도 됩니다. 다시 열려면 바탕화면의 Netcheck Center를 실행하세요.</p></main>';
      return;
    }
    document.body.innerHTML = `<div style="display:grid;place-items:center;height:100vh;font-size:18px;color:#5b6577">프로그램을 껐습니다. 이 탭을 닫아도 됩니다.<br><br>다시 켜려면 ‘웹 버전으로 실행’을 실행하세요.</div>`;
  });

  // Keep the browser on this draft if the user cancels a reload. Never
  // start a second save from an unload event or bypass address review.
  if (!REMOTE) window.addEventListener("beforeunload", event => {
    if (S.closed) return;
    if (!S.devDirty && !deviceSaving && !$("#bulkText")?.value && !savingSettings &&
        !manualEdits().size && !window.NetcheckTopology?.hasChanges() && !window.NetcheckTopology?.isSaving()) return;
    event.preventDefault();
    event.returnValue = true;
  });

  // 창을 다시 열거나(최소화 해제) 휴대폰 화면을 다시 켜면 바로 최신 상태로
  document.addEventListener("visibilitychange", () => {
    if (!S.closed && document.visibilityState === "visible") {
      if (!REMOTE && !LOCAL) api("/api/heartbeat", {}).catch(() => {});
      refreshState().then(schedulePoll);
    }
  });
  window.addEventListener("focus", () => { if (!S.closed && !REMOTE && !LOCAL) api("/api/heartbeat", {}).catch(() => {}); });

  // 창 살아 있음 신호(창을 닫으면 프로그램이 완전히 종료되도록). 휴대폰 화면은 프로그램 수명과 무관
  if (!REMOTE && !LOCAL) {
    const beat = () => api("/api/heartbeat", {}).catch(() => {});
    beat();
    heartbeatTimer = setInterval(beat, 5000);
    window.addEventListener("pagehide", () => {
      if (S.closed) return;
      try { navigator.sendBeacon(`/api/bye?t=${encodeURIComponent(window.NC_TOKEN)}`, ""); } catch { /* 무시 */ }
    });
  } else if (REMOTE) {
    document.body.classList.add("remote");
    $("#remoteTag").hidden = false;
    $$('.tabs [data-tab="settings"]').forEach((b) => b.remove());
    $("#quitBtn").remove();
    const out = document.createElement("button");
    out.className = "btn"; out.id = "logoutBtn"; out.textContent = "로그아웃";
    out.addEventListener("click", async () => { try { await api("/api/logout", {}); } catch { /* 무시 */ } location.href = "/login"; });
    $("#runBtn").before(out);
  }

  // 시작
  // Keep the selected run and retry actions readable below a wrapping toolbar.
  const bar = $(".bar"), notice = $("#runtimeNotice");
  const heights = new ResizeObserver(() => {
    document.documentElement.style.setProperty("--bar-height", bar.offsetHeight + "px");
    document.documentElement.style.setProperty("--notice-height", notice.offsetHeight + "px");
  });
  heights.observe(bar);
  heights.observe(notice);
  // Once the listeners are attached, users can choose a tab even before the first state arrives.
  $(".tabs").removeAttribute("inert");
  refreshState().then(schedulePoll);
  const barTimer = setInterval(renderBar, 5000);
})();
