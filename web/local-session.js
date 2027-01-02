/* Installed edition only. A fragment arrives from the Windows launcher, not the HTTP request. */
(async () => {
  "use strict";
  const launch = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, "", "/");
  const storageKey = "nc-refresh-once";
  const markerKey = "nc-window";
  let grant = launch.get("ticket");
  let marker = launch.get("window");
  try {
    if (!grant) {
      grant = sessionStorage.getItem(storageKey);
      marker = sessionStorage.getItem(markerKey);
    }
    sessionStorage.removeItem(storageKey);
  } catch { /* session storage is optional */ }
  const suffix = /^[0-9a-f]{16}$/.test(marker || "") ? " [NC-" + marker + "]" : "";
  const expired = () => {
    document.title = "Netcheck Center · 다시 열기";
    const pane = document.createElement("main");
    pane.className = "empty setup-empty";
    pane.setAttribute("role", "alert");
    const h = document.createElement("h2");
    h.textContent = "점검 화면을 다시 열어 주세요";
    const message = document.createElement("p");
    message.textContent = "작업 표시줄의 Netcheck Center에서 ‘점검 화면 열기’를 선택하거나 바탕화면 바로가기를 실행하세요.";
    pane.append(h, message);
    document.body.replaceChildren(pane);
  };
  const load = src => new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "/static/" + src;
    script.onload = resolve;
    script.onerror = reject;
    document.body.appendChild(script);
  });

  if (!grant) return expired();
  let info;
  try {
    const reply = await fetch("/api/local-session", {
      method: "POST", headers: {"Content-Type": "application/json", "X-NC-Launch": grant},
      cache: "no-store", redirect: "error", body: "{}"
    });
    if (!reply.ok) return expired();
    info = await reply.json();
    if (!info.token || !info.reload) return expired();
  } catch { return expired(); }
  document.title += suffix;
  try {
    // Single-use renewal on reload. This is not accepted as an API credential.
    sessionStorage.setItem(storageKey, info.reload);
    if (suffix) sessionStorage.setItem(markerKey, marker);
  } catch { /* A disabled session store only affects reload. */ }
  window.NC_TOKEN = info.token;
  const authenticated = path => fetch(path, {headers: {"X-NC-Token": window.NC_TOKEN}, redirect: "error"});
  const pictures = new Map();
  async function images(index) {
    const entries = Object.entries(index || {});
    for (const [path, url] of pictures) {
      if (!entries.some(([, src]) => src === path)) {
        URL.revokeObjectURL(url);
        pictures.delete(path);
      }
    }
    await Promise.all(entries.map(async ([kind, path]) => {
      delete index[kind];
      if (!path.startsWith("/device-images/")) return;
      try {
        if (!pictures.has(path)) {
          const reply = await authenticated(path);
          if (!reply.ok) return;
          pictures.set(path, URL.createObjectURL(await reply.blob()));
        }
        index[kind] = pictures.get(path);
      } catch { /* An unavailable optional image leaves the default device drawing. */ }
    }));
  }
  async function report(run, save) {
    const tab = save ? null : window.open("about:blank", "_blank");
    if (tab) tab.opener = null;
    try {
      const response = await authenticated("/report?id=" + run + (save ? "&download=1" : ""));
      if (!response.ok) throw new Error("선택한 회차의 보고서를 불러올 수 없습니다.");
      const url = URL.createObjectURL(await response.blob());
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      if (tab) tab.location.replace(url);
      else {
        const a = document.createElement("a");
        a.href = url;
        const disp = response.headers.get("Content-Disposition") || "";
        a.download = disp.match(/filename="(netcheck_report_\d{8}_\d{6}_r\d+\.html)"/)?.[1] || "Netcheck_" + run + ".html";
        a.click();
      }
    } catch (error) {
      tab?.close();
      throw error;
    }
  }
  function dispose() {
    for (const url of pictures.values()) URL.revokeObjectURL(url);
    pictures.clear();
  }
  window.NC_LOCAL = {suffix, theme: info.theme, images, report, dispose};
  try {
    await Promise.all([load("topology.js"), load("driver-review.js")]);
    await load("app.js").catch(() => load("app.js?retry=1"));
  } catch { expired(); }
})();
