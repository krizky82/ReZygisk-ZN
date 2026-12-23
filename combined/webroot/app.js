const MOD = "/data/adb/modules/rezygisk-zn";
const STATUS = `${MOD}/webroot/zn_status.sh`;
const DIAG = `${MOD}/webroot/zn_diag.sh`;
const LS = {
  ui: "/ReZygisk/ui_mode",
  dark: "/ReZygisk/dark_mode",
  fullscreen: "/ReZygisk/fullscreen",
};

const pages = ["home", "modules", "actions", "logs", "settings"];
const icons = { home: "⌂", modules: "◇", actions: "⚙", logs: "▤", settings: "☰" };
const labels = { home: "Home", modules: "Modules", actions: "Actions", logs: "Logs", settings: "Settings" };

let page = "home";
let data = null;
let diag = null;
let busy = false;
let logText = "";
let logFilter = "all";
let logLoaded = false;
const LOGS = `${MOD}/webroot/zn_logs.sh`;
const LOG_FILTERS = ["all", "zn", "monitor", "daemon"];
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

function logError(message) {
  // Whitelist: the text ends up inside a root shell command, so nothing but plain characters may pass.
  const safe = String(message).replace(/[^A-Za-z0-9 _.,:|()\/\-]/g, "_").slice(0, 400);
  if (typeof ksu !== "undefined") {
    try {
      ksu.exec(`printf '%s\\n' "${safe}" >> ${MOD}/webui_error.log && [ "$(/system/bin/wc -c < ${MOD}/webui_error.log)" -le 16384 ] || { /system/bin/tail -n 100 ${MOD}/webui_error.log > ${MOD}/webui_error.log.tmp && /system/bin/mv -f ${MOD}/webui_error.log.tmp ${MOD}/webui_error.log; }`, "{}", "errcb");
    } catch (_) { /* nothing more we can do */ }
  }
}
window.errcb = () => {};
window.addEventListener("error", (event) => logError(`${event.message} | ${event.error?.stack || ""}`));
window.addEventListener("unhandledrejection", (event) => logError(`${event.reason?.message || event.reason} | ${event.reason?.stack || ""}`));

const EXEC_TIMEOUT_MS = 20000;

function exec(command, timeoutMs = EXEC_TIMEOUT_MS) {
  if (typeof ksu === "undefined") {
    return Promise.resolve({ errno: 0, stdout: mock(command), stderr: "" });
  }
  return new Promise((resolve) => {
    const cb = `cb_${Date.now()}_${Math.random().toString(36).slice(2)}`;
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      // Keep a no-op so a late callback from KernelSU does not throw.
      window[cb] = () => { delete window[cb]; };
      resolve({ errno: -2, stdout: "", stderr: "timed out" });
    }, timeoutMs);
    window[cb] = (errno, stdout, stderr) => {
      delete window[cb];
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ errno, stdout, stderr });
    };
    try {
      ksu.exec(command, "{}", cb);
    } catch (error) {
      delete window[cb];
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ errno: -1, stdout: "", stderr: String(error) });
      }
    }
  });
}

function mock(command) {
  if (command.includes("zn_status.sh")) {
    return JSON.stringify({
      state: { root: "KernelSU", monitor: { state: "0" }, zygote: { "64": 1 }, rezygiskd: { "64": { modules: ["zygisk_lsposed", "zygisk-sui"] } } },
      version: "v1.0.0 + ZN",
      kernel: "6.12.92-android16",
      android: "16",
      zygisk: [
        { id: "zygisk_lsposed", name: "LSPosed", version: "v1.10.1", disabled: 0 },
        { id: "zygisk-sui", name: "Zygisk - Sui", version: "v13.6.0", disabled: 0 },
      ],
      zn: [{ id: "zygisk_lsposed", name: "LSPosed", version: "v1.10.1", rules: "path=/system_ext/bin/hyos_spawner companion zygisk/arm64-v8a.so;name=artd companion zygisk/arm64-v8a.so", disabled: 0 }],
      zn_status: { zygisk_lsposed: { ok: 1, detail: "api 4" } },
      lkm: 1,
      lkm_enabled: 1,
      susfs_supported: 1,
      susfs_enabled: 1,
      susfs: "v1.5.7",
      flag: 0,
      skip_hyos: 0,
      auto_safe_mode: 0,
    });
  }
  if (command.includes("zn_diag.sh")) {
    return JSON.stringify({
      procs: [{ pid: 2297, name: "./bin/zygiskd64", rss_kb: 2476 }],
      hooks: { broker: 1, fork: 1, setcontext: 1, setname: 1, skipped: 0 },
      counters: { direct: 3, failed: 0, rejects: 0, respawns: 0, busy_retries: 0, warns: 0, errors: 0 },
      health: { traced: 0, lingering_tracer: 0, zn_companion: 1, lkm: 1 },
      monitor: { stops: 48, stop_avg_us: 190, stop_max_us: 1400, injections: 4, inject_avg_us: 820, inject_max_us: 1400, timeouts: 0 },
      uptime: 3700,
    });
  }
  return "";
}

function getLS(key, fallback) {
  try { return localStorage.getItem(key) ?? fallback; } catch { return fallback; }
}
function setLS(key, value) {
  try { localStorage.setItem(key, value); } catch {}
}

function isDarkMode() {
  const sysDark = typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)")?.matches;
  return getLS(LS.dark, sysDark ? "true" : "false") === "true";
}

function applyTheme() {
  const ui = getLS(LS.ui, "material");
  document.documentElement.dataset.ui = ui === "miuix" ? "miuix" : "material";
  document.documentElement.dataset.scheme = isDarkMode() ? "dark" : "light";
  if (typeof ksu !== "undefined" && typeof ksu.fullScreen === "function") {
    try { ksu.fullScreen(getLS(LS.fullscreen, "true") !== "false"); } catch (_) { /* optional API */ }
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function row(icon, title, meta, badge, badgeClass) {
  const line = el("div", "row");
  line.append(el("div", "glyph", icon));
  const body = el("div", "body");
  body.append(el("div", "title", title));
  if (meta) body.append(el("div", "meta", meta));
  line.append(body);
  if (badge) line.append(el("span", `badge ${badgeClass || ""}`, badge));
  return line;
}

function chip(label, state) {
  const node = el("div", `chip ${state}`, "");
  node.append(el("span", "dot"));
  node.append(document.createTextNode(label));
  return node;
}

function card(title, subtitle) {
  const node = el("section", "card");
  if (title) {
    const heading = el("h2", "", title);
    if (subtitle) heading.style.marginBottom = "2px";
    node.append(heading);
  }
  if (subtitle) node.append(el("div", "card-sub", subtitle));
  return node;
}

function parseRules(rules) {
  const targets = [];
  let companion = false;
  String(rules || "").split(";").filter(Boolean).forEach((rule) => {
    const trimmed = rule.trim();
    if (!trimmed || trimmed.startsWith("#")) return;
    const parts = trimmed.split(/\s+/);
    if (!parts.length) return;
    const kv = parts[0].split("=");
    if (kv.length > 1) targets.push(kv.slice(1).join("="));
    if (parts.includes("companion")) companion = true;
  });
  return { targets, companion };
}

function statusInfo() {
  if (!data) {
    return { title: "Unavailable", detail: "Could not read daemon status", cls: "warn" };
  }
  const s = data.state || {};
  const z64 = s.zygote?.["64"];
  const z32 = s.zygote?.["32"];
  const monitor = s.monitor?.state;
  const znCount = data.zn?.length || 0;
  const running = monitor === "0";
  const zygotes = [z64, z32].filter((v) => typeof v === "number");
  const injected = zygotes.filter((v) => v === 1).length;
  if (running && zygotes.length && injected === zygotes.length) {
    const znNote = data.flag === 1 ? "ZN loader disabled" : `${znCount} ZN module(s)`;
    return { title: "Active", detail: `Zygisk and ZN loader are running · ${znNote}`, cls: "ok" };
  }
  if (running && injected > 0) {
    return { title: "Partial", detail: "Some zygote architectures are not injected", cls: "warn" };
  }
  return { title: "Inactive", detail: "The init monitor is not tracing", cls: "bad" };
}

function renderHome() {
  const pageNode = el("div", "page");
  const info = statusInfo();
  const hero = el("div", `hero ${info.cls}`);
  hero.append(el("div", "eyebrow", "ReZygisk + Zygisk Next API"));
  const status = el("div", "status", info.title);
  hero.append(status);
  hero.append(el("div", "detail", info.detail));
  const chips = el("div", "chips");
  const activeZn = (data?.zn || []).filter((m) => m.disabled !== 1);
  const hyos = data?.skip_hyos !== 1 && activeZn.some((m) => String(m.rules || "").includes("hyos_spawner"));
  const companions = activeZn.filter((m) => parseRules(m.rules).companion).length;
  chips.append(chip("Zygisk", data?.state?.zygote?.["64"] === 1 ? "ok" : "bad"));
  chips.append(chip("ZN loader", data?.flag !== 1 && activeZn.length ? "ok" : "warn"));
  chips.append(chip("HyOS runtime", hyos ? "ok" : "warn"));
  chips.append(chip(`Companion ${companions}`, companions ? "ok" : "warn"));
  chips.append(chip(`Stealth module ${data?.lkm === 1 ? "on" : "off"}`, data?.lkm === 1 && data?.lkm_enabled === 1 ? "ok" : "warn"));
  if (!data) chips.append(chip("SUSFS unknown", "warn"));
  else if (data?.susfs === "tool unavailable") chips.append(chip("SUSFS tool unavailable", "warn"));
  else if (data?.susfs_supported === 1) chips.append(chip(`SUSFS ${data?.susfs || ""}`.trim(), "ok"));
  else chips.append(chip("SUSFS unsupported", "warn"));
  if (data?.auto_safe_mode === 1) chips.append(chip("Auto safe mode", "bad"));
  hero.append(chips);
  pageNode.append(hero);

  const infoCard = card("Device");
  infoCard.append(row("◉", "Root", data?.state?.root || "Unknown"));
  infoCard.append(row("▤", "Version", data?.version || "Unknown"));
  infoCard.append(row("⬡", "Kernel", data?.kernel || "Unknown"));
  infoCard.append(row("▣", "Android", data?.android || "Unknown"));
  pageNode.append(infoCard);
  return pageNode;
}

function fmtUs(us) {
  const n = Number(us) || 0;
  return n < 1000 ? `${n} µs` : `${(n / 1000).toFixed(1)} ms`;
}

function fmtUptime(sec) {
  const s = Number(sec) || 0;
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h ? `${h}h ${m}m` : `${m}m`;
}

function renderDiagnostics() {
  const diagCard = card("Diagnostics", "Live state of the daemons and the HyperOS runtime");
  if (!diag) {
    diagCard.append(el("div", "empty", "Diagnostics unavailable."));
    return diagCard;
  }
  const hooks = diag.hooks || {};
  const chips = el("div", "chips");
  chips.append(chip("Broker", hooks.broker ? "ok" : "warn"));
  chips.append(chip("fork", hooks.fork ? "ok" : "warn"));
  chips.append(chip("setcontext", hooks.setcontext ? "ok" : "warn"));
  chips.append(chip("setname", hooks.setname ? "ok" : "warn"));
  if (hooks.skipped) chips.append(chip("Hooks skipped by flag", "bad"));
  diagCard.append(chips);

  const c = diag.counters || {};
  const extra = (c.respawns || c.busy_retries) ? ` · ${c.respawns ?? 0} respawns · ${c.busy_retries ?? 0} retries` : "";
  diagCard.append(row("⇄", "Companion connects", `${c.direct ?? 0} ok · ${c.failed ?? 0} failed · ${c.rejects ?? 0} rejected${extra}`));
  diagCard.append(row("!", "Daemon log", `${c.warns ?? 0} warnings · ${c.errors ?? 0} errors this boot`));
  if (diag.monitor) {
    const m = diag.monitor;
    const isKexec = m.mode === "kexec";
    if (m.mode) {
      const pendingPtrace = isKexec && data?.lkm_enabled === 0;
      const modeDetail = isKexec
        ? (pendingPtrace ? "Kernel exec trigger (ptrace after reboot)" : "Kernel exec trigger (/dev/zn_exec · init untouched)")
        : "Ptrace fallback (init traced)";
      diagCard.append(row(
        "◈",
        "Monitor mode",
        modeDetail,
        isKexec ? "kexec" : "ptrace",
        isKexec ? "on" : "warn",
      ));
    }
    const to = m.timeouts > 0 ? ` · ${m.timeouts} timeouts` : "";
    diagCard.append(row(
      "⏱",
      "Monitor timing",
      `${m.injections ?? 0} inj (avg ${fmtUs(m.inject_avg_us)} · max ${fmtUs(m.inject_max_us)}) · ${m.stops ?? 0} stops (avg ${fmtUs(m.stop_avg_us)} · max ${fmtUs(m.stop_max_us)})${to}`,
    ));
  }
  diagCard.append(row("◷", "Uptime", fmtUptime(diag.uptime)));

  if (diag.health) {
    const h = diag.health;
    const issues = [];
    if (h.traced > 0) issues.push(`${h.traced} traced spawner(s)`);
    if (h.lingering_tracer > 0) issues.push(`${h.lingering_tracer} lingering trace-zn`);
    if (h.zn_companion !== 1) issues.push("zn-companion down");
    if (h.lkm !== 1 && data?.lkm_enabled === 1) issues.push("zn_spoof LKM missing");
    const ok = issues.length === 0;
    const detail = ok
      ? `0 traced · 0 trace-zn · companion up · LKM ${h.lkm === 1 ? "loaded" : "off"}`
      : issues.join(" · ");
    diagCard.append(row(ok ? "✓" : "!", "Health check", detail, ok ? "OK" : "WARN", ok ? "zn" : "warn"));
  }

  const healthBtn = el("button", "action", "Run health check");
  healthBtn.dataset.action = "diag-refresh";
  diagCard.append(healthBtn);

  const copyBtn = el("button", "action", "Copy diagnostics");
  copyBtn.dataset.action = "diag-copy";
  diagCard.append(copyBtn);

  const procs = Array.isArray(diag.procs) ? diag.procs : [];
  const total = procs.reduce((sum, p) => sum + (Number(p.rss_kb) || 0), 0);
  diagCard.append(row("▦", `Processes (${procs.length})`, `${(total / 1024).toFixed(1)} MB resident in total`));
  procs.forEach((p) => {
    const name = String(p.name || "").replace(/^\.\/bin\//, "");
    diagCard.append(row("·", name, `pid ${p.pid} · ${(Number(p.rss_kb) / 1024).toFixed(1)} MB`));
  });
  return diagCard;
}

function renderModules() {
  const pageNode = el("div", "page");
  const zygisk = data?.state?.rezygiskd || {};
  const zNames = new Set();
  Object.values(zygisk).forEach((d) => ((d && d.modules) || []).forEach((name) => zNames.add(name)));

  const zList = Array.isArray(data?.zygisk) && data.zygisk.length
    ? data.zygisk
    : [...zNames].map((id) => ({ id, name: id, version: "", disabled: 0 }));

  const zCard = card(`Zygisk modules (${zList.length})`);
  if (!zList.length) zCard.append(el("div", "empty", "No Zygisk modules loaded."));
  zList.forEach((mod) => {
    const loaded = zNames.has(mod.id);
    const meta = mod.version ? `Zygisk API · ${mod.version}` : "Zygisk API";
    const badgeText = mod.disabled === 1 ? "disabled" : (loaded ? "loaded" : "ZYG");
    const badgeCls = mod.disabled === 1 ? "" : (loaded ? "on" : "");
    const line = row("◆", mod.name || mod.id, meta, badgeText, badgeCls);
    if (SAFE_ID.test(String(mod.id || "")) && mod.id !== "rezygisk-zn") {
      const label = el("label", "switch");
      const input = el("input");
      input.type = "checkbox";
      input.checked = mod.disabled !== 1;
      input.dataset.modToggle = mod.id;
      label.append(input, el("span", "track"));
      line.append(label);
    }
    zCard.append(line);
  });
  pageNode.append(zCard);

  const znStatuses = data?.zn_status || {};
  const znCard = card(`Zygisk Next API modules (${data?.zn?.length || 0})`);
  if (!data?.zn?.length) znCard.append(el("div", "empty", "No ZN modules declared."));
  (data?.zn || []).forEach((mod) => {
    const parsed = parseRules(mod.rules);
    const st = znStatuses[mod.id];
    const parts = [];
    if (mod.version) parts.push(mod.version);
    if (st && st.detail) parts.push(st.ok === 1 ? st.detail : `Error: ${st.detail}`);
    parts.push(parsed.targets.length ? `Targets: ${parsed.targets.join(", ")}` : "No targets declared");
    let badgeText = mod.disabled === 1 ? "disabled" : (parsed.companion ? "companion" : "ZN");
    let badgeCls = mod.disabled === 1 ? "" : "zn";
    if (mod.disabled !== 1 && st) {
      if (st.ok === 0) {
        badgeText = "error";
        badgeCls = "off";
      } else if (st.ok === 1) {
        badgeCls = "on";
      }
    }
    const line = row("◇", mod.name || mod.id, parts.join(" · "), badgeText, badgeCls);
    if (SAFE_ID.test(String(mod.id || "")) && mod.id !== "rezygisk-zn") {
      const label = el("label", "switch");
      const input = el("input");
      input.type = "checkbox";
      input.checked = mod.disabled !== 1;
      input.dataset.modToggle = mod.id;
      label.append(input, el("span", "track"));
      line.append(label);
    }
    znCard.append(line);
  });
  if (zList.length || data?.zn?.length) znCard.append(el("div", "card-sub", "Module toggles take effect after a reboot."));
  pageNode.append(znCard);
  return pageNode;
}

function actionSwitchRow(title, meta, action, checked, disabled = false) {
  const line = el("div", disabled ? "row disabled" : "row");
  const body = el("div", "body");
  body.append(el("div", "title", title));
  if (meta) body.append(el("div", "meta", meta));
  line.append(body);
  const label = el("label", "switch");
  const input = el("input");
  input.type = "checkbox";
  input.checked = checked;
  input.disabled = disabled;
  input.dataset.actionToggle = action;
  label.append(input, el("span", "track"));
  line.append(label);
  return line;
}

function renderActions() {
  const pageNode = el("div", "page");

  const noData = !data;
  const znCard = card("Zygisk Next API");
  znCard.append(actionSwitchRow("ZN loader", "Native ZN module injection (reboot to apply)", "zn-toggle", !noData && data.flag !== 1, noData));
  znCard.append(actionSwitchRow("HyperOS hooks", "HyperOS spawner companion hooks (reboot to apply)", "hyos-toggle", !noData && data.skip_hyos !== 1, noData));
  pageNode.append(znCard);

  const stealthCard = card("Stealth Module");
  stealthCard.append(actionSwitchRow("LKM based stealth module", "Kernel io-accounting spoof (persistent)", "lkm-toggle", data?.lkm_enabled === 1, noData));
  const susfsOk = data?.susfs_supported === 1;
  stealthCard.append(actionSwitchRow(
    "SUSFS module hiding",
    susfsOk ? `Hide module files and maps via SUSFS ${data?.susfs || ""} (reboot to apply)`.replace(/\s+\(/, " (") : "SUSFS not supported on this device",
    "susfs-toggle",
    susfsOk && data?.susfs_enabled === 1,
    !susfsOk,
  ));
  if (data?.lkm !== 1 && data?.lkm_err) {
    stealthCard.append(el("div", "card-sub", `Last load error: ${data.lkm_err}`));
  }
  pageNode.append(stealthCard);
  pageNode.append(renderDiagnostics());
  return pageNode;
}

function renderLogs() {
  const pageNode = el("div", "page");
  const logCard = card("Logs", "Recent lines from ReZygisk, the ZN loader and LSPosed");
  const segment = el("div", "segment");
  [["all", "All"], ["zn", "ZN"], ["monitor", "Monitor"], ["daemon", "Daemon"]].forEach(([value, label]) => {
    const button = el("button", "", label);
    button.dataset.logFilter = value;
    button.setAttribute("aria-pressed", logFilter === value ? "true" : "false");
    segment.append(button);
  });
  logCard.append(segment);
  const reload = el("button", "action", "Reload logs");
  reload.dataset.action = "logs-reload";
  logCard.append(reload);
  const pre = el("pre", "logview", logLoaded ? (logText || "No matching log lines.") : "Loading...");
  logCard.append(pre);
  pageNode.append(logCard);
  return pageNode;
}

let logReq = 0;

async function loadLogs() {
  const filter = LOG_FILTERS.includes(logFilter) ? logFilter : "all";
  const token = ++logReq;
  const result = await exec(`/system/bin/sh ${LOGS} ${filter}`);
  if (token !== logReq) return; // a newer request superseded this one
  logText = result.errno === 0 ? String(result.stdout || "").trim() : `Failed to read logs (${result.errno}) ${result.stderr || ""}`;
  logLoaded = true;
}

function switchRow(title, meta, key, checked) {
  const line = el("div", "row");
  const body = el("div", "body");
  body.append(el("div", "title", title));
  body.append(el("div", "meta", meta));
  line.append(body);
  const label = el("label", "switch");
  const input = el("input");
  input.type = "checkbox";
  input.checked = checked;
  input.dataset.setting = key;
  label.append(input, el("span", "track"));
  line.append(label);
  return line;
}

function renderSettings() {
  const pageNode = el("div", "page");
  const themeCard = card("Appearance");
  const segment = el("div", "segment");
  [["material", "Material"], ["miuix", "MIUIX"]].forEach(([value, label]) => {
    const button = el("button", "", label);
    button.dataset.theme = value;
    button.setAttribute("aria-pressed", getLS(LS.ui, "material") === value ? "true" : "false");
    segment.append(button);
  });
  themeCard.append(segment);
  themeCard.append(switchRow("Dark theme", "Use dark colors for Material and MIUIX", "dark", isDarkMode()));
  themeCard.append(switchRow("Fullscreen", "Use the whole WebView", "fullscreen", getLS(LS.fullscreen, "true") !== "false"));
  pageNode.append(themeCard);

  const about = card("About");
  about.append(row("◇", "ReZygisk + ZN", data?.version || "v1.0.0 + ZN", "arm64", "zn"));
  about.append(row("ⓘ", "Description", "Standalone arm64 Zygisk implementation with a pure-Rust daemon, native Zygisk Next API v4 loader, HyperOS spawner runtime, and optional kernel stealth + SUSFS integration."));
  about.append(row("✎", "Authors", "krizky · The PerformanC Organization (ReZygisk) · VeryBaaad (ZNNext)"));
  about.append(row("⌘", "Source & Credits", "ReZygisk by PerformanC (github.com/PerformanC/ReZygisk) · ZNNext & HyperOS runtime reference by VeryBaaad · GPL-3.0-or-later."));
  pageNode.append(about);
  return pageNode;
}

function render() {
  applyTheme();
  const root = document.getElementById("app");
  root.replaceChildren();
  const bar = el("header", "topbar");
  const titleWrap = el("div");
  titleWrap.append(el("h1", "", "ReZygisk + ZN"));
  titleWrap.append(el("div", "sub", "Zygisk · Zygisk Next API · HyperOS runtime"));
  bar.append(titleWrap);
  const refresh = el("button", "icon-btn", "↻");
  refresh.dataset.action = "refresh";
  refresh.setAttribute("aria-label", "Refresh");
  bar.append(refresh);
  root.append(bar);

  const view = page === "home" ? renderHome()
    : page === "modules" ? renderModules()
    : page === "actions" ? renderActions()
    : page === "logs" ? renderLogs()
    : renderSettings();
  view.id = "view";
  root.append(view);

  const nav = el("nav", "nav");
  pages.forEach((name) => {
    const button = el("button");
    button.dataset.page = name;
    if (name === page) button.setAttribute("aria-current", "page");
    button.append(el("span", "ico", icons[name]));
    button.append(document.createTextNode(labels[name]));
    nav.append(button);
  });
  root.append(nav);
}

let dataReq = 0;
let diagReq = 0;

async function loadData() {
  const token = ++dataReq;
  const result = await exec(`/system/bin/sh ${STATUS}`);
  if (token !== dataReq) return false;
  if (result.errno !== 0 || !result.stdout) { data = null; return false; }
  try { data = JSON.parse(result.stdout); return true; } catch { data = null; return false; }
}

async function loadDiag() {
  const token = ++diagReq;
  const result = await exec(`/system/bin/sh ${DIAG}`);
  if (token !== diagReq) return;
  if (result.errno !== 0 || !result.stdout) { diag = null; return; }
  try { diag = JSON.parse(result.stdout); } catch { diag = null; }
}

function toast(message) {
  const old = document.querySelector(".toast");
  if (old) old.remove();
  const node = el("div", "toast", message);
  document.body.append(node);
  setTimeout(() => node.remove(), 2200);
}

async function copyText(text) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (_) { /* fall back to execCommand */ }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch (_) {
    return false;
  }
}

function buildDiagBundle() {
  return JSON.stringify({
    version: data?.version || null,
    android: data?.android || null,
    kernel: data?.kernel || null,
    root: data?.state?.root || null,
    lkm: data?.lkm ?? null,
    lkm_enabled: data?.lkm_enabled ?? null,
    lkm_err: data?.lkm_err || null,
    susfs: data?.susfs || null,
    susfs_enabled: data?.susfs_enabled ?? null,
    flags: { zn_disabled: data?.flag ?? null, skip_hyos: data?.skip_hyos ?? null, auto_safe_mode: data?.auto_safe_mode ?? null },
    zygisk_modules: (data?.zygisk || []).map((m) => ({ id: m.id, version: m.version, disabled: m.disabled })),
    zn_modules: (data?.zn || []).map((m) => ({ id: m.id, version: m.version, disabled: m.disabled })),
    zn_status: data?.zn_status || {},
    diag: diag || null,
  }, null, 2);
}

function reportResult(result, okMessage, failMessage) {
  if (result.errno === 0) toast(okMessage);
  else toast(`${failMessage} (${result.errno === -2 ? "timed out" : `exit ${result.errno}`})`);
}

async function runAction(action) {
  if (busy) return;
  busy = true;
  try {
    switch (action) {
      case "refresh": {
        const ok = await loadData();
        await loadDiag();
        if (!ok) toast("Status unavailable");
        render();
        break;
      }
      case "logs-reload":
        await loadLogs();
        if (page === "logs") render();
        break;
      case "zn-toggle":
        if (!data) { toast("Status unavailable"); render(); break; }
        reportResult(
          await exec(data.flag === 1
            ? `/system/bin/rm -f ${MOD}/znnext_disabled && (${MOD}/bin/zygisk-ptrace64 ctl reload >/dev/null 2>&1 || true)`
            : `/system/bin/touch ${MOD}/znnext_disabled && (${MOD}/bin/zygisk-ptrace64 ctl reload >/dev/null 2>&1 || true)`),
          "ZN loader flag changed", "Failed to change the ZN loader flag");
        await loadData();
        render();
        break;
      case "hyos-toggle":
        if (!data) { toast("Status unavailable"); render(); break; }
        reportResult(
          await exec(data.skip_hyos === 1
            ? `/system/bin/rm -f ${MOD}/skip_hyos && ([ ! -f ${MOD}/.auto_safe_mode ] || { /system/bin/grep -vx 'skip_hyos' ${MOD}/.auto_safe_mode > ${MOD}/.auto_safe_mode.tmp 2>/dev/null || true; if [ -s ${MOD}/.auto_safe_mode.tmp ]; then /system/bin/mv ${MOD}/.auto_safe_mode.tmp ${MOD}/.auto_safe_mode; else /system/bin/rm -f ${MOD}/.auto_safe_mode ${MOD}/.auto_safe_mode.tmp; fi; })`
            : `/system/bin/touch ${MOD}/skip_hyos`),
          data.skip_hyos === 1 ? "HyperOS hooks restored (reboot to apply)" : "HyperOS hooks skipped (reboot to apply)",
          "Failed to change the HyperOS hook flag");
        await loadData();
        await loadDiag();
        render();
        break;
      case "diag-refresh":
        await loadData();
        await loadDiag();
        render();
        if (!diag || !diag.health) {
          toast("Diagnostics unavailable");
        } else {
          const h = diag.health;
          const ok = h.traced === 0 && h.lingering_tracer === 0 && h.zn_companion === 1 && (h.lkm === 1 || data?.lkm_enabled !== 1);
          toast(ok ? "Health check passed" : "Health check found issues");
        }
        break;
      case "diag-copy":
        if (!diag) await loadDiag();
        toast((await copyText(buildDiagBundle())) ? "Diagnostics copied" : "Copy failed");
        break;
      case "lkm-toggle":
        if (!data) { toast("Status unavailable"); render(); break; }
        if (data.lkm_enabled === 1) {
          const r = await exec(`/system/bin/touch ${MOD}/stealth_disabled && (${MOD}/bin/zygisk-ptrace64 ctl release-kexec >/dev/null 2>&1 || true) && { for i in 1 2 3 4 5 6 7 8; do /system/bin/grep -q '^zn_spoof ' /proc/modules || break; /system/bin/rmmod zn_spoof 2>/dev/null; /system/bin/grep -q '^zn_spoof ' /proc/modules && /system/bin/sleep 0.25; done; true; } && ! /system/bin/grep -q '^zn_spoof ' /proc/modules`);
          if (r.errno === 0) toast("Stealth module disabled (persistent)");
          else toast("Disabled for next boot (module still in use)");
        } else {
          const r = await exec(`(/system/bin/grep -q '^zn_spoof ' /proc/modules || /data/adb/ksu/bin/ksud insmod ${MOD}/zn_spoof.ko) && /system/bin/rm -f ${MOD}/stealth_disabled ${MOD}/.lkm_err && ([ ! -f ${MOD}/.auto_safe_mode ] || { /system/bin/grep -vx 'stealth_disabled' ${MOD}/.auto_safe_mode > ${MOD}/.auto_safe_mode.tmp 2>/dev/null || true; if [ -s ${MOD}/.auto_safe_mode.tmp ]; then /system/bin/mv ${MOD}/.auto_safe_mode.tmp ${MOD}/.auto_safe_mode; else /system/bin/rm -f ${MOD}/.auto_safe_mode ${MOD}/.auto_safe_mode.tmp; fi; }) && (${MOD}/bin/zygisk-ptrace64 ctl acquire-kexec >/dev/null 2>&1 || true)`);
          if (r.errno !== 0 && r.stderr) {
            const err = String(r.stderr).trim().split("\n")[0];
            toast(`Failed to enable stealth module: ${err}`);
          } else {
            reportResult(r, "Stealth module enabled (persistent)", "Failed to enable the stealth module");
          }
        }
        await loadData();
        await loadDiag();
        render();
        break;
      case "susfs-toggle":
        if (!data || data.susfs_supported !== 1) { toast("SUSFS not supported"); render(); break; }
        reportResult(
          await exec(data.susfs_enabled === 1 ? `/system/bin/touch ${MOD}/susfs_disabled` : `/system/bin/rm -f ${MOD}/susfs_disabled`),
          data.susfs_enabled === 1 ? "SUSFS module hiding disabled (reboot to apply)" : "SUSFS module hiding enabled (reboot to apply)",
          "Failed to change SUSFS module hiding");
        await loadData();
        render();
        break;
    }
  } finally {
    busy = false;
  }
}

document.addEventListener("click", (event) => {
  const theme = (event.target instanceof Element ? event.target : document.body).closest("[data-theme]");
  if (theme) {
    setLS(LS.ui, theme.dataset.theme);
    render();
    return;
  }
  const filter = (event.target instanceof Element ? event.target : document.body).closest("[data-log-filter]");
  if (filter) {
    logFilter = filter.dataset.logFilter;
    logLoaded = false;
    render();
    loadLogs().then(() => { if (page === "logs") render(); });
    return;
  }
  const navButton = (event.target instanceof Element ? event.target : document.body).closest("[data-page]");
  if (navButton) {
    page = navButton.dataset.page;
    render();
    if (page === "logs" && !logLoaded) loadLogs().then(() => { if (page === "logs") render(); });
    return;
  }
  const action = event.target instanceof Element ? event.target.closest("[data-action]") : null;
  if (action) runAction(action.dataset.action);
});

document.addEventListener("change", async (event) => {
  const actionToggle = event.target instanceof Element ? event.target.closest("[data-action-toggle]") : null;
  if (actionToggle) {
    if (busy) {
      actionToggle.checked = !actionToggle.checked;
      return;
    }
    await runAction(actionToggle.dataset.actionToggle);
    return;
  }
  const modInput = event.target instanceof Element ? event.target.closest("[data-mod-toggle]") : null;
  if (modInput) {
    const id = modInput.dataset.modToggle;
    if (!SAFE_ID.test(id) || id === "rezygisk-zn" || busy) {
      modInput.checked = !modInput.checked;
      return;
    }
    busy = true;
    try {
      const dir = `/data/adb/modules/${id}`;
      const result = await exec(modInput.checked
        ? `/system/bin/rm -f ${dir}/disable && (${MOD}/bin/zygisk-ptrace64 ctl reload >/dev/null 2>&1 || true)`
        : `/system/bin/touch ${dir}/disable && (${MOD}/bin/zygisk-ptrace64 ctl reload >/dev/null 2>&1 || true)`);
      if (result.errno !== 0) toast("Failed to change the module state");
      else toast(modInput.checked ? "Module enabled (reboot to apply)" : "Module disabled (reboot to apply)");
      await loadData();
      render();
    } finally {
      busy = false;
    }
    return;
  }
  const input = event.target instanceof Element ? event.target.closest("[data-setting]") : null;
  if (!input) return;
  const key = input.dataset.setting;
  setLS(LS[key], input.checked ? "true" : "false");
  applyTheme();
});

(async () => {
  applyTheme();
  await loadData();
  render();
  // Diagnostics are slower; they must never delay the first paint.
  await loadDiag();
  if (page === "actions") render();
})();
