import {
  $,
  $$,
  api,
  clear,
  el,
  hydrateIcons,
  markConnection,
  showAuth,
  state,
  toast,
} from "./core.js";
import { activateTab, bindTabs } from "./tabs.js";
import {
  bindHistory,
  bindRunForm,
  bindUniversalSearch,
  closeSidebar,
  loadInvestigations,
  loadModules,
  loadProviders,
  toggleSidebar,
} from "./investigations.js";
import { bindDetail, openCase } from "./detail.js";
import { bindGraph } from "./graph.js";

let healthTimer = null;
let workspaceReady = false;

async function loadHealth({ initial = false, silent = false } = {}) {
  const wasConnected = state.connection === "connected";
  const wasDisconnected = state.connection === "disconnected";
  if (!initial && wasDisconnected) {
    markConnection("reconnecting");
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    const response = await fetch("/api/health", {
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!response.ok) throw new Error("unhealthy");
    const data = await response.json();
    state.version = data.version || "";
    state.remote = Boolean(data.remote);
    state.authRequired = Boolean(data.authentication_required);
    $("version-chip").textContent = `v${state.version || "—"}`;
    markConnection("connected", `Connected · ${data.remote ? "remote bind" : "loopback"}`);
    if (state.authRequired && !state.token) showAuth(true);
    if (!initial && wasDisconnected && !workspaceReady && !(state.authRequired && !state.token)) {
      workspaceReady = true;
      Promise.all([loadModules(), loadProviders(), loadInvestigations()]).catch(() => {});
    }
  } catch (_) {
    markConnection("disconnected", "Disconnected");
    if (!initial && !silent && wasConnected) {
      toast("Backend connection lost. Retrying automatically.", "warn", 3800);
    }
  }
  renderSettingsConnection();
}

function renderSettingsConnection() {
  const container = $("settings-connection");
  if (!container) return;
  clear(container);
  const rows = [
    ["Status", state.connection],
    ["Version", state.version || "—"],
    ["Binding", state.remote ? "Remote bind" : "Loopback"],
    ["Authentication", state.authRequired ? "Bearer token required" : "Not required"],
    ["Storage", "Local SQLite on the server"],
  ];
  for (const [label, value] of rows) {
    container.appendChild(
      el("div", { class: "kv-row" }, [el("span", { text: label }), el("strong", { text: value })]),
    );
  }
}

async function refreshAll() {
  const button = $("refresh-button");
  button.disabled = true;
  try {
    await loadHealth({ silent: true });
    if (state.connection === "disconnected") {
      toast("Backend unreachable. Start 'umbra web' and retry.", "error", 5200);
      return;
    }
    await Promise.all([loadModules(), loadProviders(), loadInvestigations()]);
    workspaceReady = true;
    if (state.current) await openCase(state.current);
    if (state.connection === "connected") {
      toast("Workspace refreshed.", "ok", 2400);
    }
  } catch (error) {
    toast(error.message, "error");
  } finally {
    button.disabled = false;
  }
}

function saveToken(value) {
  const token = String(value || "").trim();
  if (!token) {
    toast("Enter a bearer token first.", "warn");
    return false;
  }
  state.token = token;
  sessionStorage.setItem("umbrasint.token", token);
  showAuth(false);
  toast("Token stored for this browser session.", "ok");
  loadHealth();
  loadModules();
  loadProviders();
  loadInvestigations();
  return true;
}

function clearToken() {
  state.token = "";
  sessionStorage.removeItem("umbrasint.token");
  toast("Session token cleared.", "ok");
  showAuth(state.authRequired);
  loadHealth();
}

function bindHeader() {
  $("refresh-button").addEventListener("click", refreshAll);
  $("menu-toggle").addEventListener("click", toggleSidebar);
  $("sidebar-scrim").addEventListener("click", closeSidebar);
  $("settings-button").addEventListener("click", () => {
    renderSettingsConnection();
    $("settings-token").value = "";
    const dialog = $("settings-dialog");
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
  });
  $("token-save").addEventListener("click", () => {
    if (saveToken($("token-input").value)) $("token-input").value = "";
  });
  $("settings-token-save").addEventListener("click", () => {
    if (saveToken($("settings-token").value)) {
      $("settings-token").value = "";
      $("settings-dialog").close();
    }
  });
  $("settings-token-clear").addEventListener("click", clearToken);
  for (const button of $$("[data-close-dialog]")) {
    button.addEventListener("click", () => button.closest("dialog")?.close());
  }
  for (const dialog of $$("dialog")) {
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  }
  window.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      closeSidebar();
      const sidebar = $("sidebar");
      if (sidebar?.classList.contains("open")) sidebar.classList.remove("open");
    }
  });
  window.addEventListener("resize", () => {
    if (window.innerWidth > 1040) closeSidebar();
  });
}

function startHeartbeat() {
  if (healthTimer) clearInterval(healthTimer);
  healthTimer = setInterval(() => loadHealth(), 20_000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) loadHealth();
  });
}

async function boot() {
  hydrateIcons();
  bindHeader();
  bindTabs();
  bindUniversalSearch();
  bindRunForm();
  bindHistory();
  bindDetail();
  bindGraph();
  activateTab("overview");
  await loadHealth({ initial: true });
  if (state.connection === "disconnected") {
    toast("Backend unreachable. Start 'umbra web' and use refresh to reconnect.", "error", 6000);
    startHeartbeat();
    return;
  }
  if (state.authRequired && !state.token) {
    showAuth(true);
    startHeartbeat();
    return;
  }
  await Promise.all([loadModules(), loadProviders(), loadInvestigations()]);
  workspaceReady = true;
  startHeartbeat();
}

boot().catch((error) => {
  toast(error.message || "The console failed to initialize.", "error", 8000);
  markConnection("disconnected", "Disconnected");
});
