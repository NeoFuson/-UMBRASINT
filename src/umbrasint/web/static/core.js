const ICONS = {
  refresh: '<path d="M20 11a8.1 8.1 0 0 0-14.9-4M4 4v4h4"/><path d="M4 13a8.1 8.1 0 0 0 14.9 4M20 20v-4h-4"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06A1.7 1.7 0 0 0 15 19.4a1.7 1.7 0 0 0-1 1.55V21a2 2 0 1 1-4 0v-.09A1.7 1.7 0 0 0 9 19.4a1.7 1.7 0 0 0-1.87.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-1.55-1H3a2 2 0 1 1 0-4h.09A1.7 1.7 0 0 0 4.6 9a1.7 1.7 0 0 0-.34-1.87l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.55V3a2 2 0 1 1 4 0v.09A1.7 1.7 0 0 0 15 4.6a1.7 1.7 0 0 0 1.87-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.7 1.7 0 0 0 19.4 9c.12.4.44.73.85.91H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51 1.09Z"/>',
  play: '<path d="m8 5 11 7-11 7Z"/>',
  layers: '<path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5"/><path d="m3 17 9 5 9-5"/>',
  graph: '<circle cx="5" cy="6" r="2.4"/><circle cx="19" cy="6" r="2.4"/><circle cx="12" cy="18" r="2.4"/><path d="m7 7.2 3.2 8.6M17 7.2l-3.2 8.6M7.4 6h9.2"/>',
  shield: '<path d="M12 3 4.5 6v5.4c0 4.6 3.2 8.1 7.5 9.6 4.3-1.5 7.5-5 7.5-9.6V6L12 3Z"/><path d="m9 12 2 2 4-4"/>',
  nodes: '<circle cx="6" cy="7" r="2.2"/><circle cx="18" cy="7" r="2.2"/><circle cx="12" cy="18" r="2.2"/><path d="m8 7 8 0M7 9l4 7M17 9l-4 7"/>',
  file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6M8 13h8M8 17h5"/>',
  braces: '<path d="M8 3H6a2 2 0 0 0-2 2v4a2 2 0 0 1-2 2 2 2 0 0 1 2 2v4a2 2 0 0 0 2 2h2M16 3h2a2 2 0 0 1 2 2v4a2 2 0 0 0 2 2 2 2 0 0 0-2 2v4a2 2 0 0 1-2 2h-2"/>',
  table: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M9 10v10"/>',
  pulse: '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
  route: '<circle cx="6" cy="19" r="2.5"/><circle cx="18" cy="5" r="2.5"/><path d="M8.5 19H15a3.5 3.5 0 0 0 0-7H9a3.5 3.5 0 0 1 0-7h6.5"/>',
  fit: '<path d="M8 3H5a2 2 0 0 0-2 2v3M16 3h3a2 2 0 0 1 2 2v3M8 21H5a2 2 0 0 1-2-2v-3M16 21h3a2 2 0 0 0 2-2v-3"/>',
  target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
  check: '<path d="m4 12 5 5L20 6"/>',
  alert: '<path d="M10.3 3.7 2.5 17.4A2 2 0 0 0 4.2 20h15.6a2 2 0 0 0 1.7-2.6L13.7 3.7a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  external: '<path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.5.5l2-2a5 5 0 0 0-7-7l-1.2 1.2"/><path d="M14 11a5 5 0 0 0-7.5-.5l-2 2a5 5 0 0 0 7 7l1.2-1.2"/>',
  server: '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.01M7 17h.01"/>',
  database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',
  activity: '<path d="M3 12h4l2-7 4 14 2-7h6"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/>',
  at: '<circle cx="12" cy="12" r="4"/><path d="M16 12v1.5a2.5 2.5 0 0 0 5 0V12a9 9 0 1 0-3.5 7.1"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
  bug: '<path d="M8 6a4 4 0 0 1 8 0v1H8V6Z"/><path d="M6 9h12v5a6 6 0 0 1-12 0V9Z"/><path d="M3 13h3M18 13h3M4 7l3 2M20 7l-3 2M4 19l3-2M20 19l-3-2"/>',
  building: '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 7h.01M15 7h.01M9 11h.01M15 11h.01M9 15h.01M15 15h.01M9 21v-3h6v3"/>',
  tag: '<path d="M20.6 13.4 12 22l-9-9V4h9l8.6 8.6a1.4 1.4 0 0 1 0 1.8Z"/><circle cx="7.5" cy="7.5" r="1.2"/>',
  hash: '<path d="M5 9h14M4 15h14M10 3 8 21M16 3l-2 18"/>',
  phone: '<path d="M6.5 3h3l1.6 4-2 1.4a13 13 0 0 0 5.5 5.5l1.4-2 4 1.6v3a2 2 0 0 1-2.2 2A16.5 16.5 0 0 1 3 5.2 2 2 0 0 1 5 3Z"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m11 12 9-9M15 8l3 3M18 5l2 2"/>',
  inbox: '<path d="M4 4h16v16H4Z"/><path d="M4 14h5l2 3h2l2-3h5"/>',
  arrowRight: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  chevronDown: '<path d="m6 9 6 6 6-6"/>',
};

export const state = {
  token: sessionStorage.getItem("umbrasint.token") || "",
  connection: "connecting",
  version: "",
  remote: false,
  authRequired: false,
  modules: [],
  module: "",
  providers: [],
  investigations: [],
  current: null,
  detail: null,
  summary: null,
  counts: { evidence: 0, entities: 0, relationships: 0, provider_runs: 0 },
  evidence: {
    offset: 0,
    limit: 50,
    query: "",
    entityType: "",
    provider: "",
    sort: "oldest",
    total: 0,
    items: [],
    loading: false,
  },
  entities: { items: [], query: "", type: "", sort: "type" },
  graph: null,
  graphLoaded: false,
  rawGraph: null,
  graphFilters: { hidden: new Set(), relationship: "", pathMode: false, pathStart: null },
  activeTab: "overview",
  run: { running: false, startedAt: null, timer: null },
};

export const $ = (id) => document.getElementById(id);
export const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = String(value);
    else if (key === "dataset") Object.assign(node.dataset, value);
    else node.setAttribute(key, String(value));
  }
  for (const child of [].concat(children)) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

export function icon(name, className = "") {
  const span = el("span", { class: `icon ${className}`.trim(), "aria-hidden": "true" });
  span.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ICONS.info}</svg>`;
  return span;
}

export function hydrateIcons(root = document) {
  for (const node of $$("[data-icon]", root)) {
    const name = node.dataset.icon;
    if (!name || node.dataset.hydrated === "true") continue;
    node.appendChild(icon(name));
    node.dataset.hydrated = "true";
  }
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function debounce(fn, wait = 180) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), wait);
  };
}

export function shortId(value) {
  return value ? String(value).slice(0, 8) : "—";
}

export function formatDate(value, { seconds = false } = {}) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    ...(seconds ? { second: "2-digit" } : {}),
  });
}

export function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function formatDuration(start, end) {
  if (!start) return "—";
  const from = new Date(start).getTime();
  const to = end ? new Date(end).getTime() : Date.now();
  if (Number.isNaN(from) || Number.isNaN(to) || to < from) return "—";
  const ms = to - from;
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(ms < 10_000 ? 1 : 0)} s`;
  const minutes = Math.floor(ms / 60_000);
  const seconds = Math.round((ms % 60_000) / 1000);
  return `${minutes}m ${seconds}s`;
}

export function statusMeta(status) {
  const value = String(status || "unknown");
  const labels = {
    completed: "Completed",
    partial: "Partial",
    partial_timeout: "Partial timeout",
    timed_out: "Timed out",
    running: "Running",
    failed: "Failed",
    cancelled: "Cancelled",
    pending: "Pending",
    rate_limited: "Rate limited",
    skipped: "Skipped",
  };
  return { value, label: labels[value] || value, className: value.replace(/[^a-z_]/g, "") };
}

export function statusBadge(status) {
  const meta = statusMeta(status);
  return el("span", { class: `badge ${meta.className}`, text: meta.label });
}

export function statusDot(status) {
  return el("span", { class: `status-dot ${statusMeta(status).className}`, "aria-hidden": "true" });
}

export function confidenceClass(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "";
  if (number >= 0.8) return "high";
  if (number >= 0.55) return "mid";
  return "low";
}

let toastCounter = 0;
export function toast(message, kind = "info", timeout = 4200) {
  const stack = $("toast-stack");
  if (!stack) return;
  const id = `toast-${++toastCounter}`;
  const iconName = kind === "ok" ? "check" : kind === "error" ? "alert" : kind === "warn" ? "alert" : "info";
  const node = el("div", { class: `toast ${kind}`, id, role: kind === "error" ? "alert" : "status" }, [
    icon(iconName),
    el("span", { text: String(message) }),
  ]);
  stack.appendChild(node);
  setTimeout(() => {
    node.classList.add("leaving");
    setTimeout(() => node.remove(), 220);
  }, timeout);
}

export function setBusy(button, busy, label = "Working…") {
  if (!button) return;
  if (busy) {
    if (!button.dataset.originalHtml) button.dataset.originalHtml = button.innerHTML;
    button.disabled = true;
    clear(button);
    button.appendChild(el("span", { class: "spinner", "aria-hidden": "true" }));
    button.appendChild(el("span", { text: label }));
  } else {
    button.disabled = false;
    if (button.dataset.originalHtml) {
      button.innerHTML = button.dataset.originalHtml;
      delete button.dataset.originalHtml;
    }
  }
}

export function markConnection(next, detail = "") {
  state.connection = next;
  const pill = $("connection-pill");
  const text = $("connection-text");
  if (!pill || !text) return;
  pill.dataset.state = next;
  const labels = { connected: "Connected", disconnected: "Disconnected", reconnecting: "Reconnecting" };
  text.textContent = detail || labels[next] || next;
  pill.title = detail || labels[next] || next;
}

export async function api(path, options = {}) {
  const { timeout = 30_000, ...rest } = options;
  const headers = Object.assign({ Accept: "application/json" }, rest.headers || {});
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (rest.body !== undefined) headers["Content-Type"] = "application/json";
  const controller = new AbortController();
  const timer = timeout ? setTimeout(() => controller.abort(), timeout) : null;
  try {
    const response = await fetch(path, Object.assign({}, rest, { headers, signal: controller.signal }));
    if (response.status === 401) {
      showAuth(true);
      throw new Error("Authentication required. Paste the server token.");
    }
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const payload = await response.json();
        if (payload && payload.error) detail = payload.error;
        if (payload && payload.hint) detail += ` — ${payload.hint}`;
      } catch (_) {
        /* Non-JSON error body is not displayed. */
      }
      throw new Error(detail);
    }
    showAuth(false);
    return await response.json();
  } catch (error) {
    if (error && error.name === "AbortError") throw new Error("The request timed out.");
    if (error instanceof TypeError) throw new Error("Cannot reach the backend. Check that 'umbra web' is still running.");
    throw error;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function showAuth(visible) {
  const bar = $("authbar");
  if (bar) bar.hidden = !visible;
  if (visible && state.authRequired) {
    markConnection("connected", "Token required");
  }
}

export function openRecordDialog({ eyebrow = "Record", title = "Detail", body }) {
  const dialog = $("record-dialog");
  if (!dialog) return;
  $("record-dialog-eyebrow").textContent = eyebrow;
  $("record-dialog-title").textContent = title;
  const container = $("record-dialog-body");
  clear(container);
  if (body) container.appendChild(body);
  if (typeof dialog.showModal === "function") dialog.showModal();
  else dialog.setAttribute("open", "");
}

export function closeDialogs() {
  for (const dialog of $$("dialog[open]")) dialog.close();
}

export async function copyText(value, label = "Copied to clipboard.") {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  try {
    await navigator.clipboard.writeText(text);
    toast(label, "ok", 2200);
  } catch (_) {
    const area = el("textarea", { class: "sr-only" });
    area.value = text;
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      toast(label, "ok", 2200);
    } catch (error) {
      toast("Copy failed. Select the value manually.", "error");
    } finally {
      area.remove();
    }
  }
}

export function sourceLink(url, text = "Open source") {
  if (!url) return null;
  let safe = null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") safe = parsed.href;
  } catch (_) {
    safe = null;
  }
  if (!safe) return null;
  return el("a", { href: safe, target: "_blank", rel: "noopener noreferrer", class: "source-link" }, [
    text,
    icon("external"),
  ]);
}

export function skeletonRows(count = 3, colspan = 6) {
  return Array.from({ length: count }, () =>
    el("tr", {}, [el("td", { colspan: String(colspan) }, [el("div", { class: "skeleton skeleton-row" })])]),
  );
}

export function emptyRow(colspan, title, detail) {
  return el("tr", {}, [
    el("td", { colspan: String(colspan) }, [
      el("div", { class: "table-empty" }, [
        el("strong", { text: title }),
        el("span", { text: detail }),
      ]),
    ]),
  ]);
}
