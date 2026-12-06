import {
  $,
  api,
  clear,
  debounce,
  el,
  formatDate,
  icon,
  setBusy,
  shortId,
  state,
  statusDot,
  statusMeta,
  toast,
} from "./core.js";

export const MODULE_INFO = {
  domain: {
    label: "Domain",
    icon: "globe",
    targetType: "domain",
    hint: "example.com",
    examples: ["example.com", "openai.com"],
    help: "DNS, registration, certificates, and public web surface.",
  },
  dns: {
    label: "DNS",
    icon: "server",
    targetType: "domain",
    hint: "example.com",
    examples: ["example.com", "cloudflare.com"],
    help: "Records, SPF, DMARC, and DNSSEC observations.",
  },
  certificate: {
    label: "Certificate",
    icon: "shield",
    targetType: "domain",
    hint: "example.com",
    examples: ["example.com", "cloudflare.com"],
    help: "Certificate Transparency identities and the live TLS leaf.",
  },
  subdomain: {
    label: "Subdomains",
    icon: "nodes",
    targetType: "domain",
    hint: "example.com",
    examples: ["example.com", "debian.org"],
    help: "Bounded public subdomain candidates confirmed by live DNS.",
  },
  ip: {
    label: "IP address",
    icon: "target",
    targetType: "ip",
    hint: "1.1.1.1",
    examples: ["1.1.1.1", "8.8.8.8"],
    help: "Network ownership, reverse DNS, geolocation, and exposure.",
  },
  asn: {
    label: "ASN",
    icon: "route",
    targetType: "asn",
    hint: "AS15169",
    examples: ["AS15169", "AS13335"],
    help: "Operator identity, announced prefixes, and interconnection data.",
  },
  cve: {
    label: "CVE",
    icon: "bug",
    targetType: "cve",
    hint: "CVE-2024-3094",
    examples: ["CVE-2024-3094", "CVE-2021-44228"],
    help: "Vulnerability metadata, CVSS, EPSS, and ecosystem advisories.",
  },
  username: {
    label: "Username",
    icon: "user",
    targetType: "username",
    hint: "octocat",
    examples: ["octocat", "torvalds"],
    help: "Public profile presence. No login attempts or identity claims.",
  },
  email: {
    label: "Email",
    icon: "at",
    targetType: "email",
    hint: "user@example.com",
    examples: ["user@example.com"],
    help: "Syntax, domain DNS, and public exposure observations.",
  },
  url: {
    label: "URL",
    icon: "link",
    targetType: "url",
    hint: "https://example.com/",
    examples: ["https://example.com/", "https://www.iana.org/"],
    help: "Redirects, headers, archives, and reputation lookups.",
  },
  phone: {
    label: "Phone",
    icon: "phone",
    targetType: "phone",
    hint: "+14155550100",
    examples: ["+14155550100", "+442071838750"],
    help: "Offline E.164 parsing and libphonenumber metadata. No calls or HLR probes.",
  },
  hash: {
    label: "Hash",
    icon: "hash",
    targetType: "hash",
    hint: "64-character SHA-256 digest",
    examples: [
      "44d88612fea8a8f36de82e1278abb02f",
      "d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f89",
    ],
    help: "Public malware sample metadata for MD5, SHA-1, SHA-256, or SHA-512.",
  },
  organization: {
    label: "Organization",
    icon: "building",
    targetType: "organization",
    hint: "Example Org",
    examples: ["GitLab", "Cloudflare"],
    help: "Public registration, repository, and network data.",
  },
  web: {
    label: "Website",
    icon: "terminal",
    targetType: "url",
    hint: "https://example.com/",
    examples: ["https://example.com/", "https://www.debian.org/"],
    help: "HTTP headers, TLS, robots.txt, and security.txt.",
  },
};

export function moduleInfo(name) {
  return (
    MODULE_INFO[name] || {
      label: name,
      icon: "layers",
      targetType: name,
      hint: "target",
      examples: ["target"],
      help: "Collect public evidence for this target type.",
    }
  );
}

function validateTarget(module, value) {
  const text = String(value || "").trim();
  if (!text) return "Enter a target.";
  if (text.length > 2048) return "Target is too long.";
  switch (module) {
    case "domain":
    case "dns":
    case "certificate":
    case "subdomain":
      if (text.length > 253 || !/^(?=.{1,253}$)(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}\.?$/i.test(text)) {
        return "Enter a valid domain such as example.com.";
      }
      return null;
    case "ip":
      if (!isIp(text)) return "Enter a valid IPv4 or IPv6 address.";
      return null;
    case "asn":
      if (!/^(?:AS)?\d{1,10}$/i.test(text)) return "Enter an ASN such as AS15169.";
      return null;
    case "cve":
      if (!/^CVE-\d{4}-\d{4,}$/i.test(text)) return "Enter a CVE such as CVE-2024-3094.";
      return null;
    case "email":
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(text)) return "Enter a valid email address.";
      return null;
    case "url":
    case "web":
      try {
        const parsed = new URL(text);
        if (!["http:", "https:"].includes(parsed.protocol)) return "Use an http or https URL.";
      } catch (_) {
        return "Enter a valid URL including the scheme.";
      }
      return null;
    case "username":
      if (/\s/.test(text)) return "A username cannot contain spaces.";
      return null;
    case "phone":
      if (!/^\+[0-9][0-9 ().-]{6,}$/.test(text)) {
        return "Use international E.164 format beginning with +, such as +14155550100.";
      }
      return null;
    case "hash":
      if (!/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i.test(text)) {
        return "Enter an MD5, SHA-1, SHA-256, or SHA-512 hexadecimal digest.";
      }
      return null;
    case "organization":
      if (text.length < 2) return "Enter an organization name.";
      return null;
    default:
      return null;
  }
}

function isIp(value) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) {
    return value.split(".").every((part) => Number(part) >= 0 && Number(part) <= 255);
  }
  return value.includes(":") && /^[0-9a-f:.%]+$/i.test(value) && value.split(":").length >= 3;
}

export function selectModule(name) {
  state.module = name;
  $("run-module").value = name;
  for (const button of document.querySelectorAll(".module")) {
    const active = button.dataset.module === name;
    button.classList.toggle("active", active);
    button.setAttribute("aria-checked", active ? "true" : "false");
    button.tabIndex = active ? 0 : -1;
  }
  const info = moduleInfo(name);
  const input = $("run-target");
  input.placeholder = info.hint;
  $("target-prefix").textContent = info.targetType === "url" ? "↗" : "›";
  $("target-hint").textContent = info.help;
  $("target-error").hidden = true;
  renderProviderPicker();
  if (!input.value.trim()) input.placeholder = info.hint;
}

export async function loadModules() {
  const grid = $("run-modules");
  try {
    const data = await api("/api/modules");
    state.modules = data.modules || [];
    clear(grid);
    if (!state.modules.length) {
      grid.appendChild(el("div", { class: "notice warn", text: "No investigation modules are available." }));
      return;
    }
    for (const name of state.modules) {
      const info = moduleInfo(name);
      const button = el(
        "button",
        {
          type: "button",
          class: "module",
          role: "radio",
          "aria-checked": "false",
          dataset: { module: name },
          title: info.help,
        },
        [
          el("span", { class: "module-icon" }, [icon(info.icon)]),
          el("span", { class: "module-copy" }, [
            el("span", { class: "module-name", text: info.label }),
            el("span", { class: "module-help", text: info.help }),
          ]),
        ],
      );
      button.addEventListener("click", () => selectModule(name));
      button.addEventListener("keydown", (event) => {
        if (event.key === "ArrowDown" || event.key === "ArrowRight") {
          event.preventDefault();
          focusModule(name, 1);
        } else if (event.key === "ArrowUp" || event.key === "ArrowLeft") {
          event.preventDefault();
          focusModule(name, -1);
        }
      });
      grid.appendChild(button);
    }
    selectModule(state.modules.includes("domain") ? "domain" : state.modules[0]);
  } catch (error) {
    clear(grid);
    grid.appendChild(el("div", { class: "notice error", text: error.message }));
    toast(error.message, "error");
  }
}

function focusModule(current, direction) {
  const names = state.modules;
  const index = names.indexOf(current);
  if (index < 0) return;
  const next = names[(index + direction + names.length) % names.length];
  selectModule(next);
  const button = document.querySelector(`.module[data-module="${CSS.escape(next)}"]`);
  if (button) button.focus();
}

export async function loadProviders() {
  const container = $("run-providers");
  try {
    const data = await api("/api/providers");
    state.providers = data.providers || [];
    renderProviderPicker();
  } catch (error) {
    clear(container);
    container.appendChild(el("span", { class: "field-note", text: error.message }));
  }
}

function renderProviderPicker() {
  const container = $("run-providers");
  if (!container) return;
  clear(container);
  const targetType = moduleInfo(state.module).targetType;
  const available = state.providers.filter((item) => (item.supported_targets || []).includes(targetType));
  if (!available.length) {
    container.appendChild(el("span", { class: "field-note", text: "No providers support this target type." }));
    return;
  }
  for (const provider of available) {
    const input = el("input", {
      type: "checkbox",
      value: provider.name,
      id: `provider-${provider.name}`,
    });
    const label = el("label", { class: "provider-chip", for: `provider-${provider.name}`, title: provider.description || provider.name }, [
      input,
      el("span", { text: provider.name }),
    ]);
    container.appendChild(label);
  }
}

export function selectedProviders() {
  return Array.from(document.querySelectorAll("#run-providers input:checked")).map((input) => input.value);
}

export async function loadInvestigations() {
  const list = $("investigation-list");
  try {
    const data = await api("/api/investigations?limit=200");
    state.investigations = data.items || [];
    renderHistory();
  } catch (error) {
    clear(list);
    list.appendChild(el("div", { class: "notice error", text: error.message }));
  }
}

function filteredInvestigations() {
  const query = $("history-search").value.trim().toLowerCase();
  const status = $("history-status").value;
  const sort = $("history-sort").value;
  let items = state.investigations.filter((item) => {
    if (status && item.status !== status) return false;
    if (!query) return true;
    return [item.target_type, item.target_value, item.name, item.id, item.profile, item.status]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(query));
  });
  items = items.slice();
  if (sort === "oldest") {
    items.sort((a, b) => new Date(a.created_at) - new Date(b.created_at));
  } else if (sort === "target") {
    items.sort((a, b) => String(a.target_value).localeCompare(String(b.target_value)));
  } else {
    items.sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
  }
  return items;
}

export function renderHistory() {
  const list = $("investigation-list");
  if (!list) return;
  const items = filteredInvestigations();
  clear(list);
  if (!items.length) {
    list.appendChild(
      el("div", { class: "history-empty" }, [
        el("div", { text: state.investigations.length ? "No investigations match the current filters." : "No investigations stored yet." }),
        el("div", { class: "small", text: state.investigations.length ? "Clear the search or status filter." : "Run a module to create the first case." }),
      ]),
    );
    return;
  }
  for (const item of items) {
    const meta = statusMeta(item.status);
    const row = el(
      "div",
      {
        class: `inv${state.current === item.id ? " active" : ""}`,
        role: "button",
        tabindex: "0",
        dataset: { id: item.id },
        "aria-current": state.current === item.id ? "true" : "false",
      },
      [
        statusDot(item.status),
        el("div", { class: "inv-main" }, [
          el("div", { class: "inv-target", text: `${item.target_type}:${item.target_value}`, title: `${item.target_type}:${item.target_value}` }),
          el("div", { class: "inv-meta" }, [
            el("span", { text: meta.label }),
            el("span", { class: "sep", text: "·" }),
            el("span", { class: "mono", text: shortId(item.id) }),
            el("span", { class: "sep", text: "·" }),
            el("span", { text: formatDate(item.created_at) }),
            item.profile ? el("span", { class: "inv-profile", text: item.profile }) : null,
          ]),
        ]),
      ],
    );
    row.addEventListener("click", () => openInvestigation(item.id));
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openInvestigation(item.id);
      }
    });
    list.appendChild(row);
  }
}

async function openInvestigation(id) {
  const { openCase } = await import("./detail.js");
  await openCase(id);
  if (window.innerWidth <= 1040) closeSidebar();
}

function startElapsed() {
  const started = Date.now();
  state.run.startedAt = started;
  const tick = () => {
    if (!state.run.running) return;
    const seconds = Math.floor((Date.now() - started) / 1000);
    const node = $("run-elapsed");
    if (node) node.textContent = seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
    state.run.timer = setTimeout(tick, 1000);
  };
  tick();
}

function stopElapsed() {
  state.run.running = false;
  if (state.run.timer) clearTimeout(state.run.timer);
  state.run.timer = null;
  $("run-progress").hidden = true;
}

function updateRunProgress(job) {
  const total = Number(job.providers_planned) || 0;
  const done = Number(job.providers_completed) || 0;
  const meter = $("run-meter");
  const track = $("run-track");
  if (total > 0) {
    meter.hidden = false;
    meter.max = total;
    meter.value = Math.min(done, total);
    meter.textContent = `${done} of ${total} providers completed`;
    if (track) track.hidden = true;
  } else {
    meter.hidden = true;
    if (track) track.hidden = false;
  }
  let text;
  if (total > 0) {
    text = `${done} of ${total} providers completed`;
    if (job.current_provider) text += ` · ${job.current_provider} running`;
    else if (done < total) text += " · waiting for provider results";
  } else {
    text = `Collecting ${moduleInfo(job.module).label.toLowerCase()} evidence…`;
  }
  $("run-progress-text").textContent = text;
}

async function waitForRun(runId) {
  while (state.run.running) {
    const job = await api(`/api/runs/${encodeURIComponent(runId)}`, { timeout: 15_000 });
    updateRunProgress(job);
    if (job.status !== "running") return job;
    await new Promise((resolve) => setTimeout(resolve, 650));
  }
  throw new Error("Run cancelled in this browser.");
}

export async function runInvestigation(event) {
  event.preventDefault();
  if (state.run.running) return;
  const button = $("run-submit");
  const notice = $("run-notice");
  const errorNode = $("target-error");
  notice.hidden = true;
  errorNode.hidden = true;
  const module = $("run-module").value;
  const target = $("run-target").value.trim();
  if (!module) {
    toast("Choose an investigation module.", "error");
    return;
  }
  const validation = validateTarget(module, target);
  if (validation) {
    errorNode.textContent = validation;
    errorNode.hidden = false;
    $("run-target").focus();
    return;
  }
  const providers = selectedProviders();
  const body = {
    module,
    target,
    profile: $("run-profile").value || null,
    name: $("run-name").value.trim() || null,
    local_only: $("run-local").checked,
    consent_external: $("run-consent").checked,
    providers: providers.length ? providers : null,
    options: {},
  };
  state.run.running = true;
  button.dataset.running = "true";
  setBusy(button, true, "Running investigation…");
  $("run-progress").hidden = false;
  $("run-progress-text").textContent = `Collecting ${moduleInfo(module).label.toLowerCase()} evidence…`;
  $("run-meter").hidden = true;
  $("run-track").hidden = false;
  startElapsed();
  try {
    const job = await api("/api/runs", {
      method: "POST",
      body: JSON.stringify(body),
      timeout: 30_000,
    });
    sessionStorage.setItem("umbrasint.run", job.id);
    const finished = await waitForRun(job.id);
    if (
      finished.status === "failed" ||
      finished.status === "cancelled" ||
      finished.status === "timed_out"
    ) {
      throw new Error(finished.error || "Investigation did not complete.");
    }
    if (!finished.investigation_id) {
      throw new Error("The run finished without an investigation identifier.");
    }
    toast(
      `Case ${shortId(finished.investigation_id)} ${statusMeta(finished.status).label.toLowerCase()}.`,
      "ok",
    );
    await loadInvestigations();
    const { openCase } = await import("./detail.js");
    await openCase(finished.investigation_id);
    if (window.innerWidth <= 1040) closeSidebar();
  } catch (error) {
    notice.hidden = false;
    notice.className = "notice error";
    clear(notice);
    notice.appendChild(el("strong", { text: "Investigation failed. " }));
    notice.appendChild(document.createTextNode(error.message));
    toast(error.message, "error", 6000);
    if (error.message.includes("Cannot reach")) markOffline();
    await loadInvestigations();
  } finally {
    sessionStorage.removeItem("umbrasint.run");
    stopElapsed();
    button.dataset.running = "false";
    setBusy(button, false);
  }
}

function markOffline() {
  const pill = $("connection-pill");
  if (!pill) return;
  state.connection = "disconnected";
  pill.dataset.state = "disconnected";
  $("connection-text").textContent = "Disconnected";
}

export function bindHistory() {
  const apply = debounce(renderHistory, 120);
  $("history-search").addEventListener("input", apply);
  $("history-status").addEventListener("change", renderHistory);
  $("history-sort").addEventListener("change", renderHistory);
  $("reload-list").addEventListener("click", async () => {
    const button = $("reload-list");
    setBusy(button, true, "");
    try {
      await loadInvestigations();
      toast("Investigation history refreshed.", "ok", 2200);
    } finally {
      setBusy(button, false);
    }
  });
}

export function bindUniversalSearch() {
  const form = $("universal-form");
  if (!form) return;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = $("universal-input");
    const value = input.value.trim();
    const result = $("universal-result");
    if (!value) {
      input.focus();
      return;
    }
    const button = form.querySelector("button[type=submit]");
    setBusy(button, true, "Detecting…");
    try {
      const detection = await api(`/api/detect?value=${encodeURIComponent(value)}`);
      selectModule(detection.module);
      $("run-target").value = detection.value;
      $("target-error").hidden = true;
      const alternative = detection.alternatives?.length
        ? ` Also matches ${detection.alternatives.join(" or ")}; switch modules if that is the intended target.`
        : "";
      result.textContent = `${detection.label} detected → ${moduleInfo(detection.module).label}. Review the target and run the investigation.${alternative}`;
      if (window.innerWidth <= 1040) {
        const sidebar = $("sidebar");
        if (sidebar && !sidebar.classList.contains("open")) toggleSidebar();
      }
      $("run-target").focus();
      toast(`${detection.label} detected.`, "ok", 2400);
    } catch (error) {
      result.textContent = error.message;
      toast(error.message, "error");
    } finally {
      setBusy(button, false);
    }
  });
}

export function bindRunForm() {
  $("run-form").addEventListener("submit", runInvestigation);
  $("target-example").addEventListener("click", () => {
    const info = moduleInfo(state.module);
    const current = $("run-target").value.trim();
    const next = info.examples.find((example) => example !== current) || info.examples[0];
    $("run-target").value = next;
    $("target-error").hidden = true;
    $("run-target").focus();
  });
  $("run-target").addEventListener("input", () => {
    $("target-error").hidden = true;
  });
  $("run-target").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      $("run-form").requestSubmit();
    }
  });
  $("run-local").addEventListener("change", () => {
    const local = $("run-local").checked;
    if (local) $("run-consent").checked = false;
    $("run-consent").disabled = local;
  });
}

export function closeSidebar() {
  const sidebar = $("sidebar");
  const scrim = $("sidebar-scrim");
  const toggle = $("menu-toggle");
  if (!sidebar) return;
  sidebar.classList.remove("open");
  if (scrim) scrim.hidden = true;
  if (toggle) toggle.setAttribute("aria-expanded", "false");
  document.body.classList.remove("drawer-open");
}

export function toggleSidebar() {
  const sidebar = $("sidebar");
  const scrim = $("sidebar-scrim");
  const toggle = $("menu-toggle");
  if (!sidebar) return;
  const open = !sidebar.classList.contains("open");
  sidebar.classList.toggle("open", open);
  if (scrim) scrim.hidden = !open;
  if (toggle) toggle.setAttribute("aria-expanded", open ? "true" : "false");
  document.body.classList.toggle("drawer-open", open);
  if (open) {
    const first = sidebar.querySelector("button, input, select");
    if (first) first.focus();
  }
}
