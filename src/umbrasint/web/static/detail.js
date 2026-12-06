import {
  $,
  api,
  clear,
  confidenceClass,
  copyText,
  debounce,
  el,
  emptyRow,
  formatDate,
  formatDuration,
  formatTime,
  icon,
  openRecordDialog,
  setBusy,
  shortId,
  skeletonRows,
  sourceLink,
  state,
  statusBadge,
  statusMeta,
  toast,
} from "./core.js";
import { loadInvestigations, selectModule } from "./investigations.js";
import { activateTab } from "./tabs.js";

function metaChip(label, value, { mono = false, title = "" } = {}) {
  return el("span", { class: `meta-chip${mono ? " mono" : ""}`, title: title || String(value ?? "") }, [
    el("b", { text: label }),
    document.createTextNode(String(value ?? "—")),
  ]);
}

export async function openCase(id) {
  state.current = id;
  state.detail = null;
  state.summary = null;
  state.evidence = {
    offset: 0,
    limit: 50,
    query: "",
    entityType: "",
    provider: "",
    sort: "oldest",
    total: 0,
    items: [],
    loading: false,
  };
  state.entities = { items: [], query: "", type: "", sort: "type" };
  state.graph = null;
  state.graphLoaded = false;
  state.rawGraph = null;
  state.graphFilters = { hidden: new Set(), relationship: "", pathMode: false, pathStart: null };
  for (const row of document.querySelectorAll(".inv")) {
    const active = row.dataset.id === id;
    row.classList.toggle("active", active);
    row.setAttribute("aria-current", active ? "true" : "false");
  }
  $("empty-state").hidden = true;
  $("detail").hidden = false;
  $("detail-title").textContent = "Loading case…";
  $("detail-status").className = "status-badge";
  $("detail-status").textContent = "Loading";
  clear($("detail-meta"));
  for (const node of ["stat-evidence", "stat-entities", "stat-relationships", "stat-providers"]) {
    $(node).textContent = "—";
  }
  $("overview-summary").innerHTML = '<div class="skeleton skeleton-block"></div>';
  $("overview-coverage").innerHTML = '<div class="skeleton skeleton-block"></div>';
  $("overview-findings").innerHTML = '<div class="skeleton skeleton-block"></div>';
  $("overview-entities").innerHTML = '<div class="skeleton skeleton-block"></div>';
  $("overview-notes").innerHTML = '<div class="skeleton skeleton-block"></div>';
  $("overview-metadata").innerHTML = "";
  $("detail").setAttribute("aria-busy", "true");
  try {
    const [detail, summary] = await Promise.all([
      api(`/api/investigations/${encodeURIComponent(id)}`),
      api(`/api/investigations/${encodeURIComponent(id)}/summary`),
    ]);
    state.detail = detail;
    state.summary = summary;
    state.counts = detail.counts || state.counts;
    renderCase();
    activateTab("overview");
    loadEntities().catch((error) => toast(error.message, "error"));
  } catch (error) {
    $("detail-title").textContent = "Case unavailable";
    $("detail-status").className = "status-badge failed";
    $("detail-status").textContent = "Failed";
    clear($("overview-summary"));
    $("overview-summary").appendChild(el("div", { class: "notice error", text: error.message }));
    toast(error.message, "error");
  } finally {
    $("detail").removeAttribute("aria-busy");
  }
}

function renderCase() {
  const item = state.detail.investigation;
  const summary = state.summary || {};
  const meta = statusMeta(item.status);
  $("detail-title").textContent = item.target_value;
  const status = $("detail-status");
  status.className = `status-badge ${meta.className}`;
  status.textContent = meta.label;

  const chips = [
    metaChip("Type", item.target_type, { mono: true }),
    metaChip("Module", summary.module || state.detail.module || "—", { mono: true }),
    metaChip("Profile", item.profile, { mono: true }),
    metaChip("Created", formatDate(item.created_at)),
    metaChip("Duration", formatDuration(item.started_at, item.completed_at)),
    metaChip("ID", shortId(item.id), { mono: true, title: item.id }),
  ];
  clear($("detail-meta"));
  chips.forEach((chip) => $("detail-meta").appendChild(chip));

  $("stat-evidence").textContent = String(state.counts.evidence || 0);
  $("stat-entities").textContent = String(state.counts.entities || 0);
  $("stat-relationships").textContent = String(state.counts.relationships || 0);
  $("stat-providers").textContent = String((state.detail.provider_runs || []).length);

  updateEvidenceFilters();
  renderOverview();
  renderProviders();
}

function updateEvidenceFilters() {
  const summary = state.summary || {};
  const types = (summary.entity_types || []).map((item) => item.type);
  if (!types.length) {
    for (const item of state.entities.items) if (!types.includes(item.type)) types.push(item.type);
  }
  const typeSelect = $("evidence-entity-type");
  const selectedType = typeSelect.value;
  clear(typeSelect);
  typeSelect.appendChild(el("option", { value: "", text: "All entity types" }));
  for (const type of [...new Set(types)].sort()) {
    typeSelect.appendChild(el("option", { value: type, text: type }));
  }
  typeSelect.value = types.includes(selectedType) ? selectedType : "";

  const providers = Object.keys(summary.provider_counts || {}).sort();
  const providerSelect = $("evidence-provider");
  const selectedProvider = providerSelect.value;
  clear(providerSelect);
  providerSelect.appendChild(el("option", { value: "", text: "All providers" }));
  for (const provider of providers) {
    providerSelect.appendChild(el("option", { value: provider, text: provider }));
  }
  providerSelect.value = providers.includes(selectedProvider) ? selectedProvider : "";
}

function renderOverview() {
  const summary = state.summary || {};
  const item = state.detail.investigation;
  const counts = summary.counts || state.counts;
  const sources = summary.sources || [];
  const runs = state.detail.provider_runs || [];
  const coverage = summary.coverage || { completed: 0, total: runs.length, ratio: null };
  const failed = summary.failed_providers || [];
  const skipped = summary.skipped_providers || [];

  renderSummary(item, summary, counts, sources, coverage, failed, skipped);
  renderCoverage(coverage, failed, skipped);
  renderFindings(summary.top_evidence || []);
  renderDistribution(summary.entity_types || []);
  renderNotes(summary, failed, skipped);
  renderMetadata(item);
}

function renderSummary(item, summary, counts, sources, coverage, failed, skipped) {
  const container = $("overview-summary");
  clear(container);
  const moduleName = summary.module || state.detail?.module;
  const sourceLabel = sources.length === 1 ? "source" : "sources";
  const intro = moduleName ? `The ${moduleName} module recorded` : "This investigation recorded";
  const evidenceCount = counts.evidence || 0;
  let text = `${intro} ${evidenceCount} evidence ${evidenceCount === 1 ? "record" : "records"} across ${sources.length} ${sourceLabel}. `;
  if (coverage.total) {
    text += `${coverage.completed} of ${coverage.total} provider runs completed`;
    if (failed.length) text += `, ${failed.length} failed, timed-out, or rate-limited`;
    if (skipped.length) text += `, ${skipped.length} skipped`;
    text += ".";
  } else {
    text += "No provider runs were recorded; the case may have used local collectors only.";
  }
  container.appendChild(el("p", { class: "summary-text", text }));

  const facts = [
    ["Module", summary.module || "—"],
    ["Sources", String(sources.length)],
    ["Providers run", String(coverage.total || 0)],
    ["Relationships", String(counts.relationships || 0)],
    ["Entities", String(counts.entities || 0)],
    ["Completed", formatDate(item.completed_at)],
  ];
  const grid = el("div", { class: "summary-facts" });
  for (const [label, value] of facts) {
    grid.appendChild(el("div", { class: "fact" }, [el("span", { text: label }), el("strong", { text: value })]));
  }
  container.appendChild(grid);
}

function renderCoverage(coverage, failed, skipped) {
  const container = $("overview-coverage");
  clear(container);
  const ratio = coverage.ratio === null || coverage.ratio === undefined ? 0 : Number(coverage.ratio);
  const percent = Math.max(0, Math.min(100, Math.round(ratio * 100)));
  const ring = el("div", { class: "coverage-ring", role: "img", "aria-label": `${percent}% of provider runs completed` }, [
    el("span", { text: coverage.total ? `${percent}%` : "—" }),
  ]);
  ring.style.setProperty("--value", String(percent));
  const copy = el("div", { class: "coverage-copy" }, [
    el("strong", { text: coverage.total ? `${coverage.completed} of ${coverage.total} runs completed` : "No provider runs" }),
    el("span", {
      text: coverage.total
        ? "Coverage counts provider executions, not confidence in the evidence."
        : "The backend recorded no provider executions for this case.",
    }),
  ]);
  const stats = el("div", { class: "coverage-stats" });
  const failedCount = failed.length;
  const skippedCount = skipped.length;
  const rateLimited = failed.filter((run) => run.status === "rate_limited").length;
  const timedOut = failed.filter((run) => run.status === "timed_out").length;
  for (const [label, value] of [
    ["completed", coverage.completed || 0],
    ["failed", failedCount - rateLimited - timedOut],
    ["timed out", timedOut],
    ["rate limited", rateLimited],
    ["skipped", skippedCount],
  ]) {
    stats.appendChild(el("span", { class: "coverage-stat" }, [document.createTextNode(`${label} `), el("b", { text: String(value) })]));
  }
  copy.appendChild(stats);
  container.appendChild(el("div", { class: "coverage-visual" }, [ring, copy]));

  if (failed.length) {
    const list = el("div", { class: "note-list mt" });
    for (const run of failed.slice(0, 4)) {
      list.appendChild(
        el("div", { class: "note-item error" }, [
          icon("alert"),
          el("div", {}, [
            el("strong", { text: `${run.provider}: ` }),
            document.createTextNode(run.error || run.status || "provider did not complete"),
          ]),
        ]),
      );
    }
    container.appendChild(list);
  }
}

function renderFindings(items) {
  const container = $("overview-findings");
  clear(container);
  if (!items.length) {
    container.appendChild(el("p", { class: "note-empty", text: "No evidence records are available for a findings summary." }));
    return;
  }
  const list = el("div", { class: "finding-list" });
  for (const item of items) {
    const confidence = Number(item.confidence);
    const button = el("button", { class: "finding", type: "button", title: "Open evidence detail" }, [
      el("span", { class: "finding-icon" }, [icon("file")]),
      el("span", { class: "finding-copy" }, [
        el("strong", { text: `${item.entity_type}:${item.entity_value}` }),
        el("span", { text: `${item.data_type} · ${item.provider}` }),
      ]),
      el("span", { class: "finding-meta" }, [
        el("span", { class: `confidence-pill ${confidenceClass(confidence)}`, text: confidence.toFixed(2) }),
        el("span", { class: "small muted", text: item.verification_status || "" }),
      ]),
    ]);
    button.addEventListener("click", () => showEvidenceDetail(item.id));
    list.appendChild(button);
  }
  container.appendChild(list);
}

function renderDistribution(items) {
  const container = $("overview-entities");
  clear(container);
  if (!items.length) {
    container.appendChild(el("p", { class: "note-empty", text: "No entities were recorded for this case." }));
    return;
  }
  const max = Math.max(...items.map((item) => Number(item.count) || 0), 1);
  const list = el("div", { class: "distribution" });
  for (const item of items.slice(0, 10)) {
    const value = Number(item.count) || 0;
    const fill = el("div", { class: "dist-fill" });
    fill.style.width = `${Math.max(3, (value / max) * 100)}%`;
    list.appendChild(
      el("div", { class: "dist-row", title: `${item.type}: ${value}` }, [
        el("span", { class: "dist-label", text: item.type }),
        el("span", { class: "dist-track" }, [fill]),
        el("span", { class: "dist-value", text: String(value) }),
      ]),
    );
  }
  container.appendChild(list);
}

function renderNotes(summary, failed, skipped) {
  const container = $("overview-notes");
  clear(container);
  const list = el("div", { class: "note-list" });
  const issues = summary.issues || [];
  const issueKeys = new Set(issues.map((issue) => `${issue.source || "module"}|${issue.message || issue.code || ""}`));
  const issueSources = new Set(issues.map((issue) => issue.source).filter(Boolean));
  let count = 0;
  for (const issue of issues) {
    count += 1;
    list.appendChild(
      el("div", { class: "note-item error" }, [
        icon("alert"),
        el("div", {}, [
          el("strong", { text: `${issue.source || "module"}: ` }),
          document.createTextNode(issue.message || issue.code || "recorded issue"),
        ]),
      ]),
    );
  }
  for (const limitation of summary.limitations || []) {
    count += 1;
    list.appendChild(el("div", { class: "note-item" }, [icon("info"), el("div", { text: String(limitation) })]));
  }
  for (const run of failed) {
    if (issueKeys.has(`${run.provider}|${run.error || ""}`)) continue;
    count += 1;
    list.appendChild(
      el("div", { class: "note-item error" }, [
        icon("alert"),
        el("div", {}, [
          el("strong", { text: `${run.provider} ${run.status}: ` }),
          document.createTextNode(run.error || "no error detail recorded"),
        ]),
      ]),
    );
  }
  const unmentionedSkipped = skipped.filter((run) => !issueSources.has(run.provider));
  if (unmentionedSkipped.length) {
    count += 1;
    const names = unmentionedSkipped.map((run) => run.provider).join(", ");
    list.appendChild(el("div", { class: "note-item" }, [icon("info"), el("div", { text: `Skipped providers: ${names}` })]));
  }
  if (!count) {
    list.appendChild(
      el("div", { class: "note-item ok" }, [
        icon("check"),
        el("div", { text: "No limitations, issues, or provider failures were recorded in the case metadata." }),
      ]),
    );
  }
  list.appendChild(
    el("div", { class: "note-item" }, [
      icon("info"),
      el("div", { text: "Absence of a result is not proof of safety. Reputation and geolocation are provider reports, not verdicts." }),
    ]),
  );
  container.appendChild(list);
}

function renderMetadata(item) {
  const container = $("overview-metadata");
  clear(container);
  const rows = [
    ["Investigation ID", item.id],
    ["Name", item.name],
    ["Target", `${item.target_type}:${item.target_value}`],
    ["Status", item.status],
    ["Profile", item.profile],
    ["Created", formatDate(item.created_at, { seconds: true })],
    ["Started", formatDate(item.started_at, { seconds: true })],
    ["Completed", formatDate(item.completed_at, { seconds: true })],
    ["Relationships created", item.metadata?.relationships_created ?? "—"],
    ["Recorded issues", (item.metadata?.issues || []).length],
  ];
  if (item.error) rows.push(["Error", item.error]);
  const grid = el("div", { class: "kv-grid" });
  for (const [label, value] of rows) {
    grid.appendChild(el("div", { class: "kv-item" }, [el("span", { text: label }), el("strong", { text: String(value ?? "—") })]));
  }
  container.appendChild(grid);
  if (item.metadata && Object.keys(item.metadata).length) {
    const details = el("details", { class: "details-card" }, [
      el("summary", { text: "Recorded metadata JSON" }),
      el("pre", { class: "detail-value", text: JSON.stringify(item.metadata, null, 2) }),
    ]);
    container.appendChild(details);
  }
}

export async function loadEvidence() {
  if (!state.current) return;
  const body = $("evidence-body");
  state.evidence.loading = true;
  clear(body);
  skeletonRows(4, 6).forEach((row) => body.appendChild(row));
  const params = new URLSearchParams({
    limit: String(state.evidence.limit),
    offset: String(state.evidence.offset),
    sort: state.evidence.sort,
  });
  if (state.evidence.query) params.set("query", state.evidence.query);
  if (state.evidence.entityType) params.set("entity_type", state.evidence.entityType);
  if (state.evidence.provider) params.set("provider", state.evidence.provider);
  try {
    const data = await api(`/api/investigations/${encodeURIComponent(state.current)}/evidence?${params}`);
    state.evidence.items = data.items || [];
    state.evidence.total = data.total || 0;
    renderEvidence();
  } catch (error) {
    clear(body);
    body.appendChild(emptyRow(6, "Evidence unavailable", error.message));
    toast(error.message, "error");
  } finally {
    state.evidence.loading = false;
  }
}

function renderEvidence() {
  const body = $("evidence-body");
  clear(body);
  const items = state.evidence.items;
  if (!items.length) {
    body.appendChild(emptyRow(6, "No evidence at this view", "Adjust the search, provider, type, or pagination filters."));
  }
  for (const item of items) {
    const confidence = Number(item.confidence);
    const provenance = item.verification_status || item.data_origin || "unknown";
    const row = el("tr", { dataset: { record: "evidence", id: item.id }, title: "Open evidence detail" }, [
      el("td", {}, [
        el("div", { class: "row-primary" }, [
          el("strong", { text: item.entity_value, title: item.entity_value }),
          el("span", { text: item.entity_type }),
        ]),
      ]),
      el("td", { class: "mono", text: item.data_type }),
      el("td", { class: "mono", text: item.provider }),
      el("td", {}, [
        el("span", { class: `badge ${String(provenance).replace(/[^a-z_]/g, "")}`, text: provenance }),
        el("div", { class: "small muted", text: item.data_origin || "" }),
      ]),
      el("td", {}, [el("span", { class: `confidence-pill ${confidenceClass(confidence)}`, text: confidence.toFixed(2) })]),
      el("td", { class: "cell-muted small", text: formatDate(item.collected_at) }),
    ]);
    row.addEventListener("click", () => showEvidenceDetail(item.id));
    body.appendChild(row);
  }
  const total = state.evidence.total;
  const shown = items.length;
  const first = total ? state.evidence.offset + 1 : 0;
  const last = state.evidence.offset + shown;
  $("evidence-count").textContent = `${total} record${total === 1 ? "" : "s"}${total ? ` · showing ${first}–${last}` : ""}`;
  const pages = Math.max(1, Math.ceil(total / state.evidence.limit));
  const page = Math.floor(state.evidence.offset / state.evidence.limit) + 1;
  $("evidence-page").textContent = `Page ${page} of ${pages}`;
  $("evidence-prev").disabled = state.evidence.offset <= 0;
  $("evidence-next").disabled = state.evidence.offset + state.evidence.limit >= total;
}

export async function showEvidenceDetail(id) {
  try {
    const data = await api(`/api/investigations/${encodeURIComponent(state.current)}/evidence/${encodeURIComponent(id)}`);
    const item = data.item;
    const confidence = Number(item.confidence);
    const body = el("div");
    body.appendChild(
      detailGrid([
        ["Evidence ID", item.id],
        ["Entity type", item.entity_type],
        ["Entity value", item.entity_value],
        ["Data type", item.data_type],
        ["Provider", item.provider],
        ["Source", item.source],
        ["Verification", item.verification_status],
        ["Data origin", item.data_origin],
        ["Confidence", Number.isFinite(confidence) ? confidence.toFixed(2) : "—"],
        ["Collected", formatDate(item.collected_at, { seconds: true })],
      ]),
    );
    const actions = el("div", { class: "detail-actions" });
    const copyButton = el("button", { class: "btn small", type: "button" }, [icon("copy"), el("span", { text: "Copy value" })]);
    copyButton.addEventListener("click", () => copyText(item.value, "Evidence value copied."));
    actions.appendChild(copyButton);
    const copyRecord = el("button", { class: "btn small", type: "button" }, [icon("braces"), el("span", { text: "Copy record" })]);
    copyRecord.addEventListener("click", () => copyText(item, "Evidence record copied."));
    actions.appendChild(copyRecord);
    const link = sourceLink(item.source_url, "Open evidence source");
    if (link) actions.appendChild(link);
    body.appendChild(actions);
    body.appendChild(el("h3", { class: "dialog-section", text: "Observed value" }));
    body.appendChild(el("pre", { class: "detail-value", text: JSON.stringify(item.value, null, 2) }));
    if (item.metadata && Object.keys(item.metadata).length) {
      body.appendChild(el("h3", { class: "dialog-section", text: "Provider metadata" }));
      body.appendChild(el("pre", { class: "detail-value", text: JSON.stringify(item.metadata, null, 2) }));
    }
    openRecordDialog({ eyebrow: "Evidence record", title: `${item.entity_type}:${item.entity_value}`, body });
  } catch (error) {
    toast(error.message, "error");
  }
}

export async function loadEntities() {
  if (!state.current) return;
  try {
    const data = await api(`/api/investigations/${encodeURIComponent(state.current)}/entities?limit=5000`);
    state.entities.items = data.items || [];
    updateEntityFilters();
    updateEvidenceFilters();
    renderEntities();
  } catch (error) {
    const body = $("entities-body");
    clear(body);
    body.appendChild(emptyRow(6, "Entities unavailable", error.message));
    toast(error.message, "error");
  }
}

function updateEntityFilters() {
  const select = $("entities-type");
  const selected = select.value;
  const types = [...new Set(state.entities.items.map((item) => item.type))].sort();
  clear(select);
  select.appendChild(el("option", { value: "", text: "All entity types" }));
  for (const type of types) select.appendChild(el("option", { value: type, text: type }));
  select.value = types.includes(selected) ? selected : "";
}

function renderEntities() {
  const body = $("entities-body");
  clear(body);
  const query = $("entities-query").value.trim().toLowerCase();
  const type = $("entities-type").value;
  const sort = $("entities-sort").value;
  let items = state.entities.items.filter((item) => {
    if (type && item.type !== type) return false;
    if (!query) return true;
    return [item.type, item.value, item.normalized_value, item.id]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(query));
  });
  items = items.slice();
  if (sort === "value") items.sort((a, b) => String(a.value).localeCompare(String(b.value)));
  else if (sort === "evidence") items.sort((a, b) => (b.evidence_count || 0) - (a.evidence_count || 0));
  else if (sort === "relationships") items.sort((a, b) => (b.relationship_count || 0) - (a.relationship_count || 0));
  else items.sort((a, b) => String(a.type).localeCompare(String(b.type)) || String(a.value).localeCompare(String(b.value)));
  const totalEntities = state.entities.items.length;
  $("entities-count").textContent = `${items.length} of ${totalEntities} ${totalEntities === 1 ? "entity" : "entities"}`;
  if (!items.length) {
    body.appendChild(emptyRow(6, "No entities at this view", "Adjust the search or type filter."));
    return;
  }
  for (const item of items) {
    const row = el("tr", { dataset: { record: "entity", id: item.id }, title: "Open entity detail" }, [
      el("td", { class: "mono", text: item.type }),
      el("td", {}, [el("span", { class: "mono cell-wrap", text: item.value })]),
      el("td", { class: "mono", text: String(item.evidence_count || 0) }),
      el("td", { class: "mono", text: String(item.relationship_count || 0) }),
      el("td", { class: "cell-muted small", text: formatDate(item.first_seen) }),
      el("td", { class: "cell-muted small", text: formatDate(item.last_seen) }),
    ]);
    row.addEventListener("click", () => showEntityDetail(item));
    body.appendChild(row);
  }
}

export async function showEntityDetail(entity) {
  const body = el("div");
  body.appendChild(
    detailGrid([
      ["Entity ID", entity.id],
      ["Type", entity.type],
      ["Value", entity.value],
      ["Normalized", entity.normalized_value],
      ["Evidence", String(entity.evidence_count || 0)],
      ["Relationships", String(entity.relationship_count || 0)],
      ["First seen", formatDate(entity.first_seen, { seconds: true })],
      ["Last seen", formatDate(entity.last_seen, { seconds: true })],
    ]),
  );
  const actions = el("div", { class: "detail-actions" });
  const copy = el("button", { class: "btn small", type: "button" }, [icon("copy"), el("span", { text: "Copy value" })]);
  copy.addEventListener("click", () => copyText(entity.value, "Entity value copied."));
  actions.appendChild(copy);
  const locate = el("button", { class: "btn small", type: "button" }, [icon("graph"), el("span", { text: "Locate in graph" })]);
  locate.addEventListener("click", async () => {
    const { focusEntity } = await import("./graph.js");
    activateTab("graph");
    await focusEntity(entity);
  });
  actions.appendChild(locate);
  const showEvidence = el("button", { class: "btn small", type: "button" }, [icon("file"), el("span", { text: "Show evidence" })]);
  showEvidence.addEventListener("click", () => {
    state.evidence.query = entity.value;
    state.evidence.entityType = entity.type;
    state.evidence.provider = "";
    state.evidence.offset = 0;
    $("evidence-query").value = entity.value;
    $("evidence-entity-type").value = entity.type;
    $("evidence-provider").value = "";
    activateTab("evidence");
  });
  actions.appendChild(showEvidence);
  body.appendChild(actions);

  const evidenceSection = el("section", { class: "dialog-section" }, [el("h3", { text: "Related evidence" })]);
  const evidenceList = el("div", { class: "detail-list" }, [el("div", { class: "skeleton skeleton-row" })]);
  evidenceSection.appendChild(evidenceList);
  body.appendChild(evidenceSection);

  const relationshipSection = el("section", { class: "dialog-section" }, [el("h3", { text: "Stored relationships" })]);
  const relationshipList = el("div", { class: "detail-list" }, [el("div", { class: "skeleton skeleton-row" })]);
  relationshipSection.appendChild(relationshipList);
  body.appendChild(relationshipSection);

  if (entity.metadata && Object.keys(entity.metadata).length) {
    body.appendChild(el("h3", { class: "dialog-section", text: "Entity metadata" }));
    body.appendChild(el("pre", { class: "detail-value", text: JSON.stringify(entity.metadata, null, 2) }));
  }

  openRecordDialog({ eyebrow: "Entity", title: `${entity.type}:${entity.value}`, body });

  try {
    const [evidenceData, graph] = await Promise.all([
      api(`/api/investigations/${encodeURIComponent(state.current)}/evidence?entity_id=${encodeURIComponent(entity.id)}&limit=50`),
      api(`/api/investigations/${encodeURIComponent(state.current)}/graph?max_nodes=2000`),
    ]);
    clear(evidenceList);
    if (!(evidenceData.items || []).length) {
      evidenceList.appendChild(el("div", { class: "inspector-empty", text: "No evidence records reference this entity directly." }));
    }
    for (const item of evidenceData.items || []) {
      const button = el("button", { class: "detail-list-item", type: "button" }, [
        el("div", {}, [el("span", { class: "mono", text: item.data_type }), el("span", { class: "muted", text: ` · ${item.provider}` })]),
        el("div", { class: "muted", text: `${Number(item.confidence).toFixed(2)} confidence · ${formatDate(item.collected_at)}` }),
      ]);
      button.addEventListener("click", () => showEvidenceDetail(item.id));
      evidenceList.appendChild(button);
    }
    clear(relationshipList);
    const edges = (graph.edges || []).filter(
      (edge) => edge.source === entity.id || edge.target === entity.id,
    );
    if (!edges.length) {
      relationshipList.appendChild(el("div", { class: "inspector-empty", text: "No stored relationships reference this entity." }));
    }
    const nodeIndex = new Map((graph.nodes || []).map((node) => [node.id, node]));
    for (const edge of edges.slice(0, 50)) {
      const otherId = edge.source === entity.id ? edge.target : edge.source;
      const other = nodeIndex.get(otherId);
      relationshipList.appendChild(
        el("div", { class: "detail-list-item" }, [
          el("div", {}, [el("span", { class: "mono", text: edge.relationship }), el("span", { class: "muted", text: " → " }), el("span", { class: "mono", text: other ? `${other.type}:${other.value}` : shortId(otherId) })]),
          el("div", { class: "muted", text: `confidence ${Number(edge.confidence).toFixed(2)} · evidence ${shortId(edge.evidence_id)}` }),
        ]),
      );
    }
  } catch (error) {
    clear(evidenceList);
    evidenceList.appendChild(el("div", { class: "notice error", text: error.message }));
    clear(relationshipList);
    relationshipList.appendChild(el("div", { class: "notice error", text: error.message }));
  }
}

export function renderProviders() {
  const body = $("providers-body");
  if (!body) return;
  clear(body);
  const query = $("providers-query").value.trim().toLowerCase();
  const status = $("providers-status").value;
  const runs = (state.detail?.provider_runs || []).filter((run) => {
    if (status && run.status !== status) return false;
    if (!query) return true;
    return [run.provider, run.target, run.status, run.error]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(query));
  });
  const counts = state.detail?.provider_counts || {};
  const module = state.detail?.module || state.summary?.module || "—";
  const totalRuns = (state.detail?.provider_runs || []).length;
  $("providers-count").textContent = `${runs.length} of ${totalRuns} ${totalRuns === 1 ? "run" : "runs"}`;
  if (!runs.length) {
    body.appendChild(emptyRow(7, "No provider runs at this view", "Adjust the search or status filter."));
    return;
  }
  for (const run of runs) {
    const row = el("tr", { dataset: { record: "provider", provider: run.provider }, title: "Open provider run detail" }, [
      el("td", {}, [el("span", { class: "mono", text: run.provider })]),
      el("td", {}, [statusBadge(run.status)]),
      el("td", { class: "mono cell-muted", text: module }),
      el("td", { class: "mono", text: String(counts[run.provider] || 0) }),
      el("td", { class: "mono", text: String(run.request_count ?? 0) }),
      el("td", { class: "mono cell-muted", text: formatDuration(run.started_at, run.completed_at) }),
      el("td", { class: "cell-muted small", text: formatDate(run.completed_at) }),
    ]);
    row.addEventListener("click", () => showProviderDetail(run));
    body.appendChild(row);
  }
}

function sanitize(value) {
  if (Array.isArray(value)) return value.map(sanitize);
  if (value && typeof value === "object") {
    const result = {};
    for (const [key, item] of Object.entries(value)) {
      if (/key|token|secret|password|authorization|cookie/i.test(key)) continue;
      result[key] = sanitize(item);
    }
    return result;
  }
  return value;
}

function showProviderDetail(run) {
  const counts = state.detail?.provider_counts || {};
  const module = state.detail?.module || state.summary?.module || "—";
  const body = el("div");
  body.appendChild(
    detailGrid([
      ["Provider", run.provider],
      ["Status", run.status],
      ["Module", module],
      ["Target", run.target],
      ["Evidence", String(counts[run.provider] || 0)],
      ["Requests", String(run.request_count ?? 0)],
      ["Started", formatDate(run.started_at, { seconds: true })],
      ["Completed", formatDate(run.completed_at, { seconds: true })],
      ["Duration", formatDuration(run.started_at, run.completed_at)],
    ]),
  );
  if (run.error) {
    body.appendChild(el("h3", { class: "dialog-section", text: "Error" }));
    body.appendChild(el("div", { class: "notice error", text: run.error }));
  }
  const metadata = sanitize(run.metadata || {});
  if (Object.keys(metadata).length) {
    body.appendChild(el("h3", { class: "dialog-section", text: "Run metadata" }));
    body.appendChild(el("pre", { class: "detail-value", text: JSON.stringify(metadata, null, 2) }));
  }
  const actions = el("div", { class: "detail-actions" });
  const copy = el("button", { class: "btn small", type: "button" }, [icon("copy"), el("span", { text: "Copy run" })]);
  copy.addEventListener("click", () => copyText({ ...run, metadata }, "Provider run copied."));
  actions.appendChild(copy);
  body.appendChild(actions);
  openRecordDialog({ eyebrow: "Provider run", title: run.provider, body });
}

function detailGrid(rows) {
  const grid = el("div", { class: "detail-grid" });
  for (const [label, value] of rows) {
    grid.appendChild(
      el("div", { class: "detail-field" }, [el("span", { text: label }), el("strong", { text: String(value ?? "—") })]),
    );
  }
  return grid;
}

async function downloadReport(format) {
  if (!state.current) return;
  const button = document.querySelector(`[data-report="${format}"]`);
  if (button) setBusy(button, true, "Building…");
  try {
    const headers = { Accept: "*/*" };
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    const response = await fetch(`/api/investigations/${encodeURIComponent(state.current)}/report?format=${format}`, { headers });
    if (response.status === 401) {
      $("authbar").hidden = false;
      throw new Error("Authentication required. Paste the server token.");
    }
    if (!response.ok) {
      let message = `HTTP ${response.status}`;
      try {
        const payload = await response.json();
        message = payload.error || message;
      } catch (_) {
        /* ignore non-JSON error */
      }
      throw new Error(message);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const target = String(state.detail?.investigation?.target_value || "case").replace(/[^a-z0-9._-]+/gi, "-").slice(0, 60);
    const anchor = el("a", { href: url, download: `umbrasint-${target}-${shortId(state.current)}.${format}` });
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
    toast(`${format.toUpperCase()} report generated.`, "ok");
  } catch (error) {
    toast(error.message, "error");
  } finally {
    if (button) setBusy(button, false);
  }
}

function applyEvidenceFilters({ reset = false } = {}) {
  if (reset) {
    $("evidence-query").value = "";
    $("evidence-entity-type").value = "";
    $("evidence-provider").value = "";
    $("evidence-sort").value = "oldest";
  }
  state.evidence.query = $("evidence-query").value.trim();
  state.evidence.entityType = $("evidence-entity-type").value;
  state.evidence.provider = $("evidence-provider").value;
  state.evidence.sort = $("evidence-sort").value;
  state.evidence.offset = 0;
  loadEvidence();
}

let timelineData = [];
let notesData = [];
let pivotsData = null;

function timelineParams() {
  const params = new URLSearchParams();
  const query = $("timeline-query").value.trim();
  const kind = $("timeline-kind").value;
  const source = $("timeline-source").value;
  const provider = $("timeline-provider").value;
  if (query) params.set("query", query);
  if (kind) params.set("kind", kind);
  if (source) params.set("source", source);
  if (provider) params.set("provider", provider);
  return params;
}

export async function loadTimeline() {
  if (!state.current) return;
  const list = $("timeline-list");
  clear(list);
  list.appendChild(el("div", { class: "skeleton skeleton-row" }));
  try {
    const data = await api(
      `/api/investigations/${encodeURIComponent(state.current)}/timeline?${timelineParams()}`,
    );
    timelineData = data.items || [];
    renderTimeline();
  } catch (error) {
    clear(list);
    list.appendChild(el("div", { class: "notice error", text: error.message }));
    toast(error.message, "error");
  }
}

function renderTimeline() {
  const list = $("timeline-list");
  clear(list);
  const sources = [...new Set(timelineData.map((item) => item.detail?.source).filter(Boolean))].sort();
  const providers = [...new Set(timelineData.map((item) => item.detail?.provider).filter(Boolean))].sort();
  const sourceSelect = $("timeline-source");
  const providerSelect = $("timeline-provider");
  const selectedSource = sourceSelect.value;
  const selectedProvider = providerSelect.value;
  clear(sourceSelect);
  sourceSelect.appendChild(el("option", { value: "", text: "All sources" }));
  for (const value of sources) sourceSelect.appendChild(el("option", { value, text: value }));
  sourceSelect.value = sources.includes(selectedSource) ? selectedSource : "";
  clear(providerSelect);
  providerSelect.appendChild(el("option", { value: "", text: "All providers" }));
  for (const value of providers) providerSelect.appendChild(el("option", { value, text: value }));
  providerSelect.value = providers.includes(selectedProvider) ? selectedProvider : "";
  $("timeline-count").textContent = `${timelineData.length} ${timelineData.length === 1 ? "event" : "events"}`;
  if (!timelineData.length) {
    list.appendChild(el("div", { class: "inspector-empty", text: "No timeline events match the current filters." }));
    return;
  }
  const icons = { case: "clock", evidence: "file", provider: "pulse", note: "terminal" };
  for (const event of timelineData) {
    const detail = event.detail || {};
    const button = el("button", { class: "detail-list-item", type: "button" }, [
      el("div", { class: "timeline-row" }, [
        el("span", { class: "timeline-kind" }, [icon(icons[event.kind] || "info")]),
        el("div", {}, [
          el("div", { class: "mono", text: event.title }),
          el("div", { class: "muted", text: [detail.entity_value, detail.provider, detail.source].filter(Boolean).join(" · ") }),
        ]),
        el("span", { class: "cell-muted small", text: formatDate(event.at, { seconds: true }) }),
      ]),
    ]);
    if (event.kind === "evidence" && detail.evidence_id) {
      button.addEventListener("click", () => showEvidenceDetail(detail.evidence_id));
    } else if (event.kind === "note") {
      button.addEventListener("click", () => activateTab("notes"));
    }
    list.appendChild(button);
  }
}

export async function loadNotes() {
  if (!state.current) return;
  const list = $("notes-list");
  clear(list);
  list.appendChild(el("div", { class: "skeleton skeleton-row" }));
  try {
    const data = await api(`/api/investigations/${encodeURIComponent(state.current)}/notes`);
    notesData = data.items || [];
    renderNotes();
  } catch (error) {
    clear(list);
    list.appendChild(el("div", { class: "notice error", text: error.message }));
    toast(error.message, "error");
  }
}

function renderNotes() {
  const list = $("notes-list");
  clear(list);
  $("notes-count").textContent = `${notesData.length} ${notesData.length === 1 ? "note" : "notes"}`;
  if (!notesData.length) {
    list.appendChild(el("div", { class: "inspector-empty", text: "No analyst notes yet. Notes are local annotations, not evidence." }));
    return;
  }
  for (const note of notesData) {
    const item = el("div", { class: "note-item" }, [
      icon("terminal"),
      el("div", {}, [
        el("div", { text: note.body }),
        el("div", { class: "small muted", text: `${note.author} · ${formatDate(note.created_at, { seconds: true })}` }),
      ]),
    ]);
    const remove = el("button", { class: "text-btn", type: "button", text: "Delete" });
    remove.addEventListener("click", async () => {
      if (!window.confirm("Delete this note?")) return;
      try {
        await api(
          `/api/investigations/${encodeURIComponent(state.current)}/notes/${encodeURIComponent(note.id)}`,
          { method: "DELETE" },
        );
        notesData = notesData.filter((entry) => entry.id !== note.id);
        renderNotes();
        toast("Note deleted.", "ok", 2000);
      } catch (error) {
        toast(error.message, "error");
      }
    });
    item.appendChild(remove);
    list.appendChild(item);
  }
}

async function addNote() {
  const body = $("note-body").value.trim();
  if (!body) {
    toast("Write a note before saving.", "warn", 2400);
    return;
  }
  const button = $("note-add");
  setBusy(button, true, "Saving…");
  try {
    const data = await api(`/api/investigations/${encodeURIComponent(state.current)}/notes`, {
      method: "POST",
      body: JSON.stringify({ body }),
    });
    notesData.push(data.item);
    $("note-body").value = "";
    renderNotes();
    toast("Note saved.", "ok", 2200);
  } catch (error) {
    toast(error.message, "error");
  } finally {
    setBusy(button, false);
  }
}

export async function loadPivots(force = false) {
  if (!state.current) return;
  const list = $("pivots-list");
  if (pivotsData && !force) {
    renderPivots();
    return;
  }
  clear(list);
  list.appendChild(el("div", { class: "skeleton skeleton-row" }));
  try {
    pivotsData = await api(`/api/investigations/${encodeURIComponent(state.current)}/cross-search`);
    renderPivots();
  } catch (error) {
    clear(list);
    list.appendChild(el("div", { class: "notice error", text: error.message }));
    toast(error.message, "error");
  }
}

function renderPivots() {
  const list = $("pivots-list");
  clear(list);
  const suggestions = pivotsData?.suggestions || [];
  $("pivots-count").textContent = `${suggestions.length} ${suggestions.length === 1 ? "pivot" : "pivots"}`;
  if (!suggestions.length) {
    list.appendChild(el("div", { class: "inspector-empty", text: "No evidence-backed pivots are available for this case yet." }));
    return;
  }
  for (const suggestion of suggestions) {
    const use = el("button", { class: "btn small", type: "button", text: "Use" });
    use.addEventListener("click", () => {
      selectModule(suggestion.module);
      $("run-target").value = suggestion.target;
      activateTab("overview");
      $("run-target").focus();
      toast(`${suggestion.label}: ${suggestion.target}`, "ok", 2600);
    });
    const run = el("button", { class: "btn small primary", type: "button", text: "Run" });
    run.addEventListener("click", async () => {
      setBusy(run, true, "Running…");
      try {
        const result = await api("/api/investigations", {
          method: "POST",
          body: JSON.stringify({ module: suggestion.module, target: suggestion.target }),
          timeout: 180_000,
        });
        toast(`Pivot completed: ${suggestion.module}.`, "ok", 2600);
        await loadInvestigations();
        await openCase(result.investigation.id);
      } catch (error) {
        toast(error.message, "error");
      } finally {
        setBusy(run, false);
      }
    });
    list.appendChild(
      el("div", { class: "note-item" }, [
        icon("route"),
        el("div", {}, [
          el("strong", { text: `${suggestion.module}:${suggestion.target}` }),
          el("div", { class: "muted", text: suggestion.reason }),
          el("div", { class: "small muted", text: `confidence ${Number(suggestion.confidence).toFixed(2)} · ${suggestion.relationship}` }),
        ]),
        el("div", { class: "detail-actions" }, [use, run]),
      ]),
    );
  }
}

export function bindDetail() {
  $("evidence-apply").addEventListener("click", () => applyEvidenceFilters());
  $("evidence-reset").addEventListener("click", () => applyEvidenceFilters({ reset: true }));
  $("evidence-query").addEventListener("keydown", (event) => {
    if (event.key === "Enter") applyEvidenceFilters();
  });
  const autoEvidence = debounce(() => applyEvidenceFilters(), 260);
  $("evidence-query").addEventListener("input", autoEvidence);
  $("evidence-entity-type").addEventListener("change", () => applyEvidenceFilters());
  $("evidence-provider").addEventListener("change", () => applyEvidenceFilters());
  $("evidence-sort").addEventListener("change", () => applyEvidenceFilters());
  $("evidence-prev").addEventListener("click", () => {
    state.evidence.offset = Math.max(0, state.evidence.offset - state.evidence.limit);
    loadEvidence();
  });
  $("evidence-next").addEventListener("click", () => {
    state.evidence.offset += state.evidence.limit;
    loadEvidence();
  });

  const autoEntities = debounce(renderEntities, 120);
  $("entities-query").addEventListener("input", autoEntities);
  $("entities-type").addEventListener("change", renderEntities);
  $("entities-sort").addEventListener("change", renderEntities);

  const autoProviders = debounce(renderProviders, 120);
  $("providers-query").addEventListener("input", autoProviders);
  $("providers-status").addEventListener("change", renderProviders);

  for (const button of document.querySelectorAll("[data-report]")) {
    button.addEventListener("click", () => downloadReport(button.dataset.report));
  }

  const autoTimeline = debounce(() => loadTimeline(), 220);
  $("timeline-query").addEventListener("input", autoTimeline);
  $("timeline-kind").addEventListener("change", () => loadTimeline());
  $("timeline-source").addEventListener("change", () => loadTimeline());
  $("timeline-provider").addEventListener("change", () => loadTimeline());
  $("note-add").addEventListener("click", addNote);
  $("pivots-refresh").addEventListener("click", () => loadPivots(true));

  window.addEventListener("umbra:tab", (event) => {
    const name = event.detail?.name;
    if (name === "evidence") loadEvidence();
    if (name === "entities") loadEntities().catch((error) => toast(error.message, "error"));
    if (name === "graph") {
      import("./graph.js").then(({ loadGraph }) => loadGraph()).catch((error) => toast(error.message, "error"));
    }
    if (name === "timeline") loadTimeline();
    if (name === "notes") loadNotes();
    if (name === "pivots") loadPivots();
    if (name === "providers") renderProviders();
  });
}
