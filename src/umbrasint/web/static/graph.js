import {
  $,
  api,
  clear,
  el,
  formatDate,
  icon,
  shortId,
  state,
  toast,
} from "./core.js";

const NODE_COLORS = {
  ip: "#6da9f7",
  domain: "#a56aff",
  subdomain: "#c9a7ff",
  hostname: "#8f7cc9",
  url: "#35c995",
  email: "#e9b85c",
  organization: "#e66a76",
  asn: "#7c8cf8",
  cve: "#f08a95",
  username: "#4fd1c5",
  certificate: "#b794f4",
  nameserver: "#9f8ccf",
  mx: "#d4b06a",
  gitlab_group: "#d98bb5",
};

const view = {
  scale: 1,
  x: 0,
  y: 0,
  dragging: false,
  nodeDrag: null,
  moved: false,
  lastX: 0,
  lastY: 0,
  selected: null,
  selectedEdge: null,
  path: null,
  initialized: false,
  hovered: null,
};

function colorFor(type) {
  if (NODE_COLORS[type]) return NODE_COLORS[type];
  let hash = 0;
  for (const char of String(type)) hash = (hash * 31 + char.charCodeAt(0)) % 360;
  return `hsl(${hash}, 58%, 64%)`;
}

function nodeRadius(node) {
  return 4 + Math.min(7, Math.sqrt((node.degree || 0) + 1) * 1.8);
}

let graphPromise = null;
let shellObserver = null;

export async function loadGraph(force = false) {
  if (!state.current) return;
  if (state.graphLoaded && !force) {
    requestAnimationFrame(() => {
      resizeCanvas();
      if (!view.initialized) fitGraph();
      draw();
    });
    return;
  }
  if (graphPromise) {
    await graphPromise;
    requestAnimationFrame(() => {
      resizeCanvas();
      draw();
    });
    return;
  }
  graphPromise = (async () => {
    try {
      const raw = state.rawGraph || (await api(`/api/investigations/${encodeURIComponent(state.current)}/graph?max_nodes=400`));
      state.rawGraph = raw;
      state.graph = layoutGraph(raw);
      state.graphLoaded = true;
      state.graphFilters.hidden = new Set();
      state.graphFilters.relationship = "";
      state.graphFilters.pathMode = false;
      state.graphFilters.pathStart = null;
      view.selected = null;
      view.selectedEdge = null;
      view.path = null;
      view.initialized = false;
      $("graph-detail").hidden = true;
      $("graph-path").setAttribute("aria-pressed", "false");
      renderLegend();
      renderRelationshipFilter();
      $("graph-empty").hidden = true;
      requestAnimationFrame(() => {
        resizeCanvas();
        fitGraph();
        draw();
      });
    } catch (error) {
      $("graph-empty").hidden = false;
      clear($("graph-empty"));
      $("graph-empty").appendChild(icon("alert"));
      $("graph-empty").appendChild(el("strong", { text: "Graph unavailable" }));
      $("graph-empty").appendChild(el("p", { text: error.message }));
      toast(error.message, "error");
    }
  })();
  try {
    await graphPromise;
  } finally {
    graphPromise = null;
  }
}

function layoutGraph(raw) {
  const nodes = (raw.nodes || []).map((node, index) => {
    const angle = (index / Math.max(raw.nodes.length, 1)) * Math.PI * 2;
    const radius = 120 + (index % 9) * 17;
    return {
      ...node,
      x: Math.cos(angle) * radius + (index % 3) * 7,
      y: Math.sin(angle) * radius + (index % 5) * 7,
      vx: 0,
      vy: 0,
      degree: 0,
    };
  });
  const indexById = new Map(nodes.map((node, index) => [node.id, index]));
  const edges = (raw.edges || [])
    .map((edge) => ({ ...edge, s: indexById.get(edge.source), t: indexById.get(edge.target) }))
    .filter((edge) => edge.s !== undefined && edge.t !== undefined);
  for (const edge of edges) {
    nodes[edge.s].degree += 1;
    nodes[edge.t].degree += 1;
  }
  const iterations = nodes.length > 260 ? 55 : nodes.length > 160 ? 80 : 120;
  for (let step = 0; step < iterations; step += 1) {
    const cooling = 1 - step / iterations;
    for (let i = 0; i < nodes.length; i += 1) {
      for (let j = i + 1; j < nodes.length; j += 1) {
        const a = nodes[i];
        const b = nodes[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let distance = Math.sqrt(dx * dx + dy * dy) || 0.01;
        const force = Math.min(1100 / (distance * distance), 7) * cooling;
        dx = (dx / distance) * force;
        dy = (dy / distance) * force;
        a.vx += dx;
        a.vy += dy;
        b.vx -= dx;
        b.vy -= dy;
      }
    }
    for (const edge of edges) {
      const a = nodes[edge.s];
      const b = nodes[edge.t];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const distance = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const force = (distance - 105) * 0.011 * cooling;
      const fx = (dx / distance) * force;
      const fy = (dy / distance) * force;
      a.vx += fx;
      a.vy += fy;
      b.vx -= fx;
      b.vy -= fy;
    }
    for (const node of nodes) {
      node.vx += -node.x * 0.0022 * cooling;
      node.vy += -node.y * 0.0022 * cooling;
      node.vx *= 0.84;
      node.vy *= 0.84;
      node.x += Math.max(-14, Math.min(14, node.vx));
      node.y += Math.max(-14, Math.min(14, node.vy));
    }
  }
  const nodeIndex = new Map(nodes.map((node) => [node.id, node]));
  const adjacency = new Map(nodes.map((node) => [node.id, []]));
  for (const edge of edges) {
    adjacency.get(edge.source)?.push(edge);
    adjacency.get(edge.target)?.push(edge);
  }
  return { ...raw, nodes, edges, nodeIndex, adjacency };
}

function visible() {
  const graph = state.graph;
  if (!graph) return { nodes: [], edges: [] };
  const hidden = state.graphFilters.hidden;
  const relationship = state.graphFilters.relationship;
  const nodes = graph.nodes.filter((node) => !hidden.has(node.type));
  const ids = new Set(nodes.map((node) => node.id));
  const edges = graph.edges.filter(
    (edge) => ids.has(edge.source) && ids.has(edge.target) && (!relationship || edge.relationship === relationship),
  );
  return { nodes, edges };
}

function resizeCanvas() {
  const canvas = $("graph");
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  const ratio = window.devicePixelRatio || 1;
  const width = Math.round(rect.width * ratio);
  const height = Math.round(rect.height * ratio);
  if (canvas.width !== width || canvas.height !== height) {
    canvas.width = width;
    canvas.height = height;
  }
}

function fitGraph() {
  const canvas = $("graph");
  const graph = state.graph;
  if (!canvas || !graph) return;
  const { nodes } = visible();
  const width = canvas.clientWidth || 800;
  const height = canvas.clientHeight || 500;
  if (!nodes.length) {
    view.scale = 1;
    view.x = width / 2;
    view.y = height / 2;
    view.initialized = true;
    return;
  }
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const node of nodes) {
    minX = Math.min(minX, node.x);
    maxX = Math.max(maxX, node.x);
    minY = Math.min(minY, node.y);
    maxY = Math.max(maxY, node.y);
  }
  const dx = Math.max(maxX - minX, 1);
  const dy = Math.max(maxY - minY, 1);
  const padding = 80;
  const scale = Math.min((width - padding) / dx, (height - padding) / dy, 2.4);
  view.scale = Math.max(0.12, Math.min(2.4, scale));
  view.x = width / 2 - ((minX + maxX) / 2) * view.scale;
  view.y = height / 2 - ((minY + maxY) / 2) * view.scale;
  view.initialized = true;
}

function draw() {
  const canvas = $("graph");
  if (!canvas || !state.graph) return;
  resizeCanvas();
  const context = canvas.getContext("2d");
  const ratio = window.devicePixelRatio || 1;
  const width = canvas.width / ratio;
  const height = canvas.height / ratio;
  context.setTransform(ratio, 0, 0, ratio, 0, 0);
  context.clearRect(0, 0, width, height);

  const { nodes, edges } = visible();
  const hasEdges = edges.length > 0;
  $("graph-empty").hidden = nodes.length > 0 && hasEdges;
  if (!nodes.length) {
    $("graph-meta").textContent = "No visible entities";
    return;
  }

  context.save();
  context.translate(view.x, view.y);
  context.scale(view.scale, view.scale);

  const selected = view.selected;
  const selectedEdge = view.selectedEdge;
  const pathNodes = view.path?.nodes || new Set();
  const pathEdges = view.path?.edges || new Set();
  const neighborIds = new Set();
  if (selected) {
    neighborIds.add(selected);
    for (const edge of edges) {
      if (edge.source === selected) neighborIds.add(edge.target);
      if (edge.target === selected) neighborIds.add(edge.source);
    }
  }

  for (const edge of edges) {
    const a = state.graph.nodeIndex.get(edge.source);
    const b = state.graph.nodeIndex.get(edge.target);
    if (!a || !b) continue;
    const isPath = pathEdges.has(edge.id);
    const isIncident = selected && (edge.source === selected || edge.target === selected);
    const isSelected = selectedEdge === edge.id;
    const dim = selected && !isIncident && !isPath;
    context.globalAlpha = dim ? 0.12 : isPath || isIncident || isSelected ? 0.9 : 0.32;
    context.strokeStyle = isPath || isSelected ? "#a56aff" : isIncident ? "#9147ff" : "rgba(150, 140, 170, 0.9)";
    context.lineWidth = (isPath || isSelected ? 2.2 : isIncident ? 1.5 : 0.8) / view.scale;
    context.setLineDash(edge.relation_class === "hypothesis" ? [4 / view.scale, 4 / view.scale] : []);
    context.beginPath();
    context.moveTo(a.x, a.y);
    context.lineTo(b.x, b.y);
    context.stroke();
    context.setLineDash([]);

    if (view.scale > 0.55) {
      const angle = Math.atan2(b.y - a.y, b.x - a.x);
      const radius = nodeRadius(b) + 3;
      const tipX = b.x - Math.cos(angle) * radius;
      const tipY = b.y - Math.sin(angle) * radius;
      const size = 4 / view.scale;
      context.beginPath();
      context.moveTo(tipX, tipY);
      context.lineTo(tipX - Math.cos(angle - 0.45) * size, tipY - Math.sin(angle - 0.45) * size);
      context.lineTo(tipX - Math.cos(angle + 0.45) * size, tipY - Math.sin(angle + 0.45) * size);
      context.closePath();
      context.fillStyle = isPath || isSelected || isIncident ? "#a56aff" : "rgba(150, 140, 170, 0.9)";
      context.fill();
    }
  }
  context.globalAlpha = 1;

  for (const node of nodes) {
    const radius = nodeRadius(node);
    const dim = selected && !neighborIds.has(node.id) && !pathNodes.has(node.id);
    const isSelected = selected === node.id;
    const isPath = pathNodes.has(node.id);
    const isHovered = view.hovered === node.id;
    context.globalAlpha = dim ? 0.22 : 1;
    context.beginPath();
    context.arc(node.x, node.y, radius + (isHovered ? 1.5 : 0), 0, Math.PI * 2);
    context.fillStyle = colorFor(node.type);
    context.fill();
    if (isSelected || isPath) {
      context.strokeStyle = isPath ? "#f4f0fa" : "#ffffff";
      context.lineWidth = 2 / view.scale;
      context.stroke();
    } else if (isHovered) {
      context.strokeStyle = "rgba(255,255,255,0.55)";
      context.lineWidth = 1.2 / view.scale;
      context.stroke();
    }
  }
  context.globalAlpha = 1;

  if (view.scale > 0.62 && nodes.length <= 180) {
    context.font = `${11 / view.scale}px "JetBrains Mono", "SFMono-Regular", Consolas, monospace`;
    context.textAlign = "center";
    context.textBaseline = "bottom";
    for (const node of nodes) {
      const dim = selected && !neighborIds.has(node.id) && !pathNodes.has(node.id);
      if (dim) continue;
      const label = String(node.value);
      context.fillStyle = "rgba(228, 220, 240, 0.82)";
      context.fillText(label.length > 30 ? `${label.slice(0, 28)}…` : label, node.x, node.y - nodeRadius(node) - 5);
    }
  }
  context.restore();

  $("graph-meta").textContent = `${nodes.length} ${nodes.length === 1 ? "node" : "nodes"} · ${edges.length} ${edges.length === 1 ? "edge" : "edges"}${state.graph.truncated ? " · node cap reached" : ""}`;
  updateHint();
}

function updateHint() {
  const hint = $("graph-hint");
  if (!hint) return;
  if (state.graphFilters.pathMode) {
    hint.textContent = state.graphFilters.pathStart
      ? "Path mode: select the destination node."
      : "Path mode: select the starting node.";
  } else if (view.selected) {
    hint.textContent = "Drag a node to reposition · scroll to zoom · click the background to clear selection.";
  } else {
    hint.textContent = "Scroll to zoom · drag background to pan · drag a node to reposition · click a node or edge.";
  }
}

function screenPoint(event) {
  const canvas = $("graph");
  const rect = canvas.getBoundingClientRect();
  return {
    x: (event.clientX - rect.left - view.x) / view.scale,
    y: (event.clientY - rect.top - view.y) / view.scale,
  };
}

function nodeAt(point) {
  const { nodes } = visible();
  let best = null;
  let bestDistance = Infinity;
  for (const node of nodes) {
    const distance = Math.hypot(node.x - point.x, node.y - point.y);
    if (distance < bestDistance) {
      bestDistance = distance;
      best = node;
    }
  }
  return best && bestDistance <= nodeRadius(best) + 8 / view.scale ? best : null;
}

function edgeAt(point) {
  const { edges } = visible();
  let best = null;
  let bestDistance = Infinity;
  for (const edge of edges) {
    const a = state.graph.nodeIndex.get(edge.source);
    const b = state.graph.nodeIndex.get(edge.target);
    if (!a || !b) continue;
    const distance = distanceToSegment(point, a, b);
    if (distance < bestDistance) {
      bestDistance = distance;
      best = edge;
    }
  }
  return best && bestDistance <= 7 / view.scale ? best : null;
}

function distanceToSegment(point, a, b) {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const length = dx * dx + dy * dy;
  if (!length) return Math.hypot(point.x - a.x, point.y - a.y);
  let t = ((point.x - a.x) * dx + (point.y - a.y) * dy) / length;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(point.x - (a.x + t * dx), point.y - (a.y + t * dy));
}

function selectNode(node, { center = false } = {}) {
  view.selected = node.id;
  view.selectedEdge = null;
  view.path = null;
  draw();
  if (center) centerOn(node);
  showNodeInspector(node);
}

function selectEdge(edge) {
  view.selected = null;
  view.selectedEdge = edge.id;
  view.path = null;
  draw();
  showEdgeInspector(edge);
}

function clearSelection() {
  view.selected = null;
  view.selectedEdge = null;
  view.path = null;
  view.hovered = null;
  $("graph-detail").hidden = true;
  draw();
}

function centerOn(node) {
  const canvas = $("graph");
  if (!canvas) return;
  const width = canvas.clientWidth || 800;
  const height = canvas.clientHeight || 500;
  view.x = width / 2 - node.x * view.scale;
  view.y = height / 2 - node.y * view.scale;
  draw();
}

function zoomBy(factor, anchor = null) {
  const canvas = $("graph");
  if (!canvas) return;
  const width = canvas.clientWidth || 800;
  const height = canvas.clientHeight || 500;
  const point = anchor || { x: width / 2, y: height / 2 };
  const next = Math.max(0.12, Math.min(3.5, view.scale * factor));
  view.x = point.x - ((point.x - view.x) / view.scale) * next;
  view.y = point.y - ((point.y - view.y) / view.scale) * next;
  view.scale = next;
  draw();
}

function showNodeInspector(node) {
  const inspector = $("graph-detail");
  clear(inspector);
  inspector.appendChild(el("h3", { text: node.value }));
  inspector.appendChild(el("div", { class: "inspector-sub", text: `${node.type} · ${shortId(node.id)} · degree ${node.degree}` }));

  const edges = (state.graph.adjacency.get(node.id) || []).filter((edge) => {
    const other = edge.source === node.id ? edge.target : edge.source;
    const otherNode = state.graph.nodeIndex.get(other);
    return otherNode && !state.graphFilters.hidden.has(otherNode.type);
  });
  const section = el("div", { class: "inspector-section" }, [el("h4", { text: `Connections (${edges.length})` })]);
  const list = el("div", { class: "inspector-list" });
  if (!edges.length) list.appendChild(el("div", { class: "inspector-empty", text: "No visible evidence-backed edges." }));
  for (const edge of edges.slice(0, 30)) {
    const otherId = edge.source === node.id ? edge.target : edge.source;
    const other = state.graph.nodeIndex.get(otherId);
    const item = el("div", { class: "inspector-item" }, [
      el("div", {}, [
        el("div", { class: "mono", text: `${edge.relationship} → ${other ? other.value : shortId(otherId)}` }),
        el("div", { class: "inspector-empty", text: `${other ? other.type : "entity"} · confidence ${Number(edge.confidence).toFixed(2)}` }),
        el("button", { type: "button", text: "View evidence" }),
      ]),
    ]);
    item.querySelector("button").addEventListener("click", () => viewEvidence(edge.evidence_id));
    list.appendChild(item);
  }
  section.appendChild(list);
  inspector.appendChild(section);

  const actions = el("div", { class: "detail-actions" });
  const copy = el("button", { class: "btn small", type: "button" }, [icon("copy"), el("span", { text: "Copy value" })]);
  copy.addEventListener("click", () => navigator.clipboard?.writeText(node.value).then(() => toast("Entity value copied.", "ok", 2000)).catch(() => toast("Copy failed.", "error")));
  actions.appendChild(copy);
  const center = el("button", { class: "btn small", type: "button" }, [icon("target"), el("span", { text: "Center" })]);
  center.addEventListener("click", () => centerOn(node));
  actions.appendChild(center);
  inspector.appendChild(actions);
  inspector.hidden = false;
}

function showEdgeInspector(edge) {
  const inspector = $("graph-detail");
  clear(inspector);
  const source = state.graph.nodeIndex.get(edge.source);
  const target = state.graph.nodeIndex.get(edge.target);
  inspector.appendChild(el("h3", { text: edge.relationship }));
  inspector.appendChild(
    el("div", { class: "inspector-sub", text: `${source ? `${source.type}:${source.value}` : shortId(edge.source)} → ${target ? `${target.type}:${target.value}` : shortId(edge.target)}` }),
  );
  const section = el("div", { class: "inspector-section" }, [
    el("h4", { text: "Relationship evidence" }),
    el("div", { class: "inspector-list" }, [
      el("div", { class: "inspector-item" }, [
        el("div", {}, [
          el("div", { class: "mono", text: `confidence ${Number(edge.confidence).toFixed(2)}` }),
          el("div", { class: "inspector-empty", text: `evidence ${shortId(edge.evidence_id)}` }),
          el("button", { type: "button", text: "Open supporting evidence" }),
        ]),
      ]),
    ]),
  ]);
  section.querySelector("button").addEventListener("click", () => viewEvidence(edge.evidence_id));
  inspector.appendChild(section);
  inspector.hidden = false;
}

async function viewEvidence(evidenceId) {
  const { showEvidenceDetail } = await import("./detail.js");
  await showEvidenceDetail(evidenceId);
}

function pathBetween(startId, endId) {
  const { edges } = visible();
  const adjacency = new Map();
  for (const edge of edges) {
    if (!adjacency.has(edge.source)) adjacency.set(edge.source, []);
    if (!adjacency.has(edge.target)) adjacency.set(edge.target, []);
    adjacency.get(edge.source).push({ id: edge.target, edge });
    adjacency.get(edge.target).push({ id: edge.source, edge });
  }
  const queue = [startId];
  const previous = new Map([[startId, null]]);
  while (queue.length) {
    const current = queue.shift();
    if (current === endId) break;
    for (const next of adjacency.get(current) || []) {
      if (previous.has(next.id)) continue;
      previous.set(next.id, { id: current, edge: next.edge });
      queue.push(next.id);
    }
  }
  if (!previous.has(endId)) return null;
  const nodes = new Set([endId]);
  const pathEdges = new Set();
  let cursor = endId;
  while (cursor !== startId) {
    const step = previous.get(cursor);
    if (!step) break;
    pathEdges.add(step.edge.id);
    nodes.add(step.id);
    cursor = step.id;
  }
  return { nodes, edges: pathEdges };
}

function renderLegend() {
  const legend = $("graph-legend");
  clear(legend);
  if (!state.graph) return;
  const counts = new Map();
  for (const node of state.graph.nodes) counts.set(node.type, (counts.get(node.type) || 0) + 1);
  for (const type of [...counts.keys()].sort()) {
    const hidden = state.graphFilters.hidden.has(type);
    const button = el("button", { type: "button", "aria-pressed": hidden ? "false" : "true", title: `Toggle ${type}` }, [
      el("i", { "aria-hidden": "true" }),
      document.createTextNode(`${type} ${counts.get(type)}`),
    ]);
    button.querySelector("i").style.background = colorFor(type);
    button.addEventListener("click", () => {
      if (state.graphFilters.hidden.has(type)) state.graphFilters.hidden.delete(type);
      else state.graphFilters.hidden.add(type);
      renderLegend();
      draw();
    });
    legend.appendChild(button);
  }
}

function renderRelationshipFilter() {
  const select = $("graph-relationship");
  const selected = select.value;
  clear(select);
  select.appendChild(el("option", { value: "", text: "All relationships" }));
  const values = [...new Set((state.graph?.edges || []).map((edge) => edge.relationship))].sort();
  for (const value of values) select.appendChild(el("option", { value, text: value }));
  select.value = values.includes(selected) ? selected : "";
}

export async function focusEntity(entity) {
  await loadGraph();
  if (!state.graph) return;
  const node =
    state.graph.nodeIndex.get(entity.id) ||
    state.graph.nodes.find((item) => item.type === entity.type && item.value === entity.value);
  if (!node) {
    toast("This entity is not present in the current graph.", "warn");
    return;
  }
  if (state.graphFilters.hidden.has(node.type)) {
    state.graphFilters.hidden.delete(node.type);
    renderLegend();
  }
  if (state.graphFilters.relationship) {
    state.graphFilters.relationship = "";
    $("graph-relationship").value = "";
  }
  view.scale = Math.max(view.scale, 0.9);
  selectNode(node, { center: true });
}

function searchNode(query) {
  const text = query.trim().toLowerCase();
  if (!text || !state.graph) return;
  const node = state.graph.nodes.find(
    (item) => String(item.value).toLowerCase().includes(text) || `${item.type}:${item.value}`.toLowerCase().includes(text),
  );
  if (!node) {
    toast("No entity matches that search.", "warn", 2600);
    return;
  }
  focusEntity(node);
}

export function bindGraph() {
  const canvas = $("graph");
  if (!canvas) return;
  const shell = $("graph-shell");
  if (shell && typeof ResizeObserver !== "undefined") {
    if (shellObserver) shellObserver.disconnect();
    shellObserver = new ResizeObserver(() => {
      resizeCanvas();
      draw();
    });
    shellObserver.observe(shell);
  } else {
    window.addEventListener("resize", () => {
      resizeCanvas();
      draw();
    });
  }
  window.addEventListener("umbra:tab", (event) => {
    if (event.detail?.name !== "graph") return;
    requestAnimationFrame(() => {
      resizeCanvas();
      if (!view.initialized) fitGraph();
      draw();
    });
  });

  canvas.addEventListener("wheel", (event) => {
    event.preventDefault();
    const rect = canvas.getBoundingClientRect();
    zoomBy(event.deltaY < 0 ? 1.12 : 0.89, { x: event.clientX - rect.left, y: event.clientY - rect.top });
  }, { passive: false });

  canvas.addEventListener("pointerdown", (event) => {
    const point = screenPoint(event);
    const node = nodeAt(point);
    view.dragging = true;
    view.moved = false;
    view.lastX = event.clientX;
    view.lastY = event.clientY;
    if (node) {
      view.nodeDrag = node;
      node.dragStartX = node.x;
      node.dragStartY = node.y;
      canvas.classList.add("dragging");
    } else {
      view.nodeDrag = null;
      canvas.classList.add("dragging");
    }
    try {
      canvas.setPointerCapture(event.pointerId);
    } catch (_) {
      /* synthetic or interrupted pointer events may not be capturable */
    }
  });

  canvas.addEventListener("pointermove", (event) => {
    if (!view.dragging) {
      const node = nodeAt(screenPoint(event));
      if ((node?.id || null) !== view.hovered) {
        view.hovered = node?.id || null;
        canvas.classList.toggle("node-hover", Boolean(node));
        draw();
      }
      return;
    }
    const dx = event.clientX - view.lastX;
    const dy = event.clientY - view.lastY;
    if (Math.abs(dx) + Math.abs(dy) > 3) view.moved = true;
    if (view.nodeDrag) {
      view.nodeDrag.x += dx / view.scale;
      view.nodeDrag.y += dy / view.scale;
    } else {
      view.x += dx;
      view.y += dy;
    }
    view.lastX = event.clientX;
    view.lastY = event.clientY;
    draw();
  });

  canvas.addEventListener("pointerup", (event) => {
    view.dragging = false;
    canvas.classList.remove("dragging");
    try {
      canvas.releasePointerCapture(event.pointerId);
    } catch (_) {
      /* pointer capture may already be released */
    }
    if (view.moved) {
      view.nodeDrag = null;
      return;
    }
    const point = screenPoint(event);
    const node = nodeAt(point);
    if (node) {
      if (state.graphFilters.pathMode) {
        handlePathSelection(node);
        return;
      }
      selectNode(node);
      view.nodeDrag = null;
      return;
    }
    const edge = edgeAt(point);
    if (edge) {
      selectEdge(edge);
      view.nodeDrag = null;
      return;
    }
    clearSelection();
    view.nodeDrag = null;
  });

  canvas.addEventListener("pointerleave", () => {
    if (!view.dragging && view.hovered) {
      view.hovered = null;
      canvas.classList.remove("node-hover");
      draw();
    }
  });

  canvas.addEventListener("keydown", (event) => {
    if (event.key === "+" || event.key === "=") {
      event.preventDefault();
      zoomBy(1.15);
    } else if (event.key === "-") {
      event.preventDefault();
      zoomBy(0.87);
    } else if (event.key === "0") {
      event.preventDefault();
      fitGraph();
      draw();
    } else if (event.key === "Escape") {
      clearSelection();
    }
  });

  $("graph-zoom-in").addEventListener("click", () => zoomBy(1.18));
  $("graph-zoom-out").addEventListener("click", () => zoomBy(0.85));
  $("graph-fit").addEventListener("click", () => {
    fitGraph();
    draw();
  });
  $("graph-center").addEventListener("click", () => {
    if (view.selected && state.graph) {
      const node = state.graph.nodeIndex.get(view.selected);
      if (node) centerOn(node);
    } else {
      fitGraph();
      draw();
    }
  });

  $("graph-path").addEventListener("click", () => {
    const active = !state.graphFilters.pathMode;
    state.graphFilters.pathMode = active;
    state.graphFilters.pathStart = null;
    $("graph-path").setAttribute("aria-pressed", active ? "true" : "false");
    if (!active) view.path = null;
    draw();
  });

  $("graph-relationship").addEventListener("change", () => {
    state.graphFilters.relationship = $("graph-relationship").value;
    view.path = null;
    draw();
  });

  $("graph-search").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      searchNode($("graph-search").value);
    }
  });
}

function handlePathSelection(node) {
  if (!state.graphFilters.pathStart) {
    state.graphFilters.pathStart = node.id;
    view.selected = node.id;
    view.path = null;
    draw();
    showNodeInspector(node);
    return;
  }
  if (state.graphFilters.pathStart === node.id) {
    state.graphFilters.pathStart = null;
    draw();
    return;
  }
  const result = pathBetween(state.graphFilters.pathStart, node.id);
  if (!result) {
    toast("No visible evidence-backed path connects those entities.", "warn");
    state.graphFilters.pathStart = null;
    draw();
    return;
  }
  view.path = result;
  view.selected = null;
  view.selectedEdge = null;
  state.graphFilters.pathMode = false;
  state.graphFilters.pathStart = null;
  $("graph-path").setAttribute("aria-pressed", "false");
  draw();
  const inspector = $("graph-detail");
  clear(inspector);
  inspector.appendChild(el("h3", { text: "Evidence-backed path" }));
  inspector.appendChild(el("div", { class: "inspector-sub", text: `${result.nodes.size} ${result.nodes.size === 1 ? "entity" : "entities"} · ${result.edges.size} ${result.edges.size === 1 ? "relationship" : "relationships"}` }));
  const list = el("div", { class: "inspector-list" });
  const edges = visible().edges.filter((edge) => result.edges.has(edge.id));
  for (const edge of edges) {
    const source = state.graph.nodeIndex.get(edge.source);
    const target = state.graph.nodeIndex.get(edge.target);
    list.appendChild(
      el("div", { class: "inspector-item" }, [
        el("div", {}, [
          el("div", { class: "mono", text: `${source?.value || shortId(edge.source)} → ${target?.value || shortId(edge.target)}` }),
          el("div", { class: "inspector-empty", text: edge.relationship }),
        ]),
      ]),
    );
  }
  inspector.appendChild(list);
  const clearButton = el("button", { class: "btn small mt", type: "button", text: "Clear path" });
  clearButton.addEventListener("click", () => {
    view.path = null;
    inspector.hidden = true;
    draw();
  });
  inspector.appendChild(clearButton);
  inspector.hidden = false;
}
