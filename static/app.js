let currentFilter = "open";

const ROLE_COLORS = {
  cloud: "#0284c7",
  router: "#2563eb",
  l3switch: "#4f46e5",
  server: "#059669",
  endpoint: "#475569",
  wireless: "#7c3aed",
  iot: "#d97706",
};

const STATUS_COLORS = {
  ok: "#16a34a",
  low: "#0284c7",
  medium: "#d97706",
  high: "#ea580c",
  critical: "#dc2626",
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), 2800);
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || "Request failed");
  }
  return res.json();
}

const ROLE_ICONS = {
  cloud: `<path d="M5 10a3 3 0 0 1 2.8-2.9A4 4 0 0 1 15 6.5a2.6 2.6 0 0 1 .4 5.1H5.6A2 2 0 0 1 5 10Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/>`,
  router: `<circle cx="9.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M6.5 8.5h6M9.5 5.5v6M7.5 6.5l4 4M11.5 6.5l-4 4" stroke="currentColor" stroke-width="1" stroke-linecap="round"/>`,
  l3switch: `<rect x="3" y="5" width="13" height="7" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M6 7.5h7M6 9.5h7" stroke="currentColor" stroke-width="1.15" stroke-linecap="round"/>`,
  server: `<rect x="4" y="3" width="11" height="4.5" rx="1" fill="none" stroke="currentColor" stroke-width="1.3"/><rect x="4" y="9" width="11" height="4.5" rx="1" fill="none" stroke="currentColor" stroke-width="1.3"/><circle cx="6.5" cy="5.25" r="0.8" fill="currentColor"/><circle cx="6.5" cy="11.25" r="0.8" fill="currentColor"/>`,
  endpoint: `<rect x="3.5" y="4" width="12" height="7.5" rx="1" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M7 13.5h5M9.5 11.5v2" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>`,
  wireless: `<path d="M4.5 7.5a7 7 0 0 1 10 0M6.8 9.8a3.8 3.8 0 0 1 5.4 0" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/><circle cx="9.5" cy="12.2" r="1" fill="currentColor"/>`,
  iot: `<rect x="6" y="6" width="7" height="7" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 3.5v2M11 3.5v2M8 13.5v2M11 13.5v2M3.5 8h2M3.5 11h2M13.5 8h2M13.5 11h2" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/>`,
};

function renderTopology(data) {
  const svg = document.getElementById("topology-svg");
  const nodeMap = {};
  data.nodes.forEach((n) => (nodeMap[n.id] = n));

  const defs = `
    <defs>
      <pattern id="topo-grid" width="24" height="24" patternUnits="userSpaceOnUse">
        <circle cx="1" cy="1" r="1" fill="#d3dce9" />
      </pattern>
      <linearGradient id="node-grad-ok" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#ffffff" />
        <stop offset="100%" stop-color="#f8fafc" />
      </linearGradient>
      <linearGradient id="node-grad-crit" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#fff1f2" />
        <stop offset="100%" stop-color="#ffe4e6" />
      </linearGradient>
      <linearGradient id="node-grad-high" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#fff7ed" />
        <stop offset="100%" stop-color="#ffedd5" />
      </linearGradient>
      <filter id="soft-shadow" x="-15%" y="-15%" width="130%" height="140%">
        <feDropShadow dx="0" dy="3" stdDeviation="3.5" flood-color="#0f172a" flood-opacity="0.1" />
      </filter>
    </defs>
    <rect width="1140" height="570" fill="url(#topo-grid)" rx="8" />
  `;

  const zones = [
    { x: 538, y: 14, w: 374, h: 100, label: "INTERNET / ISP ZONE", stroke: "#0284c7", fill: "rgba(2,132,199,0.06)" },
    { x: 20, y: 236, w: 262, h: 316, label: "DATA CENTER (VLAN 50)", stroke: "#059669", fill: "rgba(5,150,105,0.06)" },
    { x: 298, y: 146, w: 636, h: 406, label: "HEADQUARTERS · WI-FI & IOT SEGMENTS", stroke: "#4f46e5", fill: "rgba(79,70,229,0.05)" },
    { x: 954, y: 236, w: 164, h: 316, label: "BRANCH CAMPUS", stroke: "#d97706", fill: "rgba(217,119,6,0.06)" },
  ];

  const zonesSvg = zones
    .map(
      (z) => `
      <g>
        <rect x="${z.x}" y="${z.y}" width="${z.w}" height="${z.h}" rx="12" fill="${z.fill}" stroke="${z.stroke}" stroke-opacity="0.45" stroke-width="1.3" stroke-dasharray="5 4" />
        <text x="${z.x + 12}" y="${z.y + 17}" fill="${z.stroke}" font-size="9.5" font-weight="700" letter-spacing="0.06em">${escapeHtml(z.label)}</text>
      </g>`
    )
    .join("");

  const linksSvg = data.links
    .map((l) => {
      const a = nodeMap[l.from];
      const b = nodeMap[l.to];
      if (!a || !b) return "";
      const isBad = l.status === "critical" || l.status === "high";
      const isWan = l.label.includes("PPP");
      const stroke = isBad ? STATUS_COLORS[l.status] : isWan ? "#d97706" : "#94a3b8";
      const dash = isBad ? 'stroke-dasharray="7 4"' : isWan ? 'stroke-dasharray="5 3"' : "";
      const mx = (a.x + b.x) / 2;
      const my = l.label === "NAT / PAT" ? 130 : (a.y + b.y) / 2;
      const labelW = Math.max(36, l.label.length * 5.9 + 12);
      return `
        <g>
          <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${stroke}" stroke-width="${isBad ? 3 : isWan ? 2.4 : 1.9}" ${dash} stroke-linecap="round" />
          <rect x="${mx - labelW / 2}" y="${my - 8}" width="${labelW}" height="15" rx="7.5" fill="#ffffff" stroke="${isBad ? stroke : '#cbd5e1'}" stroke-width="1" />
          <text x="${mx}" y="${my + 3}" fill="${isBad ? '#b91c1c' : isWan ? '#b45309' : '#334155'}" font-size="8.6" font-weight="700" text-anchor="middle">${escapeHtml(l.label)}</text>
        </g>
      `;
    })
    .join("");

  const nodesSvg = data.nodes
    .map((n) => {
      const stColor = STATUS_COLORS[n.status] || "#22c55e";
      const isBad = n.status === "critical" || n.status === "high";
      const ringColor = n.status === "ok" ? ROLE_COLORS[n.role] || "#64748b" : stColor;
      const fill = n.status === "critical" ? "url(#node-grad-crit)" : n.status === "high" ? "url(#node-grad-high)" : "url(#node-grad-ok)";
      const w = 112;
      const h = 48;
      const icon = ROLE_ICONS[n.role] || ROLE_ICONS.endpoint;
      const pulse = isBad
        ? `<rect class="pulse-alert" x="${n.x - w / 2 - 4}" y="${n.y - h / 2 - 4}" width="${w + 8}" height="${h + 8}" rx="12" fill="none" stroke="${stColor}" stroke-width="2" />`
        : "";
      const badge = n.fault_count > 0
        ? `<circle cx="${n.x + w / 2 - 2}" cy="${n.y - h / 2 + 2}" r="10.5" fill="${stColor}" stroke="#0b1120" stroke-width="1.5" />
           <text x="${n.x + w / 2 - 2}" y="${n.y - h / 2 + 5.5}" fill="#0b1120" font-size="10" font-weight="800" text-anchor="middle">${n.fault_count}</text>`
        : "";
      return `
        <g class="topo-node" filter="url(#soft-shadow)">
          <title>${escapeHtml(n.label)} | IP: ${escapeHtml(n.ip)} | Status: ${escapeHtml(n.status.toUpperCase())}${n.fault_count ? ` (${n.fault_count} fault(s))` : ""}</title>
          ${pulse}
          <rect x="${n.x - w / 2}" y="${n.y - h / 2}" width="${w}" height="${h}" rx="9" fill="${fill}" stroke="${ringColor}" stroke-width="${isBad ? 2.4 : 1.5}" />
          <g transform="translate(${n.x - w / 2 + 8}, ${n.y - 11})" color="${ringColor}">${icon}</g>
          <circle cx="${n.x + w / 2 - 12}" cy="${n.y - h / 2 + 12}" r="3.8" fill="${stColor}" />
          <text x="${n.x + 8}" y="${n.y - 4}" fill="#0f172a" font-size="10.3" font-weight="700" text-anchor="middle">${escapeHtml(n.label)}</text>
          <text x="${n.x + 8}" y="${n.y + 12}" fill="#64748b" font-size="8.6" font-family="Cascadia Code, Consolas, monospace" text-anchor="middle">${escapeHtml(n.ip)}</text>
          ${badge}
        </g>
      `;
    })
    .join("");

  svg.innerHTML = defs + zonesSvg + linksSvg + nodesSvg;

  const tbody = document.getElementById("subnet-table-body");
  tbody.innerHTML = (data.subnets || [])
    .map(
      (s) => `
      <tr>
        <td><strong>${escapeHtml(s.segment)}</strong></td>
        <td><code>${escapeHtml(s.subnet)}</code></td>
        <td><code>${escapeHtml(s.gateway)}</code></td>
        <td>${escapeHtml(s.protocol)}</td>
        <td><span class="badge badge-week">${escapeHtml(s.layer)}</span></td>
      </tr>`
    )
    .join("");
  const wrap = tbody.closest(".table-wrap");
  if (wrap) wrap.scrollLeft = 0;
}

function renderStatus(status) {
  const healthEl = document.getElementById("kpi-health");
  const barEl = document.getElementById("health-bar");
  const dot = document.getElementById("status-dot");
  const score = status.health_score;

  healthEl.textContent = `${score}%`;
  barEl.style.width = `${score}%`;

  healthEl.classList.remove("health-ok", "health-warn", "health-crit");
  if (score >= 85) {
    healthEl.classList.add("health-ok");
    barEl.style.background = "#22c55e";
    dot.classList.remove("alert");
  } else if (score >= 55) {
    healthEl.classList.add("health-warn");
    barEl.style.background = "#f97316";
    dot.classList.add("alert");
  } else {
    healthEl.classList.add("health-crit");
    barEl.style.background = "#ef4444";
    dot.classList.add("alert");
  }

  document.getElementById("kpi-open").textContent = status.open_incidents;
  const tabCount = document.getElementById("tab-open-count");
  if (tabCount) tabCount.textContent = status.open_incidents;
  const sc = status.severity_counts || {};
  document.getElementById("kpi-severity-breakdown").textContent =
    `${sc.critical || 0} critical · ${sc.high || 0} high · ${sc.medium || 0} medium`;

  document.getElementById("kpi-baselines").textContent = status.baselines_loaded.length;
  document.getElementById("kpi-baseline-names").textContent = status.baselines_loaded.join(", ") || "None";

  const pill = document.getElementById("syslog-pill");
  if (status.syslog_udp_port) {
    pill.textContent = `Syslog UDP: Listening on: ${status.syslog_udp_port}`;
    pill.style.color = "#15803d";
    pill.style.background = "#dcfce7";
    pill.style.borderColor = "#86efac";
  } else {
    pill.textContent = "Syslog UDP: Off";
  }

  const select = document.getElementById("baseline-select");
  const currentVal = select.value;
  select.innerHTML = `<option value="">Auto-match baseline</option>` +
    status.baselines_loaded.map((b) => `<option value="${escapeHtml(b)}">Compare vs ${escapeHtml(b)}</option>`).join("");
  select.value = currentVal;
}

let allScenarios = [];
let scenarioSevFilter = "";
let scenarioSearch = "";

function renderScenarios(scenarios) {
  allScenarios = scenarios || allScenarios;
  const el = document.getElementById("scenario-list");
  const filtered = allScenarios.filter((s) => {
    const matchSev = !scenarioSevFilter || s.severity === scenarioSevFilter;
    const q = scenarioSearch.toLowerCase();
    const matchText = !q || s.title.toLowerCase().includes(q) || s.ticket.toLowerCase().includes(q) || s.week.toLowerCase().includes(q);
    return matchSev && matchText;
  });

  if (!filtered.length) {
    el.innerHTML = `<div class="empty-state" style="grid-column:1/-1;">No matching scenarios found.</div>`;
    return;
  }

  el.innerHTML = filtered
    .map(
      (s) => `
      <div class="scenario-item">
        <div class="scenario-main">
          <div class="scenario-top">
            <span class="scenario-title">${escapeHtml(s.title)}</span>
            <span class="badge badge-${escapeHtml(s.severity)}">${escapeHtml(s.severity)}</span>
            <span class="badge badge-week">${escapeHtml(s.week)}</span>
            <span class="badge badge-week">${escapeHtml(s.baseline_device)}</span>
          </div>
          <p class="scenario-ticket">${escapeHtml(s.ticket)}</p>
        </div>
        <div class="scenario-footer">
          <button class="btn btn-primary btn-sm" onclick="injectScenario('${escapeHtml(s.id)}')">Inject Fault</button>
        </div>
      </div>`
    )
    .join("");
}

function renderIncidents(incidents) {
  const el = document.getElementById("incidents-list");
  if (!incidents.length) {
    el.innerHTML = `<div class="empty-state">No ${currentFilter || ""} incidents found. Inject an Incident Card above or paste Cisco Packet Tracer output to run automated fault detection.</div>`;
    return;
  }

  el.innerHTML = incidents
    .map((inc) => {
      const fixCli = (inc.remediation_cli || []).join("\n");
      const verifyCli = (inc.verify_cli || []).join("\n");
      const isResolved = inc.status === "resolved";
      return `
        <article class="incident-card sev-${escapeHtml(inc.severity)} ${isResolved ? "resolved" : ""}">
          <div class="incident-head">
            <div>
              <h3 class="incident-title">${escapeHtml(inc.title)}</h3>
              <div class="incident-meta">
                <span class="badge badge-${isResolved ? "ok" : escapeHtml(inc.severity)}">${isResolved ? "resolved" : escapeHtml(inc.severity)}</span>
                <span><strong>Device:</strong> ${escapeHtml(inc.device)}</span>
                <span><strong>Rule:</strong> <code>${escapeHtml(inc.rule_id)}</code></span>
                <span><strong>Category:</strong> ${escapeHtml(inc.category)}</span>
                ${inc.week_ref ? `<span class="badge badge-week">${escapeHtml(inc.week_ref)}</span>` : ""}
              </div>
            </div>
            <div>
              ${
                isResolved
                  ? `<span class="badge badge-ok">Closed</span>`
                  : `<button class="btn btn-secondary btn-sm" onclick="resolveIncident(${inc.id})">Mark Resolved</button>`
              }
            </div>
          </div>
          <p style="margin:8px 0 0;font-size:0.82rem;color:#334155;">${escapeHtml(inc.description)}</p>
          <p style="margin:4px 0 0;font-size:0.75rem;color:#64748b;"><strong>Evidence:</strong> <code>${escapeHtml(inc.evidence)}</code></p>
          <div class="incident-body">
            <div class="code-box">
              <div class="code-box-head">
                <span>Suggested Cisco IOS Remediation</span>
                <button class="btn btn-secondary btn-sm" data-cli="${escapeHtml(fixCli)}" onclick="copyCli(this)">Copy CLI</button>
              </div>
              <pre>${escapeHtml(fixCli)}</pre>
            </div>
            <div class="code-box">
              <div class="code-box-head">
                <span>Verification Commands</span>
              </div>
              <pre>${escapeHtml(verifyCli)}</pre>
            </div>
          </div>
        </article>
      `;
    })
    .join("");
}

function renderSyslog(events) {
  document.getElementById("kpi-syslog").textContent = events.length;
  const el = document.getElementById("syslog-list");
  if (!events.length) {
    el.innerHTML = `<div class="empty-state">No syslog events received yet.</div>`;
    return;
  }
  el.innerHTML = events
    .map(
      (ev) => `
      <div class="syslog-row">
        <div class="syslog-meta">${escapeHtml(ev.received_at)} · ${escapeHtml(ev.source_ip)} · ${escapeHtml(ev.facility || "SYSLOG")}-${escapeHtml(ev.mnemonic || "INFO")}</div>
        <div>${escapeHtml(ev.raw)}</div>
      </div>`
    )
    .join("");
}

async function refreshAll() {
  const [status, topo, incidents, syslog] = await Promise.all([
    api("/api/status"),
    api("/api/topology"),
    api(`/api/incidents${currentFilter ? `?status=${currentFilter}` : ""}`),
    api("/api/syslog"),
  ]);
  renderStatus(status);
  renderTopology(topo);
  renderIncidents(incidents.incidents);
  renderSyslog(syslog.events);
}

async function injectScenario(id) {
  try {
    const res = await api("/api/scenarios/inject", {
      method: "POST",
      body: JSON.stringify({ id }),
    });
    showToast(`Detected ${res.fault_count} fault(s) from "${res.scenario.title}"`);
    currentFilter = "open";
    document.querySelectorAll(".tab[data-filter]").forEach((t) => t.classList.toggle("active", t.dataset.filter === "open"));
    await refreshAll();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
}

async function resolveIncident(id) {
  await api(`/api/incidents/${id}/resolve`, { method: "POST" });
  showToast(`Incident #${id} marked resolved`);
  await refreshAll();
}

async function copyCli(btn) {
  const text = btn.getAttribute("data-cli") || "";
  await navigator.clipboard.writeText(text);
  showToast("Remediation CLI copied to clipboard");
}

document.getElementById("refresh-btn").addEventListener("click", refreshAll);

document.getElementById("resolve-all-btn").addEventListener("click", async () => {
  const res = await api("/api/incidents/resolve-all", { method: "POST" });
  showToast(`Resolved ${res.resolved_count} incident(s)`);
  await refreshAll();
});

document.getElementById("analyze-btn").addEventListener("click", async () => {
  const text = document.getElementById("analyzer-input").value.trim();
  const baseline_device = document.getElementById("baseline-select").value || null;
  const resultBox = document.getElementById("analyzer-result");
  if (!text) {
    showToast("Paste Cisco Packet Tracer CLI output first");
    return;
  }
  try {
    const res = await api("/api/analyze", {
      method: "POST",
      body: JSON.stringify({ text, baseline_device, source: "packet-tracer-paste" }),
    });
    resultBox.classList.remove("hidden");
    resultBox.innerHTML = `
      <strong>Analysis Complete:</strong> Device <code>${escapeHtml(res.device)}</code>
      ${res.baseline_matched ? `(compared against baseline <code>${escapeHtml(res.baseline_matched)}</code>)` : "(no baseline matched)"} —
      <strong>${res.fault_count} fault(s)</strong> found · Health Score: <strong>${res.health_score}%</strong>
    `;
    showToast(`Scan finished: ${res.fault_count} fault(s) detected`);
    await refreshAll();
  } catch (err) {
    showToast(`Analyze error: ${err.message}`);
  }
});

document.getElementById("config-file-input").addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById("analyzer-input").value = reader.result;
    showToast(`Loaded ${file.name}`);
  };
  reader.readAsText(file);
});

document.getElementById("syslog-send-btn").addEventListener("click", async () => {
  const input = document.getElementById("syslog-test-input");
  const message = input.value.trim();
  if (!message) return;
  await api("/api/syslog/ingest", {
    method: "POST",
    body: JSON.stringify({ source_ip: "HQ-DC-R2", message }),
  });
  input.value = "";
  showToast("Syslog event ingested and analyzed");
  await refreshAll();
});

document.getElementById("scenario-search").addEventListener("input", (e) => {
  scenarioSearch = e.target.value.trim();
  renderScenarios();
});

document.querySelectorAll("#scenario-severity-tabs .tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll("#scenario-severity-tabs .tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    scenarioSevFilter = tab.dataset.sev || "";
    renderScenarios();
  });
});

document.querySelectorAll(".tab[data-filter]").forEach((tab) => {
  tab.addEventListener("click", async () => {
    document.querySelectorAll(".tab[data-filter]").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    currentFilter = tab.dataset.filter;
    await refreshAll();
  });
});

let topoZoom = 1;

function applyTopoZoom() {
  const svg = document.getElementById("topology-svg");
  const label = document.getElementById("zoom-level");
  if (!svg) return;
  const pct = `${Math.round(topoZoom * 100)}%`;
  svg.style.width = pct;
  svg.style.height = pct;
  if (label) label.textContent = pct;
}

document.getElementById("zoom-in-btn").addEventListener("click", () => {
  topoZoom = Math.min(2.2, +(topoZoom + 0.15).toFixed(2));
  applyTopoZoom();
});

document.getElementById("zoom-out-btn").addEventListener("click", () => {
  topoZoom = Math.max(0.6, +(topoZoom - 0.15).toFixed(2));
  applyTopoZoom();
});

document.getElementById("zoom-reset-btn").addEventListener("click", () => {
  topoZoom = 1;
  applyTopoZoom();
});

document.getElementById("topology-wrap").addEventListener(
  "wheel",
  (e) => {
    if (!e.ctrlKey) return;
    e.preventDefault();
    const delta = e.deltaY < 0 ? 0.1 : -0.1;
    topoZoom = Math.min(2.2, Math.max(0.6, +(topoZoom + delta).toFixed(2)));
    applyTopoZoom();
  },
  { passive: false }
);

document.querySelectorAll(".view-tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    const view = btn.dataset.view;
    document.querySelectorAll(".view-tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".view-panel").forEach((p) => p.classList.toggle("active", p.id === `view-${view}`));
  });
});

(async function init() {
  const sc = await api("/api/scenarios");
  renderScenarios(sc.scenarios);
  await refreshAll();
})();
