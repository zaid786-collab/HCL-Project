/**
 * NetPulse Lab Analyzer — Client-side interactive dashboard, Chart.js
 * visualizations, live capture polling, PCAP upload, and table filtering.
 */

const CHART_PALETTE = [
  "#22d3ee",
  "#3b82f6",
  "#6366f1",
  "#10b981",
  "#f59e0b",
  "#ec4899",
  "#8b5cf6",
  "#14b8a6",
  "#f97316",
  "#64748b",
];

const chartRegistry = {};

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showAlert(message, type = "info") {
  const area = document.getElementById("globalAlertArea");
  if (!area) return;
  const div = document.createElement("div");
  div.className = `alert alert-${type}`;
  div.innerHTML = `<span>${escapeHtml(message)}</span><button type="button" class="btn btn-secondary" style="padding:0.2rem 0.5rem;font-size:0.75rem;">Dismiss</button>`;
  div.querySelector("button").addEventListener("click", () => div.remove());
  area.innerHTML = "";
  area.appendChild(div);
}

function renderChart(canvasId, config) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || typeof Chart === "undefined") return;
  if (chartRegistry[canvasId]) {
    chartRegistry[canvasId].destroy();
  }
  Chart.defaults.color = "#93a7c6";
  Chart.defaults.borderColor = "rgba(56, 189, 248, 0.12)";
  chartRegistry[canvasId] = new Chart(canvas, config);
}

async function fetchJson(url, options = {}) {
  const resp = await fetch(url, options);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `Request failed (${resp.status})`);
  }
  return data;
}

function updateTopbarCaptureStatus(status) {
  const badge = document.getElementById("captureStatusBadge");
  const text = document.getElementById("captureStatusText");
  if (!badge || !text) return;
  if (status && status.running) {
    badge.classList.add("live");
    text.textContent = `Capturing (${status.packet_count || 0} pkts)`;
  } else {
    badge.classList.remove("live");
    text.textContent = "Capture Idle";
  }
}

async function pollGlobalCaptureStatus() {
  try {
    const status = await fetchJson("/api/capture/status");
    updateTopbarCaptureStatus(status);
    return status;
  } catch {
    return null;
  }
}

/* ---------------- Dashboard Page ---------------- */
async function initDashboardPage() {
  const data = await fetchJson("/api/analysis");
  const summary = data.summary || {};
  const patterns = data.patterns || {};
  const security = data.security || {};

  document.getElementById("kpiTotalPackets").textContent = (summary.total_packets || 0).toLocaleString();
  document.getElementById("kpiTotalBytes").textContent = formatBytes(summary.total_bytes || 0);
  document.getElementById("kpiUniqueIps").textContent = (summary.unique_ip_count || 0).toLocaleString();
  document.getElementById("kpiUniqueProtocols").textContent = (summary.unique_protocol_count || 0).toLocaleString();
  document.getElementById("kpiDuration").textContent = `Duration: ${summary.duration_seconds || 0}s | ${summary.packets_per_second || 0} pkt/s`;

  // Protocol Distribution Doughnut
  const protos = summary.protocol_distribution || [];
  renderChart("protocolChart", {
    type: "doughnut",
    data: {
      labels: protos.map((p) => p.protocol),
      datasets: [
        {
          data: protos.map((p) => p.count),
          backgroundColor: CHART_PALETTE,
          borderColor: "#0b1324",
          borderWidth: 2,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "right" } },
    },
  });

  // Top Communicating IPs Bar
  const topIps = (patterns.top_communicating_ips || []).slice(0, 8);
  renderChart("topIpsChart", {
    type: "bar",
    data: {
      labels: topIps.map((i) => i.ip),
      datasets: [
        {
          label: "Packets Sent",
          data: topIps.map((i) => i.packets_sent),
          backgroundColor: "#22d3ee",
        },
        {
          label: "Packets Received",
          data: topIps.map((i) => i.packets_received),
          backgroundColor: "#3b82f6",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true } },
    },
  });

  // Top Destination Ports Bar
  const topPorts = (patterns.top_destination_ports || []).slice(0, 8);
  renderChart("topPortsChart", {
    type: "bar",
    data: {
      labels: topPorts.map((p) => `${p.port} (${p.service})`),
      datasets: [
        {
          label: "Packets",
          data: topPorts.map((p) => p.packet_count),
          backgroundColor: "#6366f1",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      indexAxis: "y",
      scales: { x: { beginAtZero: true } },
    },
  });

  // Traffic Volume Timeline Line
  const timeline = patterns.timeline || [];
  renderChart("timelineChart", {
    type: "line",
    data: {
      labels: timeline.map((t) => t.label),
      datasets: [
        {
          label: "Packets",
          data: timeline.map((t) => t.packet_count),
          borderColor: "#22d3ee",
          backgroundColor: "rgba(34, 211, 238, 0.16)",
          fill: true,
          tension: 0.3,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: { y: { beginAtZero: true } },
    },
  });

  // Potential Security Indicators preview
  const indBody = document.getElementById("dashboardIndicatorsList");
  const indicators = security.indicators || [];
  if (indicators.length === 0) {
    indBody.innerHTML = `<p class="card-subtitle">No potential security indicators triggered for the current dataset.</p>`;
  } else {
    indBody.innerHTML = indicators
      .slice(0, 5)
      .map(
        (ind) => `
        <div class="alert alert-${ind.severity === "High" ? "danger" : ind.severity === "Medium" ? "warning" : "info"}" style="margin-block-end:0.55rem;">
          <div>
            <strong>[${escapeHtml(ind.severity)}] ${escapeHtml(ind.category)}</strong> — ${escapeHtml(ind.title)}
            <div class="card-subtitle">${escapeHtml(ind.source_ip)} → ${escapeHtml(ind.destination_ip)} | ${escapeHtml(ind.observed_metric)}</div>
          </div>
          <span class="badge badge-${ind.severity.toLowerCase()}">Potential Indicator</span>
        </div>`
      )
      .join("");
  }

  // Recent Packets Table + Search/Filter
  const allPackets = data.recent_packets || [];
  const searchEl = document.getElementById("packetSearch");
  const protoEl = document.getElementById("packetProtocolFilter");
  const uniqueProtos = [...new Set(allPackets.map((p) => p.protocol))];
  uniqueProtos.forEach((proto) => {
    const opt = document.createElement("option");
    opt.value = proto;
    opt.textContent = proto;
    protoEl.appendChild(opt);
  });

  function renderPackets() {
    const q = (searchEl.value || "").toLowerCase();
    const proto = protoEl.value;
    const filtered = allPackets.filter((p) => {
      if (proto && p.protocol !== proto) return false;
      if (!q) return true;
      return (
        String(p.src_ip).toLowerCase().includes(q) ||
        String(p.dst_ip).toLowerCase().includes(q) ||
        String(p.protocol).toLowerCase().includes(q) ||
        String(p.info).toLowerCase().includes(q) ||
        String(p.dst_port || "").includes(q)
      );
    });
    const tbody = document.getElementById("recentPacketsBody");
    tbody.innerHTML = filtered
      .slice(0, 120)
      .map(
        (p) => `
      <tr>
        <td class="mono">${p.packet_no}</td>
        <td class="mono">${escapeHtml(p.timestamp_iso)}</td>
        <td class="mono">${escapeHtml(p.src_ip)}${p.src_port ? ":" + p.src_port : ""}</td>
        <td class="mono">${escapeHtml(p.dst_ip)}${p.dst_port ? ":" + p.dst_port : ""}</td>
        <td><span class="badge badge-proto">${escapeHtml(p.protocol)}</span></td>
        <td class="mono">${p.length} B</td>
        <td class="wrap-cell">${escapeHtml(p.info)}</td>
      </tr>`
      )
      .join("");
  }

  searchEl.addEventListener("input", renderPackets);
  protoEl.addEventListener("change", renderPackets);
  renderPackets();
}

/* ---------------- Live Capture Page ---------------- */
async function initCapturePage() {
  const ifaceSelect = document.getElementById("interfaceSelect");
  const tsharkBanner = document.getElementById("tsharkStatusBanner");
  const startBtn = document.getElementById("startCaptureBtn");
  const stopBtn = document.getElementById("stopCaptureBtn");
  const analyzeBtn = document.getElementById("analyzeCapturedBtn");
  let lastCapturedFile = null;

  async function loadInterfaces() {
    try {
      const info = await fetchJson("/api/capture/interfaces");
      ifaceSelect.innerHTML = "";
      if (!info.tshark_available) {
        tsharkBanner.className = "alert alert-warning";
        tsharkBanner.textContent = info.error || "TShark unavailable. Use Offline PCAP Analysis.";
        ifaceSelect.innerHTML = `<option value="">No TShark interfaces available</option>`;
        startBtn.disabled = true;
        return;
      }
      const ifaces = info.interfaces || [];
      if (ifaces.length === 0) {
        tsharkBanner.className = "alert alert-warning";
        tsharkBanner.textContent = info.error || "No interfaces detected.";
        ifaceSelect.innerHTML = `<option value="">No interfaces found</option>`;
        startBtn.disabled = true;
        return;
      }
      tsharkBanner.className = "alert alert-info";
      tsharkBanner.textContent = `TShark detected (${ifaces.length} interface(s)). Capture only on authorized isolated lab networks.`;
      ifaces.forEach((iface) => {
        const opt = document.createElement("option");
        opt.value = iface.id;
        opt.textContent = `${iface.id}. ${iface.description} (${iface.name})${iface.allowed ? "" : " [Restricted]"}`;
        opt.disabled = !iface.allowed;
        ifaceSelect.appendChild(opt);
      });
    } catch (err) {
      showAlert(err.message, "danger");
    }
  }

  async function refreshCaptureStatus() {
    const status = await pollGlobalCaptureStatus();
    if (!status) return;
    document.getElementById("liveRunningState").textContent = status.running ? "RUNNING" : "IDLE";
    document.getElementById("livePacketCount").textContent = (status.packet_count || 0).toLocaleString();
    document.getElementById("liveFileSize").textContent = formatBytes(status.file_size_bytes || 0);
    document.getElementById("liveElapsed").textContent = `${status.elapsed_seconds || 0}s`;
    document.getElementById("liveOutputFile").textContent = status.output_file || "-";

    if (status.tshark_available) {
      startBtn.disabled = Boolean(status.running);
    }
    stopBtn.disabled = !status.running;
    if (status.output_file && !status.running) {
      lastCapturedFile = status.output_file;
      analyzeBtn.disabled = false;
    }
    if (status.error) {
      showAlert(status.error, "danger");
    }
  }

  document.getElementById("captureForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const authorized = document.getElementById("labAuthorizedCheck").checked;
    if (!authorized) {
      showAlert("You must confirm authorization for an isolated lab interface before capturing.", "danger");
      return;
    }
    try {
      await fetchJson("/api/capture/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          interface_id: ifaceSelect.value,
          authorized,
          capture_name: document.getElementById("captureNameInput").value,
          duration_seconds: Number(document.getElementById("durationInput").value),
          packet_limit: Number(document.getElementById("packetLimitInput").value),
        }),
      });
      showAlert("Live packet capture started on authorized lab interface.", "success");
      await refreshCaptureStatus();
    } catch (err) {
      showAlert(err.message, "danger");
    }
  });

  stopBtn.addEventListener("click", async () => {
    try {
      const res = await fetchJson("/api/capture/stop", { method: "POST" });
      lastCapturedFile = res.output_file;
      showAlert(`Capture stopped. Saved ${res.packet_count} packets to ${res.output_file || "PCAP"}.`, "success");
      await refreshCaptureStatus();
    } catch (err) {
      showAlert(err.message, "danger");
    }
  });

  analyzeBtn.addEventListener("click", async () => {
    if (!lastCapturedFile) return;
    try {
      await fetchJson(`/api/pcap/analyze/${encodeURIComponent(lastCapturedFile)}`, { method: "POST" });
      showAlert(`Analyzed ${lastCapturedFile}. Redirecting to Dashboard...`, "success");
      setTimeout(() => (window.location.href = "/"), 600);
    } catch (err) {
      showAlert(err.message, "danger");
    }
  });

  await loadInterfaces();
  await refreshCaptureStatus();
  setInterval(refreshCaptureStatus, 2000);
}

/* ---------------- PCAP Analysis Page ---------------- */
async function initPcapAnalysisPage() {
  const dropzone = document.getElementById("pcapDropzone");
  const fileInput = document.getElementById("pcapFileInput");
  const uploadForm = document.getElementById("pcapUploadForm");

  async function loadCapturesList() {
    const res = await fetchJson("/api/captures");
    const tbody = document.getElementById("savedCapturesBody");
    const files = res.files || [];
    if (files.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5">No PCAP files found in captures/.</td></tr>`;
      return;
    }
    tbody.innerHTML = files
      .map(
        (f) => `
      <tr>
        <td class="mono">${escapeHtml(f.filename)} ${f.active ? '<span class="badge badge-low">Active</span>' : ""}</td>
        <td class="mono">${formatBytes(f.size_bytes)}</td>
        <td class="mono">${f.packet_count.toLocaleString()}</td>
        <td class="mono">${escapeHtml(f.modified_iso)}</td>
        <td>
          <button type="button" class="btn btn-primary analyze-file-btn" data-file="${escapeHtml(f.filename)}" style="padding:0.35rem 0.7rem;font-size:0.78rem;">
            Analyze
          </button>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll(".analyze-file-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const fname = btn.getAttribute("data-file");
        try {
          await fetchJson(`/api/pcap/analyze/${encodeURIComponent(fname)}`, { method: "POST" });
          showAlert(`Successfully analyzed ${fname}.`, "success");
          document.getElementById("activeSourceBadge").textContent = `Source: ${fname}`;
          await loadCapturesList();
          await loadExplorerPackets();
        } catch (err) {
          showAlert(err.message, "danger");
        }
      });
    });
  }

  async function loadExplorerPackets() {
    const data = await fetchJson("/api/analysis");
    const packets = data.recent_packets || [];
    const search = document.getElementById("explorerSearch");
    const proto = document.getElementById("explorerProto");

    proto.innerHTML = `<option value="">All Protocols</option>`;
    [...new Set(packets.map((p) => p.protocol))].forEach((pr) => {
      const opt = document.createElement("option");
      opt.value = pr;
      opt.textContent = pr;
      proto.appendChild(opt);
    });

    const render = () => {
      const q = (search.value || "").toLowerCase();
      const prFilter = proto.value;
      const rows = packets.filter((p) => {
        if (prFilter && p.protocol !== prFilter) return false;
        if (!q) return true;
        return (
          String(p.src_ip).toLowerCase().includes(q) ||
          String(p.dst_ip).toLowerCase().includes(q) ||
          String(p.info).toLowerCase().includes(q)
        );
      });
      document.getElementById("explorerPacketsBody").innerHTML = rows
        .slice(0, 200)
        .map(
          (p) => `
        <tr>
          <td class="mono">${p.packet_no}</td>
          <td class="mono">${escapeHtml(p.timestamp_iso)}</td>
          <td class="mono">${escapeHtml(p.src_ip)}${p.src_port ? ":" + p.src_port : ""}</td>
          <td class="mono">${escapeHtml(p.dst_ip)}${p.dst_port ? ":" + p.dst_port : ""}</td>
          <td><span class="badge badge-proto">${escapeHtml(p.protocol)}</span></td>
          <td class="mono">${escapeHtml(p.tcp_flags || "-")}</td>
          <td class="mono">${p.length} B</td>
          <td class="wrap-cell">${escapeHtml(p.info)}</td>
        </tr>`
        )
        .join("");
    };
    search.oninput = render;
    proto.onchange = render;
    render();
  }

  async function uploadFile(file) {
    const fd = new FormData();
    fd.append("file", file);
    try {
      const res = await fetchJson("/api/pcap/upload", { method: "POST", body: fd });
      showAlert(`Uploaded and analyzed ${res.source_file} (${res.total_packets} packets).`, "success");
      document.getElementById("activeSourceBadge").textContent = `Source: ${res.source_file}`;
      await loadCapturesList();
      await loadExplorerPackets();
    } catch (err) {
      showAlert(err.message, "danger");
    }
  }

  uploadForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!fileInput.files || !fileInput.files[0]) {
      showAlert("Please select a .pcap or .pcapng file first.", "warning");
      return;
    }
    await uploadFile(fileInput.files[0]);
  });

  ["dragenter", "dragover"].forEach((ev) =>
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    })
  );
  ["dragleave", "drop"].forEach((ev) =>
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
    })
  );
  dropzone.addEventListener("drop", async (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) await uploadFile(file);
  });

  await loadCapturesList();
  await loadExplorerPackets();
}

/* ---------------- Protocols Page ---------------- */
async function initProtocolsPage() {
  const data = await fetchJson("/api/analysis");
  const summary = data.summary || {};
  const protos = summary.protocol_distribution || [];
  const transports = summary.transport_distribution || [];

  renderChart("protoDoughnutChart", {
    type: "doughnut",
    data: {
      labels: protos.map((p) => p.protocol),
      datasets: [{ data: protos.map((p) => p.count), backgroundColor: CHART_PALETTE, borderColor: "#0b1324" }],
    },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "right" } } },
  });

  renderChart("transportBarChart", {
    type: "bar",
    data: {
      labels: transports.map((t) => t.transport),
      datasets: [
        { label: "Packet Count", data: transports.map((t) => t.count), backgroundColor: "#22d3ee" },
      ],
    },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true } } },
  });

  document.getElementById("protocolTableBody").innerHTML = protos
    .map(
      (p) => `
    <tr>
      <td><span class="badge badge-proto">${escapeHtml(p.protocol)}</span></td>
      <td class="mono">${p.count.toLocaleString()}</td>
      <td class="mono">${formatBytes(p.bytes)}</td>
      <td class="mono">${p.percentage}%</td>
    </tr>`
    )
    .join("");
}

/* ---------------- Endpoints Page ---------------- */
async function initEndpointsPage() {
  const data = await fetchJson("/api/analysis");
  const patterns = data.patterns || {};
  const endpoints = patterns.endpoints || [];
  const ipDir = patterns.ip_traffic_direction || [];
  const tcp = patterns.tcp_patterns || {};
  const ewns = patterns.east_west_north_south || {};
  const dns = patterns.dns_activity || {};

  // TCP patterns summary
  document.getElementById("tcpPatternsStats").innerHTML = `
    <div class="kpi-card"><div class="kpi-label">Total TCP</div><div class="kpi-value">${tcp.total_tcp_packets || 0}</div></div>
    <div class="kpi-card"><div class="kpi-label">SYN / SYN-ACK</div><div class="kpi-value">${tcp.syn_count || 0} / ${tcp.syn_ack_count || 0}</div></div>
    <div class="kpi-card"><div class="kpi-label">FIN / RST</div><div class="kpi-value">${tcp.fin_count || 0} / ${tcp.rst_count || 0}</div></div>
    <div class="kpi-card"><div class="kpi-label">Unanswered SYNs</div><div class="kpi-value">${tcp.unanswered_syn_estimate || 0}</div></div>
  `;

  // East-West vs North-South traffic visibility
  const flowStatsEl = document.getElementById("flowDirectionStats");
  if (flowStatsEl) {
    flowStatsEl.innerHTML = `
      <div class="kpi-card"><div class="kpi-label">East-West (Internal)</div><div class="kpi-value">${ewns.east_west_packets || 0}</div><div class="kpi-sub">Private/Lab &harr; Private/Lab</div></div>
      <div class="kpi-card"><div class="kpi-label">North-South (External)</div><div class="kpi-value">${ewns.north_south_packets || 0}</div><div class="kpi-sub">Internal &harr; External/Public</div></div>
      <div class="kpi-card"><div class="kpi-label">Broadcast / Multicast</div><div class="kpi-value">${ewns.broadcast_multicast_packets || 0}</div><div class="kpi-sub">ARP / DHCP / Discovery</div></div>
    `;
  }

  // Incoming vs Outgoing chart
  const topDir = ipDir.slice(0, 8);
  renderChart("ipDirectionChart", {
    type: "bar",
    data: {
      labels: topDir.map((i) => i.ip),
      datasets: [
        { label: "Outgoing (Sent)", data: topDir.map((i) => i.packets_sent), backgroundColor: "#22d3ee" },
        { label: "Incoming (Received)", data: topDir.map((i) => i.packets_received), backgroundColor: "#6366f1" },
      ],
    },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true } } },
  });

  // Endpoints table with search
  const searchEl = document.getElementById("endpointSearch");
  const protoEl = document.getElementById("endpointProtoFilter");
  [...new Set(endpoints.map((e) => e.protocol))].forEach((pr) => {
    const opt = document.createElement("option");
    opt.value = pr;
    opt.textContent = pr;
    protoEl.appendChild(opt);
  });

  function renderEndpoints() {
    const q = (searchEl.value || "").toLowerCase();
    const pr = protoEl.value;
    const rows = endpoints.filter((e) => {
      if (pr && e.protocol !== pr) return false;
      if (!q) return true;
      return (
        e.src_ip.toLowerCase().includes(q) ||
        e.dst_ip.toLowerCase().includes(q) ||
        String(e.src_port).includes(q) ||
        String(e.dst_port).includes(q) ||
        e.protocol.toLowerCase().includes(q)
      );
    });
    document.getElementById("endpointsTableBody").innerHTML = rows
      .map(
        (e) => `
      <tr>
        <td class="mono">${escapeHtml(e.src_ip)}</td>
        <td class="mono">${escapeHtml(e.dst_ip)}</td>
        <td class="mono">${escapeHtml(e.src_port)}</td>
        <td class="mono">${escapeHtml(e.dst_port)}</td>
        <td><span class="badge badge-proto">${escapeHtml(e.protocol)}</span></td>
        <td class="mono">${e.packet_count.toLocaleString()}</td>
        <td class="mono">${formatBytes(e.total_bytes)}</td>
      </tr>`
      )
      .join("");
  }

  searchEl.addEventListener("input", renderEndpoints);
  protoEl.addEventListener("change", renderEndpoints);
  renderEndpoints();

  // DNS activity table
  const domains = dns.top_queried_domains || [];
  document.getElementById("dnsDomainsBody").innerHTML =
    domains.length === 0
      ? `<tr><td colspan="2">No DNS query activity recorded.</td></tr>`
      : domains
          .map(
            (d) => `
        <tr>
          <td class="mono">${escapeHtml(d.domain)}</td>
          <td class="mono">${d.query_count}</td>
        </tr>`
          )
          .join("");
}

/* ---------------- Security Page ---------------- */
async function initSecurityPage() {
  const data = await fetchJson("/api/analysis");
  const sec = data.security || {};
  const sum = sec.summary || {};
  const indicators = sec.indicators || [];

  document.getElementById("secDisclaimer").textContent = sec.disclaimer || "";
  document.getElementById("secTotalCount").textContent = sum.total || 0;
  document.getElementById("secHighCount").textContent = sum.high || 0;
  document.getElementById("secMediumCount").textContent = sum.medium || 0;
  document.getElementById("secLowCount").textContent = sum.low || 0;

  const sevFilter = document.getElementById("severityFilter");
  const searchEl = document.getElementById("securitySearch");

  function renderIndicators() {
    const sev = sevFilter.value;
    const q = (searchEl.value || "").toLowerCase();
    const filtered = indicators.filter((ind) => {
      if (sev && ind.severity !== sev) return false;
      if (!q) return true;
      return (
        ind.category.toLowerCase().includes(q) ||
        ind.title.toLowerCase().includes(q) ||
        ind.source_ip.toLowerCase().includes(q) ||
        ind.destination_ip.toLowerCase().includes(q) ||
        ind.description.toLowerCase().includes(q)
      );
    });

    const tbody = document.getElementById("securityTableBody");
    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8">No potential security indicators match the current filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map(
        (ind) => `
      <tr>
        <td class="mono">${escapeHtml(ind.id)}</td>
        <td><span class="badge badge-${ind.severity.toLowerCase()}">${escapeHtml(ind.severity)}</span></td>
        <td>${escapeHtml(ind.category)}<div class="card-subtitle">${escapeHtml(ind.status_label)}</div></td>
        <td class="mono">${escapeHtml(ind.mitre_attack || "-")}</td>
        <td class="mono">${escapeHtml(ind.source_ip)} &rarr; ${escapeHtml(ind.destination_ip)}</td>
        <td class="mono">${escapeHtml(ind.observed_metric)}</td>
        <td class="wrap-cell">${escapeHtml(ind.description)}</td>
        <td class="wrap-cell">${escapeHtml(ind.recommendation)}</td>
      </tr>`
      )
      .join("");
  }

  sevFilter.addEventListener("change", renderIndicators);
  searchEl.addEventListener("input", renderIndicators);
  renderIndicators();
}

/* ---------------- Reports Page ---------------- */
async function initReportsPage() {
  const data = await fetchJson("/api/analysis");
  const summary = data.summary || {};
  const sec = data.security || {};

  document.getElementById("reportSourceName").textContent = data.source_file || "None";
  document.getElementById("reportPackets").textContent = (summary.total_packets || 0).toLocaleString();
  document.getElementById("reportBytes").textContent = formatBytes(summary.total_bytes || 0);
  document.getElementById("reportIndicators").textContent = (sec.summary?.total || 0).toLocaleString();

  async function loadReportsList() {
    const res = await fetchJson("/api/reports");
    const tbody = document.getElementById("reportsListBody");
    const files = res.reports || [];
    if (files.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4">No PDF reports generated yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = files
      .map(
        (r) => `
      <tr>
        <td class="mono">${escapeHtml(r.filename)}</td>
        <td class="mono">${formatBytes(r.size_bytes)}</td>
        <td class="mono">${escapeHtml(r.created_iso)}</td>
        <td>
          <a class="btn btn-primary" href="/api/reports/download/${encodeURIComponent(r.filename)}" style="padding:0.35rem 0.75rem;font-size:0.78rem;">
            Download PDF
          </a>
        </td>
      </tr>`
      )
      .join("");
  }

  document.getElementById("generateReportBtn").addEventListener("click", async () => {
    const btn = document.getElementById("generateReportBtn");
    btn.disabled = true;
    try {
      const res = await fetchJson("/api/reports/generate", { method: "POST" });
      showAlert(`Generated PDF report: ${res.filename}`, "success");
      await loadReportsList();
    } catch (err) {
      showAlert(err.message, "danger");
    } finally {
      btn.disabled = false;
    }
  });

  await loadReportsList();
}

/* ---------------- Bootstrap ---------------- */
document.addEventListener("DOMContentLoaded", async () => {
  const menuBtn = document.getElementById("menuToggle");
  const sidebar = document.getElementById("sidebar");
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
  }

  pollGlobalCaptureStatus();

  const page = document.body.dataset.page;
  try {
    if (page === "dashboard") await initDashboardPage();
    else if (page === "capture") await initCapturePage();
    else if (page === "pcap_analysis") await initPcapAnalysisPage();
    else if (page === "protocols") await initProtocolsPage();
    else if (page === "endpoints") await initEndpointsPage();
    else if (page === "security") await initSecurityPage();
    else if (page === "reports") await initReportsPage();
  } catch (err) {
    showAlert(err.message, "danger");
  }
});

