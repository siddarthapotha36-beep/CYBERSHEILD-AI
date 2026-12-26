(function () {
  const DATA = window.CYBERSHEILD_DATA;
  const ANALYZER = window.CYBERSHEILD_ANALYZER;
  const SCANNERS = window.CYBERSHEILD_SCANNERS;
  const CHARTS = window.CYBERSHEILD_CHARTS;

  const MAX_PACKETS = 180;
  const state = {
    view: "home",
    scenario: "balanced",
    live: true,
    packets: [],
    analysis: null,
    blockedIps: [],
    selectedPacketId: null,
    malwareHistory: [],
    waveTick: 0,
    topoPhase: 0,
    importMode: false
  };

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, isError = false) {
    const container = document.getElementById("toastContainer");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast${isError ? " error" : ""}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 3400);
  }

  function severityBadge(sev) {
    const s = (sev || "low").toLowerCase();
    return `<span class="badge badge-${escapeHtml(s)}">${escapeHtml(s)}</span>`;
  }

  function protoBadge(proto) {
    const p = (proto || "TCP").toUpperCase();
    return `<span class="badge badge-proto badge-proto-${escapeHtml(p)}">${escapeHtml(p)}</span>`;
  }

  function scoreColor(score) {
    if (score >= 70) return "var(--crimson)";
    if (score >= 45) return "var(--orange)";
    if (score >= 25) return "var(--amber)";
    return "var(--emerald)";
  }

  // ==================== NAVIGATION ====================
  function switchView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".view-section").forEach(sec => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    document.querySelectorAll(".nav-btn").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.nav === viewName);
    });
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (viewName === "analyzer") {
      requestAnimationFrame(() => renderCharts());
    }
  }

  // ==================== ANALYSIS & RENDERING ====================
  function recomputeAndRender() {
    state.analysis = ANALYZER.analyzePackets(state.packets, state.blockedIps);
    renderHeroPreview();
    renderKpis();
    renderCharts();
    renderTopTalkers();
    renderPacketTable();
    renderAlerts();
    renderFirewallRules();
  }

  function renderHeroPreview() {
    const a = state.analysis;
    if (!a) return;
    const pEl = document.getElementById("heroMetricPackets");
    const sEl = document.getElementById("heroMetricScore");
    const alEl = document.getElementById("heroMetricAlerts");
    if (pEl) pEl.textContent = a.metrics.packetCount;
    if (sEl) {
      sEl.textContent = a.metrics.overallThreatScore;
      sEl.style.color = scoreColor(a.metrics.overallThreatScore);
    }
    if (alEl) alEl.textContent = a.metrics.openAlerts;

    const feedEl = document.getElementById("heroLiveFeed");
    if (feedEl) {
      const latest = a.packets.slice(-4).reverse();
      feedEl.innerHTML = latest.map(p => `
        <div class="hero-feed-row">
          <span class="text-muted">${new Date(p.timestamp).toLocaleTimeString([], { hour12: false })}</span>
          <span>${protoBadge(p.protocol)}</span>
          <span class="text-secondary" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(p.srcIp)} → ${escapeHtml(p.dstIp)}:${escapeHtml(p.dstPort || 0)}</span>
          <span>${severityBadge(p.severity)}</span>
        </div>
      `).join("");
    }
  }

  function renderKpis() {
    const m = state.analysis.metrics;
    const set = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    set("kpiPackets", m.packetCount.toLocaleString());
    set("kpiPps", `${m.packetsPerSec.toFixed(1)} pps`);
    set("kpiUniqueIps", `${m.uniqueIps} IPs`);
    set("kpiThroughput", m.throughputMbps.toFixed(2));
    set("kpiBytes", `${(m.totalBytes / 1024).toFixed(1)} KB total`);
    set("kpiThreatScore", m.overallThreatScore);
    const scoreEl = document.getElementById("kpiThreatScore");
    if (scoreEl) scoreEl.style.color = scoreColor(m.overallThreatScore);
    set("kpiThreatState", m.overallThreatScore >= 70 ? "High Risk" : m.overallThreatScore >= 35 ? "Elevated" : "Baseline Safe");
    set("kpiThreatPackets", `${m.threatPacketCount} flagged`);
    set("kpiAlerts", m.openAlerts);
    set("kpiCriticalAlerts", `${m.openCriticalAlerts} critical`);
    set("kpiBlockedCount", `${state.blockedIps.length} blocked`);
  }

  function renderCharts() {
    if (!state.analysis) return;
    if (state.view === "analyzer") {
      CHARTS.drawThroughputChart(document.getElementById("throughputCanvas"), state.analysis.timeline);
      CHARTS.drawProtocolDonut(document.getElementById("protocolDonutCanvas"), state.analysis.protocols);
      CHARTS.drawPortsBarChart(document.getElementById("portsBarCanvas"), state.analysis.topPorts);
      CHARTS.drawTopologyGraph(
        document.getElementById("topologyCanvas"),
        state.analysis.packets,
        state.blockedIps,
        state.topoPhase
      );
    }

    // Protocol Legend
    const legendEl = document.getElementById("protocolLegend");
    if (legendEl) {
      const total = state.analysis.protocols.reduce((s, p) => s + p.count, 0) || 1;
      legendEl.innerHTML = state.analysis.protocols.slice(0, 6).map(p => {
        const pct = Math.round((p.count / total) * 100);
        return `
          <div class="legend-item">
            <span class="legend-swatch" style="background:${CHARTS.getProtoColor(p.protocol)}"></span>
            <span>${escapeHtml(p.protocol)}</span>
            <span class="legend-value">${pct}% (${p.count})</span>
          </div>
        `;
      }).join("");
    }
  }

  function renderTopTalkers() {
    const el = document.getElementById("topTalkersList");
    if (!el || !state.analysis) return;
    const talkers = state.analysis.topTalkers.slice(0, 4);
    const maxBytes = talkers[0]?.bytes || 1;
    el.innerHTML = talkers.map(t => {
      const pct = Math.max(6, Math.round((t.bytes / maxBytes) * 100));
      return `
        <div class="talker-row">
          <div class="talker-meta">
            <span>${escapeHtml(t.ip)} ${t.blocked ? '<span class="text-crimson">[BLOCKED]</span>' : t.isThreat ? '<span class="text-amber">[FLAGGED]</span>' : ""}</span>
            <span class="text-muted">${(t.bytes / 1024).toFixed(1)} KB · ${t.packets} pkt</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill ${t.isThreat || t.blocked ? "danger" : ""}" style="width:${pct}%"></div>
          </div>
        </div>
      `;
    }).join("");
  }

  function getFilteredPackets() {
    if (!state.analysis) return [];
    const q = (document.getElementById("packetSearch")?.value || "").trim().toLowerCase();
    const proto = document.getElementById("protoFilter")?.value || "ALL";
    const sev = document.getElementById("severityFilter")?.value || "ALL";

    return state.analysis.packets
      .filter(p => {
        if (proto !== "ALL" && p.protocol !== proto) return false;
        if (sev !== "ALL" && p.severity !== sev) return false;
        if (q) {
          const hay = `${p.srcIp} ${p.dstIp} ${p.srcPort} ${p.dstPort} ${p.protocol} ${p.info} ${p.payload} ${(p.reasons || []).join(" ")}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .slice()
      .reverse();
  }

  function renderPacketTable() {
    const tbody = document.getElementById("packetTableBody");
    const countEl = document.getElementById("packetTableCount");
    if (!tbody) return;
    const rows = getFilteredPackets();
    if (countEl) countEl.textContent = `${rows.length} shown`;

    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="text-muted" style="text-align:center;padding:24px;">No packets match the active filters.</td></tr>`;
      return;
    }

    tbody.innerHTML = rows.slice(0, 100).map(p => {
      const classes = [];
      if (p.severity === "critical") classes.push("row-critical");
      if (p.id === state.selectedPacketId) classes.push("selected");
      const timeStr = new Date(p.timestamp).toLocaleTimeString([], { hour12: false });
      return `
        <tr class="${classes.join(" ")}" data-packet-id="${p.id}">
          <td class="mono text-muted">${timeStr}</td>
          <td>${protoBadge(p.protocol)}</td>
          <td class="mono">${escapeHtml(p.srcIp)}${p.srcPort ? `:${p.srcPort}` : ""}${p.blocked ? ' <span class="text-crimson">●</span>' : ""}</td>
          <td class="mono">${escapeHtml(p.dstIp)}${p.dstPort ? `:${p.dstPort}` : ""}</td>
          <td class="mono text-secondary">${escapeHtml(p.flags)}</td>
          <td class="mono text-muted">${escapeHtml(p.length)}</td>
          <td>${severityBadge(p.severity)}</td>
          <td class="mono" style="color:${scoreColor(p.riskScore)};font-weight:700;">${p.riskScore}</td>
          <td class="info-cell">${escapeHtml(p.info)}</td>
        </tr>
      `;
    }).join("");
  }

  // ==================== PACKET INSPECTOR DRAWER ====================
  function openInspector(packetId) {
    const pkt = state.analysis?.packets.find(p => p.id === packetId);
    if (!pkt) return;
    state.selectedPacketId = packetId;
    renderPacketTable();

    document.getElementById("drawerTitle").textContent = `Frame #${pkt.id} · ${pkt.protocol}`;
    const isBlocked = state.blockedIps.includes(pkt.srcIp);

    document.getElementById("drawerContent").innerHTML = `
      <div class="inspector-section">
        <h4>AI Risk Verdict</h4>
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
          ${severityBadge(pkt.severity)}
          <span class="mono" style="font-size:1.3rem;font-weight:800;color:${scoreColor(pkt.riskScore)}">${pkt.riskScore}/100</span>
        </div>
        <ul style="margin:0;padding-left:18px;font-size:0.84rem;color:var(--text-secondary);">
          ${pkt.reasons.map(r => `<li>${escapeHtml(r)}</li>`).join("")}
        </ul>
        <div style="margin-top:12px;">
          <button class="btn ${isBlocked ? "btn-ghost" : "btn-danger"} btn-sm" id="drawerBlockBtn" data-ip="${escapeHtml(pkt.srcIp)}">
            ${isBlocked ? `Unblock ${escapeHtml(pkt.srcIp)}` : `Quarantine Source IP (${escapeHtml(pkt.srcIp)})`}
          </button>
        </div>
      </div>

      <div class="inspector-section">
        <h4>IPv4 &amp; Transport Headers</h4>
        <dl class="kv-grid">
          <dt>Timestamp</dt><dd>${new Date(pkt.timestamp).toLocaleString()}</dd>
          <dt>Source</dt><dd>${escapeHtml(pkt.srcIp)}:${escapeHtml(pkt.srcPort || 0)}</dd>
          <dt>Destination</dt><dd>${escapeHtml(pkt.dstIp)}:${escapeHtml(pkt.dstPort || 0)}</dd>
          <dt>Protocol</dt><dd>${escapeHtml(pkt.protocol)}</dd>
          <dt>Flags</dt><dd>${escapeHtml(pkt.flags)}</dd>
          <dt>Packet Length</dt><dd>${escapeHtml(pkt.length)} bytes (TTL ${escapeHtml(pkt.ttl)})</dd>
          <dt>Origin / Geo</dt><dd>${escapeHtml(pkt.geo || "Unknown")}</dd>
        </dl>
      </div>

      <div class="inspector-section">
        <h4>Decoded Summary &amp; Payload</h4>
        <p style="margin:0 0 10px;font-size:0.84rem;color:var(--text-primary);">${escapeHtml(pkt.info)}</p>
        <pre class="hex-dump">${escapeHtml(ANALYZER.buildHexDump(pkt))}</pre>
      </div>
    `;

    document.getElementById("drawerBlockBtn")?.addEventListener("click", () => {
      toggleBlockIp(pkt.srcIp);
      openInspector(packetId);
    });

    document.getElementById("drawerBackdrop").classList.add("open");
    document.getElementById("inspectorDrawer").classList.add("open");
  }

  function closeInspector() {
    document.getElementById("drawerBackdrop").classList.remove("open");
    document.getElementById("inspectorDrawer").classList.remove("open");
  }

  // ==================== ALERTS & FIREWALL ====================
  function renderAlerts() {
    const listEl = document.getElementById("alertsList");
    const subEl = document.getElementById("alertsSummarySubtitle");
    if (!listEl || !state.analysis) return;

    const alerts = state.analysis.alerts;
    if (subEl) subEl.textContent = `${alerts.length} active signature/AI rules triggered`;

    if (!alerts.length) {
      listEl.innerHTML = `<div class="empty-state"><strong>All Clear</strong>No intrusion signatures detected yet. Try switching to an attack scenario in the Traffic Analyzer.</div>`;
      return;
    }

    listEl.innerHTML = alerts.map(a => {
      const quarantined = state.blockedIps.includes(a.srcIp);
      return `
        <article class="alert-card severity-${escapeHtml(a.severity)} ${quarantined ? "resolved" : ""}">
          <div class="alert-top">
            <h4 class="alert-title">${escapeHtml(a.title)}</h4>
            <div style="display:flex;gap:6px;align-items:center;">
              ${severityBadge(a.severity)}
              <span class="badge badge-proto">${escapeHtml(a.ruleId)}</span>
            </div>
          </div>
          <div class="alert-meta">${escapeHtml(a.srcIp)} → ${escapeHtml(a.dstIp)}:${escapeHtml(a.dstPort || 0)} · ${a.count} event(s) · Risk ${a.riskScore}/100</div>
          <p class="alert-desc">${escapeHtml(a.description)}<br><strong>Fix:</strong> ${escapeHtml(a.recommendation)}</p>
          <div class="alert-actions">
            <button class="btn ${quarantined ? "btn-ghost" : "btn-danger"} btn-sm" data-alert-block="${escapeHtml(a.srcIp)}">
              ${quarantined ? "Quarantined (Unblock)" : "Quarantine IP"}
            </button>
          </div>
        </article>
      `;
    }).join("");
  }

  function toggleBlockIp(ip) {
    if (!ip) return;
    if (state.blockedIps.includes(ip)) {
      state.blockedIps = state.blockedIps.filter(x => x !== ip);
      showToast(`Removed firewall rule for ${ip}`);
    } else {
      state.blockedIps.push(ip);
      showToast(`Quarantined IP ${ip} in firewall rules`);
    }
    recomputeAndRender();
  }

  function renderFirewallRules() {
    const el = document.getElementById("firewallRulesList");
    if (!el) return;
    if (!state.blockedIps.length) {
      el.innerHTML = `<div class="empty-state" style="padding:20px;"><strong>No blocked IPs yet</strong>Click "Quarantine IP" on any alert or add an IP above.</div>`;
      return;
    }
    el.innerHTML = state.blockedIps.map(ip => `
      <div class="rule-item">
        <div>
          <code>DENY ANY from ${escapeHtml(ip)}</code>
          <div class="text-muted" style="font-size:0.74rem;">Simulated perimeter drop rule active</div>
        </div>
        <button class="btn btn-ghost btn-sm" data-unblock-ip="${escapeHtml(ip)}">Remove</button>
      </div>
    `).join("");
  }

  // ==================== AI COPILOT ====================
  function addAiMessage(role, text) {
    const box = document.getElementById("aiMessages");
    if (!box) return;
    const msg = document.createElement("div");
    msg.className = `ai-msg ${role}`;
    msg.textContent = text;
    box.appendChild(msg);
    box.scrollTop = box.scrollHeight;
  }

  function handleAiQuery(queryText) {
    const q = (queryText || "").trim();
    if (!q || !state.analysis) return;
    addAiMessage("user", q);
    const reply = ANALYZER.answerSecurityQuery(q, state.analysis, state.blockedIps);
    setTimeout(() => addAiMessage("assistant", reply), 140);
  }

  // ==================== MALWARE LAB ====================
  function renderMalwareResult(res) {
    const target = document.getElementById("malwareResultBody");
    if (!target) return;
    const findingsHtml = res.findings.length
      ? res.findings.map(f => `
          <div class="finding-item sev-${escapeHtml(f.severity)}">
            <div class="finding-head">
              <strong>${escapeHtml(f.name)}</strong>
              <span style="display:flex;gap:6px;align-items:center;">
                ${severityBadge(f.severity)}
                <span class="badge badge-proto">${escapeHtml(f.id)}</span>
              </span>
            </div>
            <p>${escapeHtml(f.desc)}</p>
          </div>
        `).join("")
      : `<div class="finding-item sev-low"><div class="finding-head"><strong>Clean Static Profile</strong>${severityBadge("low")}</div><p>No suspicious APIs, scripts, double extensions, or packed payloads detected.</p></div>`;

    target.innerHTML = `
      <div class="verdict-card verdict-${escapeHtml(res.severity)}">
        <div class="verdict-head">
          <div>
            ${severityBadge(res.severity)}
            <h3 class="verdict-title" style="margin-top:8px;">${escapeHtml(res.verdict)}</h3>
          </div>
          <div class="verdict-score" style="color:${scoreColor(res.score)}">${res.score}<small>Risk / 100</small></div>
        </div>
        <div class="risk-meter">
          <div class="risk-meter-fill" style="width:${res.score}%;background:${scoreColor(res.score)};"></div>
        </div>
        <p style="margin:0;font-size:0.86rem;color:var(--text-secondary);"><strong>Recommendation:</strong> ${escapeHtml(res.advice)}</p>
      </div>

      <div class="meta-chips">
        <div class="meta-chip"><small>File Name</small><code>${escapeHtml(res.name)}</code></div>
        <div class="meta-chip"><small>Detected Header</small><code>${escapeHtml(res.magic)}</code></div>
        <div class="meta-chip"><small>Size / Entropy</small><code>${escapeHtml(res.sizeFormatted)} · ${res.entropy} / 8.0</code></div>
        <div class="meta-chip"><small>SHA-256 Fingerprint</small><code>${escapeHtml(res.sha256)}</code></div>
      </div>

      <div class="finding-list">${findingsHtml}</div>
    `;

    state.malwareHistory.unshift(res);
    state.malwareHistory = state.malwareHistory.slice(0, 12);
    const histBody = document.getElementById("malwareHistoryBody");
    if (histBody) {
      histBody.innerHTML = state.malwareHistory.map(item => `
        <tr>
          <td class="mono text-muted">${new Date(item.timestamp).toLocaleTimeString([], { hour12: false })}</td>
          <td class="mono">${escapeHtml(item.name)}</td>
          <td>${escapeHtml(item.magic)}</td>
          <td class="mono">${item.entropy}</td>
          <td>${severityBadge(item.severity)} ${escapeHtml(item.verdict)}</td>
          <td class="mono" style="color:${scoreColor(item.score)};font-weight:700;">${item.score}</td>
          <td class="mono text-muted">${escapeHtml(item.sha256.slice(0, 18))}…</td>
        </tr>
      `).join("");
    }
  }

  async function scanUploadedMalwareFile(file) {
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      const res = await SCANNERS.scanMalwareInput({ name: file.name, bytes });
      renderMalwareResult(res);
      showToast(`Scanned "${file.name}" — ${res.verdict} (${res.score}/100)`);
    } catch (err) {
      showToast(`Could not scan file: ${err.message}`, true);
    }
  }

  // ==================== PHISHING SHIELD ====================
  function renderPhishingResult(res) {
    const target = document.getElementById("phishingResultBody");
    if (!target) return;

    const urlChips = res.urlReports.length
      ? res.urlReports.map(r => `
          <div class="meta-chip">
            <small>Extracted Host (${escapeHtml(r.protocol || "URL")})</small>
            <code>${escapeHtml(r.host)} — ${escapeHtml(r.verdict)} (${r.score}/100)</code>
          </div>
        `).join("")
      : "";

    const findingsHtml = res.findings.length
      ? res.findings.map(f => `
          <div class="finding-item sev-${escapeHtml(f.severity)}">
            <div class="finding-head">
              <strong>${escapeHtml(f.name)}</strong>
              <span style="display:flex;gap:6px;align-items:center;">
                ${severityBadge(f.severity)}
                <span class="badge badge-proto">${escapeHtml(f.source || "Rule")}</span>
              </span>
            </div>
            <p>${escapeHtml(f.desc)}</p>
          </div>
        `).join("")
      : `<div class="finding-item sev-low"><div class="finding-head"><strong>No Phishing Red Flags Found</strong>${severityBadge("low")}</div><p>No brand spoofing, suspicious TLDs, raw IP links, or urgent credential scams detected.</p></div>`;

    target.innerHTML = `
      <div class="verdict-card verdict-${escapeHtml(res.severity)}">
        <div class="verdict-head">
          <div>
            ${severityBadge(res.severity)}
            <h3 class="verdict-title" style="margin-top:8px;">${escapeHtml(res.verdict)}</h3>
          </div>
          <div class="verdict-score" style="color:${scoreColor(res.score)}">${res.score}<small>Risk / 100</small></div>
        </div>
        <div class="risk-meter">
          <div class="risk-meter-fill" style="width:${res.score}%;background:${scoreColor(res.score)};"></div>
        </div>
        <p style="margin:0;font-size:0.86rem;color:var(--text-secondary);"><strong>Advice:</strong> ${escapeHtml(res.advice)}</p>
      </div>
      ${urlChips ? `<div class="meta-chips">${urlChips}</div>` : ""}
      <div class="finding-list">${findingsHtml}</div>
    `;
  }

  // ==================== RAW LOG SCANNER ====================
  function renderLogScanResult(res) {
    const out = document.getElementById("logScanResult");
    if (!out) return;
    if (!res.linesScanned) {
      out.innerHTML = `<div class="text-muted">Paste one or more log lines first.</div>`;
      return;
    }
    if (!res.detections.length) {
      out.innerHTML = `<div class="verdict-card verdict-low" style="margin:0;"><strong>Clean (${res.linesScanned} lines scanned)</strong><p style="margin:4px 0 0;font-size:0.84rem;color:var(--text-secondary);">No known cyber attack signatures matched.</p></div>`;
      return;
    }

    out.innerHTML = `
      <div class="verdict-card verdict-${res.riskScore >= 60 ? "critical" : "high"}" style="margin-bottom:12px;">
        <div class="verdict-head" style="margin:0;">
          <div>
            <strong>${res.detections.length} Attack(s) Found</strong>
            <div class="text-muted" style="font-size:0.78rem;">Scanned ${res.linesScanned} line(s) · ${res.severityCounts.critical} critical · ${res.severityCounts.high} high</div>
          </div>
          <div class="verdict-score" style="color:${scoreColor(res.riskScore)}">${res.riskScore}<small>Risk / 100</small></div>
        </div>
      </div>
      <div class="finding-list" style="max-height:290px;overflow-y:auto;">
        ${res.detections.map(d => `
          <div class="finding-item sev-${escapeHtml(d.severity)}">
            <div class="finding-head">
              <strong>Line ${d.lineNumber}: ${escapeHtml(d.name)}</strong>
              <span style="display:flex;gap:6px;align-items:center;">
                <span class="mitre-tag">MITRE ${escapeHtml(d.mitre)}</span>
                ${severityBadge(d.severity)}
              </span>
            </div>
            <p style="font-family:var(--font-mono);font-size:0.74rem;margin-bottom:4px;">${escapeHtml(d.evidence)}</p>
            <p><strong>IP:</strong> ${escapeHtml(d.ip)} · <strong>Fix:</strong> ${escapeHtml(d.fix)}</p>
          </div>
        `).join("")}
      </div>
    `;
  }

  // ==================== EXPORTS ====================
  function downloadFile(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function exportJsonReport() {
    if (!state.analysis) return;
    const report = {
      generatedAt: new Date().toISOString(),
      tool: "CYBERSHEILD AI",
      scenario: state.scenario,
      metrics: state.analysis.metrics,
      blockedIps: state.blockedIps,
      alerts: state.analysis.alerts,
      malwareScans: state.malwareHistory,
      packets: state.analysis.packets
    };
    downloadFile(JSON.stringify(report, null, 2), `cybersheild-report-${Date.now()}.json`, "application/json");
    showToast("Exported JSON security report");
  }

  function exportCsvPackets() {
    if (!state.analysis) return;
    const header = "id,timestamp,protocol,srcIp,srcPort,dstIp,dstPort,flags,length,severity,riskScore,info";
    const lines = state.analysis.packets.map(p => [
      p.id,
      new Date(p.timestamp).toISOString(),
      p.protocol,
      p.srcIp,
      p.srcPort,
      p.dstIp,
      p.dstPort,
      `"${String(p.flags).replace(/"/g, '""')}"`,
      p.length,
      p.severity,
      p.riskScore,
      `"${String(p.info).replace(/"/g, '""')}"`
    ].join(","));
    downloadFile([header, ...lines].join("\n"), `cybersheild-packets-${Date.now()}.csv`, "text/csv");
    showToast("Exported CSV packet capture");
  }

  // ==================== FILE CAPTURE IMPORT ====================
  async function handleCaptureFile(file) {
    try {
      const text = await file.text();
      const imported = ANALYZER.parseUploadedFile(text, file.name);
      state.packets = imported.slice(-MAX_PACKETS);
      state.importMode = true;
      setLiveMode(false);
      document.getElementById("scenarioDesc").textContent = `Imported "${file.name}" (${imported.length} parsed packets)`;
      recomputeAndRender();
      showToast(`Imported ${imported.length} packets from "${file.name}"`);
    } catch (err) {
      showToast(err.message || "Failed to parse uploaded log file", true);
    }
  }

  function setLiveMode(isLive) {
    state.live = isLive;
    const pill = document.getElementById("liveStatusPill");
    const statusText = document.getElementById("liveStatusText");
    const btn = document.getElementById("toggleLiveBtn");
    if (pill) pill.classList.toggle("paused", !isLive);
    if (statusText) statusText.textContent = isLive ? "Live Monitoring" : "Paused";
    if (btn) btn.textContent = isLive ? "Pause Capture" : "Resume Live";
  }

  // ==================== INIT & EVENT BINDING ====================
  function bindEvents() {
    // Navigation buttons & cards
    document.querySelectorAll("[data-nav]").forEach(el => {
      el.addEventListener("click", e => {
        if (el.tagName === "A") e.preventDefault();
        switchView(el.dataset.nav);
      });
    });

    // Scenario selector
    document.getElementById("scenarioSelect")?.addEventListener("change", e => {
      state.scenario = e.target.value;
      state.importMode = false;
      const meta = DATA.SCENARIOS[state.scenario];
      document.getElementById("scenarioDesc").textContent = meta ? meta.description : "";
      state.packets = DATA.seedBatch(state.scenario, 48);
      setLiveMode(true);
      recomputeAndRender();
      showToast(`Switched scenario: ${meta ? meta.name : state.scenario}`);
    });

    document.getElementById("toggleLiveBtn")?.addEventListener("click", () => {
      setLiveMode(!state.live);
    });

    document.getElementById("stepPacketBtn")?.addEventListener("click", () => {
      const now = Date.now();
      for (let i = 0; i < 6; i++) {
        state.packets.push(DATA.createScenarioPacket(state.scenario, now + i * 90));
      }
      if (state.packets.length > MAX_PACKETS) state.packets = state.packets.slice(-MAX_PACKETS);
      recomputeAndRender();
    });

    document.getElementById("clearPacketsBtn")?.addEventListener("click", () => {
      state.importMode = false;
      state.packets = DATA.seedBatch(state.scenario, 32);
      recomputeAndRender();
      showToast("Reset live packet buffer");
    });

    document.getElementById("exportJsonBtn")?.addEventListener("click", exportJsonReport);
    document.getElementById("exportCsvBtn")?.addEventListener("click", exportCsvPackets);

    // Capture file upload & drag-drop
    const capZone = document.getElementById("captureDropZone");
    const capInput = document.getElementById("captureFileInput");
    document.getElementById("browseCaptureBtn")?.addEventListener("click", () => capInput?.click());
    capInput?.addEventListener("change", e => {
      if (e.target.files?.[0]) handleCaptureFile(e.target.files[0]);
      e.target.value = "";
    });
    if (capZone) {
      ["dragover", "dragenter"].forEach(ev => capZone.addEventListener(ev, e => {
        e.preventDefault();
        capZone.classList.add("drag-over");
      }));
      ["dragleave", "drop"].forEach(ev => capZone.addEventListener(ev, e => {
        e.preventDefault();
        capZone.classList.remove("drag-over");
      }));
      capZone.addEventListener("drop", e => {
        const file = e.dataTransfer?.files?.[0];
        if (file) handleCaptureFile(file);
      });
    }

    // Packet filters
    ["packetSearch", "protoFilter", "severityFilter"].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.addEventListener(id === "packetSearch" ? "input" : "change", renderPacketTable);
    });

    // Click packet row -> Inspector
    document.getElementById("packetTableBody")?.addEventListener("click", e => {
      const tr = e.target.closest("tr[data-packet-id]");
      if (tr) openInspector(Number(tr.dataset.packetId));
    });
    document.getElementById("closeDrawerBtn")?.addEventListener("click", closeInspector);
    document.getElementById("drawerBackdrop")?.addEventListener("click", closeInspector);

    // Alert actions
    document.getElementById("alertsList")?.addEventListener("click", e => {
      const btn = e.target.closest("[data-alert-block]");
      if (btn) toggleBlockIp(btn.dataset.alertBlock);
    });

    document.getElementById("simulateAttackJumpBtn")?.addEventListener("click", () => {
      const sel = document.getElementById("scenarioSelect");
      if (sel) sel.value = "ddos";
      state.scenario = "ddos";
      state.packets = DATA.seedBatch("ddos", 56);
      setLiveMode(true);
      recomputeAndRender();
      showToast("Simulating DDoS SYN Flood attack");
    });

    document.getElementById("quarantineAllCriticalBtn")?.addEventListener("click", () => {
      if (!state.analysis) return;
      let added = 0;
      state.analysis.alerts
        .filter(a => a.severity === "critical" || a.severity === "high")
        .forEach(a => {
          if (!state.blockedIps.includes(a.srcIp)) {
            state.blockedIps.push(a.srcIp);
            added++;
          }
        });
      recomputeAndRender();
      showToast(added ? `Quarantined ${added} offending IP(s)` : "All high/critical IPs are already blocked");
    });

    // Manual firewall block/unblock
    document.getElementById("manualBlockIpBtn")?.addEventListener("click", () => {
      const inp = document.getElementById("manualBlockIpInput");
      const ip = (inp?.value || "").trim();
      if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
        showToast("Enter a valid IPv4 address (e.g. 194.26.135.72)", true);
        return;
      }
      if (!state.blockedIps.includes(ip)) state.blockedIps.push(ip);
      inp.value = "";
      recomputeAndRender();
      showToast(`Blocked IP ${ip}`);
    });
    document.getElementById("firewallRulesList")?.addEventListener("click", e => {
      const btn = e.target.closest("[data-unblock-ip]");
      if (btn) toggleBlockIp(btn.dataset.unblockIp);
    });

    // AI Copilot
    const aiInput = document.getElementById("aiPromptInput");
    document.getElementById("aiSendBtn")?.addEventListener("click", () => {
      handleAiQuery(aiInput.value);
      aiInput.value = "";
    });
    aiInput?.addEventListener("keydown", e => {
      if (e.key === "Enter") {
        handleAiQuery(aiInput.value);
        aiInput.value = "";
      }
    });
    document.querySelectorAll("[data-ai-prompt]").forEach(chip => {
      chip.addEventListener("click", () => handleAiQuery(chip.dataset.aiPrompt));
    });

    // Malware Lab events
    const malZone = document.getElementById("malwareDropZone");
    const malInput = document.getElementById("malwareFileInput");
    malZone?.addEventListener("click", () => malInput?.click());
    malInput?.addEventListener("change", e => {
      if (e.target.files?.[0]) scanUploadedMalwareFile(e.target.files[0]);
      e.target.value = "";
    });
    if (malZone) {
      ["dragover", "dragenter"].forEach(ev => malZone.addEventListener(ev, e => {
        e.preventDefault();
        malZone.classList.add("drag-over");
      }));
      ["dragleave", "drop"].forEach(ev => malZone.addEventListener(ev, e => {
        e.preventDefault();
        malZone.classList.remove("drag-over");
      }));
      malZone.addEventListener("drop", e => {
        const file = e.dataTransfer?.files?.[0];
        if (file) scanUploadedMalwareFile(file);
      });
    }
    document.querySelectorAll("[data-malware-sample]").forEach(chip => {
      chip.addEventListener("click", async () => {
        const sample = SCANNERS.MALWARE_SAMPLES[chip.dataset.malwareSample];
        if (!sample) return;
        document.getElementById("malwareFileName").value = sample.name;
        document.getElementById("malwareTextInput").value = sample.text;
        const res = await SCANNERS.scanMalwareInput({ name: sample.name, textContent: sample.text });
        renderMalwareResult(res);
      });
    });
    document.getElementById("runMalwareScanBtn")?.addEventListener("click", async () => {
      const name = document.getElementById("malwareFileName").value.trim() || "sample.txt";
      const text = document.getElementById("malwareTextInput").value;
      if (!text.trim()) {
        showToast("Drop a file or paste content to scan first.", true);
        return;
      }
      const res = await SCANNERS.scanMalwareInput({ name, textContent: text });
      renderMalwareResult(res);
    });
    document.getElementById("clearMalwareBtn")?.addEventListener("click", () => {
      document.getElementById("malwareTextInput").value = "";
      document.getElementById("malwareResultBody").innerHTML = `<div class="empty-state"><strong>Ready to scan</strong>Drop a file on the left or try a safe test sample.</div>`;
    });

    // Phishing Shield events
    document.querySelectorAll("[data-phish-sample]").forEach(chip => {
      chip.addEventListener("click", () => {
        const sample = SCANNERS.PHISHING_SAMPLES[chip.dataset.phishSample];
        if (!sample) return;
        document.getElementById("phishUrlInput").value = sample.url;
        document.getElementById("phishSenderInput").value = sample.sender;
        document.getElementById("phishMessageInput").value = sample.message;
        renderPhishingResult(SCANNERS.analyzePhishing(sample));
      });
    });
    document.getElementById("runPhishScanBtn")?.addEventListener("click", () => {
      const url = document.getElementById("phishUrlInput").value;
      const sender = document.getElementById("phishSenderInput").value;
      const message = document.getElementById("phishMessageInput").value;
      if (!url.trim() && !sender.trim() && !message.trim()) {
        showToast("Paste a URL, sender, or email/SMS message first.", true);
        return;
      }
      renderPhishingResult(SCANNERS.analyzePhishing({ url, sender, message }));
    });
    document.getElementById("clearPhishBtn")?.addEventListener("click", () => {
      document.getElementById("phishUrlInput").value = "";
      document.getElementById("phishSenderInput").value = "";
      document.getElementById("phishMessageInput").value = "";
      document.getElementById("phishingResultBody").innerHTML = `<div class="empty-state"><strong>No URL or message scanned yet</strong>Paste a suspicious link/email or try a safe demo button.</div>`;
    });

    // Raw log scanner events
    document.getElementById("loadSampleLogsBtn")?.addEventListener("click", () => {
      document.getElementById("attackLogInput").value = SCANNERS.SAMPLE_LOGS;
      renderLogScanResult(SCANNERS.scanSecurityLogs(SCANNERS.SAMPLE_LOGS));
    });
    document.getElementById("scanLogsBtn")?.addEventListener("click", () => {
      renderLogScanResult(SCANNERS.scanSecurityLogs(document.getElementById("attackLogInput").value));
    });
    document.getElementById("clearLogsBtn")?.addEventListener("click", () => {
      document.getElementById("attackLogInput").value = "";
      document.getElementById("logScanResult").innerHTML = "";
    });

    // Tooltip & Resize
    CHARTS.bindThroughputTooltip(document.getElementById("throughputCanvas"), document.getElementById("chartTooltip"));
    window.addEventListener("resize", () => renderCharts());
  }

  function startLoops() {
    // Smooth canvas animations (hero waveform + topology pulses)
    function animate() {
      state.waveTick += 0.65;
      state.topoPhase += 1;
      if (state.view === "home") {
        CHARTS.drawHeroWave(document.getElementById("heroWaveCanvas"), state.waveTick);
      } else if (state.view === "analyzer" && state.analysis) {
        CHARTS.drawTopologyGraph(
          document.getElementById("topologyCanvas"),
          state.analysis.packets,
          state.blockedIps,
          state.topoPhase
        );
      }
      requestAnimationFrame(animate);
    }
    requestAnimationFrame(animate);

    // Live packet generator
    setInterval(() => {
      if (!state.live || state.importMode) return;
      const burst = state.scenario === "ddos" ? 4 : 2;
      const now = Date.now();
      for (let i = 0; i < burst; i++) {
        state.packets.push(DATA.createScenarioPacket(state.scenario, now + i * 60));
      }
      if (state.packets.length > MAX_PACKETS) {
        state.packets = state.packets.slice(-MAX_PACKETS);
      }
      recomputeAndRender();
    }, 1500);
  }

  function init() {
    state.packets = DATA.seedBatch(state.scenario, 42);
    bindEvents();
    recomputeAndRender();
    addAiMessage(
      "assistant",
      "Welcome to CYBERSHEILD AI Copilot! I analyze your live network capture in real time. Ask me to summarize threats, list critical alerts, identify top talkers, or check for DNS tunneling and port scans."
    );
    startLoops();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
