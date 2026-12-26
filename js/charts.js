(function () {
  const PROTO_COLORS = {
    TLS: "#10b981",
    HTTPS: "#34d399",
    TCP: "#22d3ee",
    UDP: "#38bdf8",
    DNS: "#a78bfa",
    SSH: "#f59e0b",
    HTTP: "#f97316",
    ICMP: "#ef4444"
  };

  function getProtoColor(proto) {
    return PROTO_COLORS[(proto || "").toUpperCase()] || "#64748b";
  }

  function resizeCanvas(canvas) {
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return null;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const width = Math.round(rect.width);
    const height = Math.round(rect.height);
    if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
      canvas.width = width * dpr;
      canvas.height = height * dpr;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, width, height };
  }

  // Hero mini animated telemetry waveform
  function drawHeroWave(canvas, tick) {
    const info = resizeCanvas(canvas);
    if (!info) return;
    const { ctx, width, height } = info;

    ctx.clearRect(0, 0, width, height);

    // subtle horizontal grid
    ctx.strokeStyle = "rgba(148,163,184,0.08)";
    ctx.lineWidth = 1;
    for (let y = 28; y < height; y += 34) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(width, y);
      ctx.stroke();
    }

    const drawSeries = (color, fillTop, amp, freq, phase, baseOffset) => {
      const grad = ctx.createLinearGradient(0, 0, 0, height);
      grad.addColorStop(0, fillTop);
      grad.addColorStop(1, "rgba(5,8,15,0)");

      ctx.beginPath();
      const steps = 60;
      for (let i = 0; i <= steps; i++) {
        const x = (i / steps) * width;
        const spike = Math.exp(-Math.pow((i - ((tick * 0.55) % 68)) / 3.2, 2)) * (amp * 0.9);
        const y =
          height * baseOffset -
          Math.sin(i * freq + tick * 0.08 + phase) * amp -
          Math.cos(i * freq * 0.45 - tick * 0.04) * (amp * 0.35) -
          spike;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }

      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.lineTo(width, height);
      ctx.lineTo(0, height);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();
    };

    drawSeries("rgba(34,211,238,0.95)", "rgba(34,211,238,0.22)", 16, 0.28, 0, 0.62);
    drawSeries("rgba(16,185,129,0.75)", "rgba(16,185,129,0.12)", 10, 0.21, 1.8, 0.74);

    // Anomaly scanner marker
    const scanX = ((tick * 4) % (width + 40)) - 20;
    const scanGrad = ctx.createLinearGradient(scanX - 24, 0, scanX, 0);
    scanGrad.addColorStop(0, "rgba(34,211,238,0)");
    scanGrad.addColorStop(1, "rgba(34,211,238,0.28)");
    ctx.fillStyle = scanGrad;
    ctx.fillRect(scanX - 24, 0, 24, height);
  }

  let throughputPoints = [];

  function drawThroughputChart(canvas, timeline) {
    const info = resizeCanvas(canvas);
    if (!info) return;
    const { ctx, width, height } = info;
    ctx.clearRect(0, 0, width, height);

    if (!timeline || !timeline.length) return;

    const pad = { top: 20, right: 18, bottom: 32, left: 48 };
    const innerW = width - pad.left - pad.right;
    const innerH = height - pad.top - pad.bottom;

    const maxKbps = Math.max(20, ...timeline.map(d => d.kbps)) * 1.18;

    // Horizontal grid + Y labels
    ctx.font = '11px "JetBrains Mono", Consolas, monospace';
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    const gridLines = 4;
    for (let i = 0; i <= gridLines; i++) {
      const y = pad.top + (innerH * i) / gridLines;
      const val = maxKbps * (1 - i / gridLines);
      ctx.strokeStyle = "rgba(148,163,184,0.1)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();

      ctx.fillStyle = "#64748b";
      ctx.fillText(val >= 1000 ? `${(val / 1000).toFixed(1)}M` : `${Math.round(val)}k`, pad.left - 8, y);
    }

    const pts = timeline.map((d, idx) => ({
      x: pad.left + (innerW * idx) / Math.max(1, timeline.length - 1),
      y: pad.top + innerH - (d.kbps / maxKbps) * innerH,
      data: d
    }));
    throughputPoints = pts;

    // Area gradient
    const areaGrad = ctx.createLinearGradient(0, pad.top, 0, pad.top + innerH);
    areaGrad.addColorStop(0, "rgba(34,211,238,0.28)");
    areaGrad.addColorStop(1, "rgba(34,211,238,0.01)");

    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 1; i < pts.length; i++) {
      const xc = (pts[i - 1].x + pts[i].x) / 2;
      ctx.bezierCurveTo(xc, pts[i - 1].y, xc, pts[i].y, pts[i].x, pts[i].y);
    }
    ctx.lineTo(pts[pts.length - 1].x, pad.top + innerH);
    ctx.lineTo(pts[0].x, pad.top + innerH);
    ctx.closePath();
    ctx.fillStyle = areaGrad;
    ctx.fill();

    // Stroke line
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 1; i < pts.length; i++) {
      const xc = (pts[i - 1].x + pts[i].x) / 2;
      ctx.bezierCurveTo(xc, pts[i - 1].y, xc, pts[i].y, pts[i].x, pts[i].y);
    }
    ctx.strokeStyle = "#22d3ee";
    ctx.lineWidth = 2.4;
    ctx.stroke();

    // Anomaly markers & X labels
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    pts.forEach((pt, idx) => {
      if (pt.data.anomalies > 0) {
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 7, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(239,68,68,0.25)";
        ctx.fill();

        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 3.6, 0, Math.PI * 2);
        ctx.fillStyle = "#ef4444";
        ctx.fill();
      } else if (idx % 3 === 0) {
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 2.5, 0, Math.PI * 2);
        ctx.fillStyle = "#22d3ee";
        ctx.fill();
      }

      if (idx % 4 === 0 || idx === pts.length - 1) {
        ctx.fillStyle = "#64748b";
        ctx.fillText(pt.data.label, pt.x, pad.top + innerH + 10);
      }
    });
  }

  function bindThroughputTooltip(canvas, tooltipEl) {
    if (!canvas || !tooltipEl) return;
    canvas.addEventListener("mousemove", e => {
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      let nearest = null;
      let bestDist = Infinity;
      for (const pt of throughputPoints) {
        const dist = Math.abs(pt.x - mx);
        if (dist < bestDist) {
          bestDist = dist;
          nearest = pt;
        }
      }
      if (nearest && bestDist < 42) {
        tooltipEl.style.opacity = "1";
        tooltipEl.style.left = `${e.clientX + 14}px`;
        tooltipEl.style.top = `${e.clientY - 14}px`;
        tooltipEl.innerHTML = [
          `<div style="color:#22d3ee;font-weight:700;margin-bottom:3px">${nearest.data.label}</div>`,
          `Throughput: ${nearest.data.kbps} kbps`,
          `Packets: ${nearest.data.packets}`,
          `Anomalies: <span style="color:${nearest.data.anomalies ? "#ef4444" : "#10b981"}">${nearest.data.anomalies}</span>`
        ].join("<br>");
      } else {
        tooltipEl.style.opacity = "0";
      }
    });
    canvas.addEventListener("mouseleave", () => {
      tooltipEl.style.opacity = "0";
    });
  }

  function drawProtocolDonut(canvas, protocols) {
    const info = resizeCanvas(canvas);
    if (!info) return;
    const { ctx, width, height } = info;
    ctx.clearRect(0, 0, width, height);

    const cx = width / 2;
    const cy = height / 2;
    const radius = Math.min(width, height) * 0.41;
    const thickness = 22;

    const total = protocols.reduce((acc, p) => acc + p.count, 0);
    if (!total) {
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(148,163,184,0.16)";
      ctx.lineWidth = thickness;
      ctx.stroke();
      return;
    }

    let angle = -Math.PI / 2;
    protocols.forEach(p => {
      const slice = (p.count / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, angle, angle + slice - 0.03);
      ctx.strokeStyle = getProtoColor(p.protocol);
      ctx.lineWidth = thickness;
      ctx.lineCap = "butt";
      ctx.stroke();
      angle += slice;
    });

    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillStyle = "#f1f5f9";
    ctx.font = '800 22px "JetBrains Mono", Consolas, monospace';
    ctx.fillText(String(total), cx, cy - 6);
    ctx.fillStyle = "#64748b";
    ctx.font = '600 10px "Inter", "Segoe UI", sans-serif';
    ctx.fillText("FRAMES", cx, cy + 15);
  }

  function drawPortsBarChart(canvas, topPorts) {
    const info = resizeCanvas(canvas);
    if (!info) return;
    const { ctx, width, height } = info;
    ctx.clearRect(0, 0, width, height);

    if (!topPorts || !topPorts.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = '13px "Inter", sans-serif';
      ctx.textAlign = "center";
      ctx.fillText("No destination port data", width / 2, height / 2);
      return;
    }

    const pad = { top: 20, right: 14, bottom: 38, left: 36 };
    const innerW = width - pad.left - pad.right;
    const innerH = height - pad.top - pad.bottom;
    const maxVal = Math.max(1, ...topPorts.map(p => p.count));

    const barGap = 14;
    const barW = Math.min(48, (innerW - barGap * (topPorts.length - 1)) / topPorts.length);
    const totalGroupW = barW * topPorts.length + barGap * (topPorts.length - 1);
    const startX = pad.left + (innerW - totalGroupW) / 2;

    topPorts.forEach((p, idx) => {
      const h = Math.max(4, (p.count / maxVal) * innerH);
      const x = startX + idx * (barW + barGap);
      const y = pad.top + innerH - h;

      const grad = ctx.createLinearGradient(0, y, 0, pad.top + innerH);
      const risky = [22, 23, 445, 3389, 1433, 6379].includes(p.port);
      if (risky) {
        grad.addColorStop(0, "#f59e0b");
        grad.addColorStop(1, "rgba(245,158,11,0.25)");
      } else {
        grad.addColorStop(0, "#22d3ee");
        grad.addColorStop(1, "rgba(16,185,129,0.25)");
      }

      ctx.fillStyle = grad;
      roundRect(ctx, x, y, barW, h, 5);
      ctx.fill();

      ctx.textAlign = "center";
      ctx.fillStyle = "#e2e8f0";
      ctx.font = '700 10px "JetBrains Mono", Consolas, monospace';
      ctx.fillText(String(p.count), x + barW / 2, y - 10);

      ctx.fillStyle = "#94a3b8";
      ctx.font = '600 10px "JetBrains Mono", Consolas, monospace';
      ctx.fillText(`:${p.port}`, x + barW / 2, pad.top + innerH + 14);
      ctx.fillStyle = "#64748b";
      ctx.font = '500 9px "Inter", sans-serif';
      ctx.fillText(p.service.slice(0, 7), x + barW / 2, pad.top + innerH + 27);
    });
  }

  function roundRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h);
    ctx.lineTo(x, y + h);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();
  }

  // Animated Live Network Topology Graph
  function drawTopologyGraph(canvas, packets, blockedIps, phase) {
    const info = resizeCanvas(canvas);
    if (!info) return;
    const { ctx, width, height } = info;
    ctx.clearRect(0, 0, width, height);

    const blockedSet = new Set(blockedIps || []);
    const recent = packets.slice(-26);

    // Subtle radar rings centered at gateway
    const gw = { x: width * 0.5, y: height * 0.5, label: "CYBERSHEILD GW", sub: "10.0.0.1" };
    ctx.strokeStyle = "rgba(34,211,238,0.06)";
    ctx.lineWidth = 1;
    [55, 110, 175].forEach(r => {
      ctx.beginPath();
      ctx.arc(gw.x, gw.y, r, 0, Math.PI * 2);
      ctx.stroke();
    });

    // External nodes (left)
    const extIps = [];
    const intIps = [];
    recent.forEach(p => {
      const addNode = (ip, isThreat) => {
        if (ip === "10.0.0.1") return;
        const list = ip.startsWith("10.") ? intIps : extIps;
        const existing = list.find(n => n.ip === ip);
        if (existing) {
          existing.threat = existing.threat || isThreat;
          existing.hits++;
        } else if (list.length < 5) {
          list.push({ ip, threat: isThreat, hits: 1 });
        }
      };
      const isThreat = p.severity === "high" || p.severity === "critical";
      addNode(p.srcIp, isThreat);
      addNode(p.dstIp, isThreat);
    });

    const nodePositions = new Map();
    nodePositions.set("10.0.0.1", gw);

    extIps.forEach((n, idx) => {
      const y = ((idx + 1) / (extIps.length + 1)) * height;
      const pos = { x: width * 0.16, y, ip: n.ip, threat: n.threat, side: "ext" };
      nodePositions.set(n.ip, pos);
    });

    intIps.forEach((n, idx) => {
      const y = ((idx + 1) / (intIps.length + 1)) * height;
      const pos = { x: width * 0.84, y, ip: n.ip, threat: n.threat, side: "int" };
      nodePositions.set(n.ip, pos);
    });

    // Draw edges + animated packet pulses
    recent.forEach((p, idx) => {
      const src = nodePositions.get(p.srcIp);
      const dst = nodePositions.get(p.dstIp);
      if (!src || !dst) return;

      const isCrit = p.severity === "critical";
      const isHigh = p.severity === "high";
      const stroke = blockedSet.has(p.srcIp)
        ? "rgba(239,68,68,0.28)"
        : isCrit
          ? "rgba(239,68,68,0.6)"
          : isHigh
            ? "rgba(245,158,11,0.52)"
            : "rgba(34,211,238,0.25)";

      // curve via gateway
      ctx.beginPath();
      ctx.moveTo(src.x, src.y);
      ctx.quadraticCurveTo(gw.x, gw.y, dst.x, dst.y);
      ctx.strokeStyle = stroke;
      ctx.lineWidth = isCrit || isHigh ? 1.8 : 1.1;
      ctx.stroke();

      // Animated dot moving along quadratic curve
      const t = ((phase * 0.015 + idx * 0.23) % 1);
      const inv = 1 - t;
      const px = inv * inv * src.x + 2 * inv * t * gw.x + t * t * dst.x;
      const py = inv * inv * src.y + 2 * inv * t * gw.y + t * t * dst.y;
      ctx.beginPath();
      ctx.arc(px, py, isCrit ? 4 : 2.8, 0, Math.PI * 2);
      ctx.fillStyle = isCrit ? "#ef4444" : isHigh ? "#f59e0b" : "#22d3ee";
      ctx.fill();
    });

    // Draw peripheral nodes
    const drawNode = (pos, color, label, blocked) => {
      ctx.beginPath();
      ctx.arc(pos.x, pos.y, 12, 0, Math.PI * 2);
      ctx.fillStyle = blocked ? "rgba(239,68,68,0.18)" : "rgba(13,20,34,0.95)";
      ctx.fill();
      ctx.strokeStyle = blocked ? "#ef4444" : color;
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(pos.x, pos.y, 4, 0, Math.PI * 2);
      ctx.fillStyle = blocked ? "#ef4444" : color;
      ctx.fill();

      ctx.font = '600 10px "JetBrains Mono", Consolas, monospace';
      ctx.fillStyle = "#cbd5e1";
      ctx.textAlign = "center";
      ctx.fillText(label, pos.x, pos.y + 23);
    };

    extIps.forEach(n => {
      const pos = nodePositions.get(n.ip);
      drawNode(pos, n.threat ? "#ef4444" : "#38bdf8", n.ip, blockedSet.has(n.ip));
    });

    intIps.forEach(n => {
      const pos = nodePositions.get(n.ip);
      drawNode(pos, n.threat ? "#f59e0b" : "#10b981", n.ip, blockedSet.has(n.ip));
    });

    // Draw central gateway shield node
    ctx.beginPath();
    ctx.arc(gw.x, gw.y, 26, 0, Math.PI * 2);
    ctx.fillStyle = "rgba(34,211,238,0.12)";
    ctx.fill();
    ctx.strokeStyle = "#22d3ee";
    ctx.lineWidth = 2.2;
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(gw.x, gw.y, 16, 0, Math.PI * 2);
    ctx.fillStyle = "#080d17";
    ctx.fill();
    ctx.strokeStyle = "#10b981";
    ctx.lineWidth = 1.6;
    ctx.stroke();

    ctx.fillStyle = "#22d3ee";
    ctx.font = '800 9px "JetBrains Mono", Consolas, monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("AI-FW", gw.x, gw.y);

    ctx.fillStyle = "#e2e8f0";
    ctx.font = '700 10px "Inter", sans-serif';
    ctx.fillText("CORE GATEWAY", gw.x, gw.y + 39);

    // Side labels
    ctx.font = '700 10px "Inter", sans-serif';
    ctx.fillStyle = "#64748b";
    ctx.textAlign = "left";
    ctx.fillText("EXTERNAL ORIGINS", 14, 18);
    ctx.textAlign = "right";
    ctx.fillText("INTERNAL ASSETS", width - 14, 18);
  }

  window.CYBERSHEILD_CHARTS = {
    getProtoColor,
    drawHeroWave,
    drawThroughputChart,
    bindThroughputTooltip,
    drawProtocolDonut,
    drawPortsBarChart,
    drawTopologyGraph
  };
})();
