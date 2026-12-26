(function () {
  const SEVERITY_ORDER = { low: 0, medium: 1, high: 2, critical: 3 };

  const SIGNATURE_RULES = [
    {
      id: "CS-SIG-001",
      name: "SQL Injection Attempt",
      severity: "critical",
      score: 92,
      regex: /(union\s+select|or\s+1\s*=\s*1|drop\s+table|information_schema|'--)/i,
      recommendation: "Block source IP at WAF/edge firewall and verify parameterized SQL queries."
    },
    {
      id: "CS-SIG-002",
      name: "Cross-Site Scripting (XSS)",
      severity: "high",
      score: 76,
      regex: /(<script|javascript:|onerror\s*=|document\.cookie)/i,
      recommendation: "Sanitize untrusted input and enforce strict Content-Security-Policy headers."
    },
    {
      id: "CS-SIG-003",
      name: "Path Traversal Probe",
      severity: "high",
      score: 80,
      regex: /(\.\.\/|\.\.\\|\/etc\/passwd|win\.ini)/i,
      recommendation: "Restrict file serving paths and inspect web server access logs."
    },
    {
      id: "CS-SIG-004",
      name: "SSH Authentication Brute-Force",
      severity: "high",
      score: 78,
      regex: /(AUTH_FAIL|Auth Failed|password retry|Failed password)/i,
      recommendation: "Enforce SSH key-only login, rate-limit port 22, and quarantine offending IP."
    },
    {
      id: "CS-SIG-005",
      name: "Known Scanner Footprint",
      severity: "medium",
      score: 58,
      regex: /(masscan|nmap|zmap|nikto|sqlmap|scan probe)/i,
      recommendation: "Drop unsolicited SYN scans on perimeter firewall and monitor host for follow-up."
    }
  ];

  function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freq = {};
    for (let i = 0; i < str.length; i++) {
      freq[str[i]] = (freq[str[i]] || 0) + 1;
    }
    let entropy = 0;
    const len = str.length;
    for (const ch in freq) {
      const p = freq[ch] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function extractDomain(text) {
    if (!text) return "";
    const match = text.match(/([a-z0-9-]+\.){2,}[a-z]{2,}/i);
    return match ? match[0] : "";
  }

  function maxSeverity(a, b) {
    return SEVERITY_ORDER[b] > SEVERITY_ORDER[a] ? b : a;
  }

  function analyzePackets(packets, blockedIps) {
    const blockedSet = new Set(blockedIps || []);
    const srcPortsMap = new Map();
    const synCountByDst = new Map();
    const synCountBySrc = new Map();
    const sshFailBySrc = new Map();
    const dnsPacketsBySrc = new Map();
    const srcBytes = new Map();
    const dstPortCounts = new Map();
    const protoCounts = new Map();
    const ipSet = new Set();

    let totalBytes = 0;
    let anomalyScoreSum = 0;
    let threatPacketCount = 0;
    const alertsMap = new Map();

    // Pass 1: Behavioral aggregation
    for (const p of packets) {
      totalBytes += Number(p.length) || 0;
      ipSet.add(p.srcIp);
      ipSet.add(p.dstIp);

      const proto = (p.protocol || "TCP").toUpperCase();
      protoCounts.set(proto, (protoCounts.get(proto) || 0) + 1);

      if (p.dstPort) {
        dstPortCounts.set(p.dstPort, (dstPortCounts.get(p.dstPort) || 0) + 1);
      }

      srcBytes.set(p.srcIp, (srcBytes.get(p.srcIp) || 0) + (Number(p.length) || 0));

      if (!srcPortsMap.has(p.srcIp)) srcPortsMap.set(p.srcIp, new Set());
      if (p.dstPort) srcPortsMap.get(p.srcIp).add(p.dstPort);

      const flags = (p.flags || "").toUpperCase();
      if (flags.includes("SYN") && !flags.includes("ACK")) {
        const dstKey = `${p.dstIp}:${p.dstPort}`;
        synCountByDst.set(dstKey, (synCountByDst.get(dstKey) || 0) + 1);
        synCountBySrc.set(p.srcIp, (synCountBySrc.get(p.srcIp) || 0) + 1);
      }

      if (proto === "SSH" && /(fail|retry)/i.test(`${p.info} ${p.payload}`)) {
        sshFailBySrc.set(p.srcIp, (sshFailBySrc.get(p.srcIp) || 0) + 1);
      }

      if (proto === "DNS") {
        dnsPacketsBySrc.set(p.srcIp, (dnsPacketsBySrc.get(p.srcIp) || 0) + 1);
      }
    }

    function registerAlert(key, alert) {
      if (!alertsMap.has(key)) {
        alertsMap.set(key, {
          ...alert,
          key,
          count: 1,
          lastSeen: alert.timestamp,
          status: blockedSet.has(alert.srcIp) ? "quarantined" : "open"
        });
      } else {
        const existing = alertsMap.get(key);
        existing.count += 1;
        existing.lastSeen = Math.max(existing.lastSeen, alert.timestamp);
        if (SEVERITY_ORDER[alert.severity] > SEVERITY_ORDER[existing.severity]) {
          existing.severity = alert.severity;
        }
        existing.riskScore = Math.max(existing.riskScore, alert.riskScore);
        if (blockedSet.has(existing.srcIp)) existing.status = "quarantined";
      }
    }

    // Pass 2: Per-packet scoring + AI detection rationale
    const analyzed = packets.map(p => {
      let score = 6;
      let severity = "low";
      const reasons = [];
      const combinedText = `${p.info || ""} ${p.payload || ""}`;
      const proto = (p.protocol || "TCP").toUpperCase();

      // Rule signatures
      for (const rule of SIGNATURE_RULES) {
        if (rule.regex.test(combinedText)) {
          score = Math.max(score, rule.score);
          severity = maxSeverity(severity, rule.severity);
          reasons.push(`${rule.id}: ${rule.name}`);
          registerAlert(`${rule.id}:${p.srcIp}`, {
            id: `${rule.id}-${p.srcIp}`,
            ruleId: rule.id,
            title: rule.name,
            severity: rule.severity,
            riskScore: rule.score,
            srcIp: p.srcIp,
            dstIp: p.dstIp,
            dstPort: p.dstPort,
            protocol: proto,
            timestamp: p.timestamp,
            description: `Matched payload pattern on ${p.srcIp} -> ${p.dstIp}:${p.dstPort}. Sample: ${p.info}`,
            recommendation: rule.recommendation
          });
        }
      }

      // Entropy check for DNS tunneling
      if (proto === "DNS") {
        const domain = extractDomain(combinedText);
        const subPart = domain ? domain.split(".").slice(0, -2).join(".") : "";
        const entropy = shannonEntropy(subPart);
        if (subPart.length >= 16 && entropy >= 3.65) {
          score = Math.max(score, 86);
          severity = maxSeverity(severity, "critical");
          reasons.push(`DNS Entropy ${entropy.toFixed(2)} bits/char (suspected tunnel/exfiltration)`);
          registerAlert(`CS-AI-DNS:${p.srcIp}`, {
            id: `CS-AI-DNS-${p.srcIp}`,
            ruleId: "CS-AI-DNS",
            title: "DNS Tunneling / Data Exfiltration",
            severity: "critical",
            riskScore: 89,
            srcIp: p.srcIp,
            dstIp: p.dstIp,
            dstPort: 53,
            protocol: "DNS",
            timestamp: p.timestamp,
            description: `High-entropy DNS subdomain (${entropy.toFixed(2)} bits/char) from ${p.srcIp} querying ${domain}.`,
            recommendation: "Isolate workstation, block destination resolver/domain, and inspect outbound processes."
          });
        }
      }

      // Port scan behavioral heuristic
      const distinctPorts = srcPortsMap.get(p.srcIp) ? srcPortsMap.get(p.srcIp).size : 0;
      if (distinctPorts >= 5 && (p.flags || "").toUpperCase().includes("SYN")) {
        score = Math.max(score, 74);
        severity = maxSeverity(severity, "high");
        reasons.push(`Port fan-out: ${distinctPorts} unique destination ports from ${p.srcIp}`);
        registerAlert(`CS-AI-SCAN:${p.srcIp}`, {
          id: `CS-AI-SCAN-${p.srcIp}`,
          ruleId: "CS-AI-SCAN",
          title: "Horizontal/Vertical Port Scan",
          severity: "high",
          riskScore: 76,
          srcIp: p.srcIp,
          dstIp: p.dstIp,
          dstPort: p.dstPort,
          protocol: proto,
          timestamp: p.timestamp,
          description: `${p.srcIp} probed ${distinctPorts} distinct ports on target hosts within the active capture window.`,
          recommendation: "Add source IP to perimeter blocklist and enable adaptive SYN rate-limiting."
        });
      }

      // SYN flood heuristic
      const dstKey = `${p.dstIp}:${p.dstPort}`;
      const dstSyns = synCountByDst.get(dstKey) || 0;
      if (dstSyns >= 18 && (p.flags || "").toUpperCase() === "SYN") {
        score = Math.max(score, 94);
        severity = maxSeverity(severity, "critical");
        reasons.push(`SYN flood spike: ${dstSyns} half-open SYN frames toward ${dstKey}`);
        registerAlert(`CS-AI-DDOS:${dstKey}`, {
          id: `CS-AI-DDOS-${dstKey}`,
          ruleId: "CS-AI-DDOS",
          title: "DDoS SYN Flood Detected",
          severity: "critical",
          riskScore: 95,
          srcIp: p.srcIp,
          dstIp: p.dstIp,
          dstPort: p.dstPort,
          protocol: "TCP",
          timestamp: p.timestamp,
          description: `${dstSyns} unacknowledged SYN packets hit ${dstKey} in the current window — service saturation risk.`,
          recommendation: "Enable SYN cookies, activate upstream scrubbing/DDoS mitigation, and rate-limit per ASN."
        });
      }

      // SSH brute force heuristic
      const sshFails = sshFailBySrc.get(p.srcIp) || 0;
      if (sshFails >= 4 && proto === "SSH") {
        score = Math.max(score, 84);
        severity = maxSeverity(severity, "high");
        reasons.push(`Repeated SSH auth failures (${sshFails} attempts)`);
        registerAlert(`CS-AI-SSH:${p.srcIp}`, {
          id: `CS-AI-SSH-${p.srcIp}`,
          ruleId: "CS-AI-SSH",
          title: "Sustained SSH Brute-Force",
          severity: "high",
          riskScore: 84,
          srcIp: p.srcIp,
          dstIp: p.dstIp,
          dstPort: 22,
          protocol: "SSH",
          timestamp: p.timestamp,
          description: `${p.srcIp} triggered ${sshFails} failed SSH authentication events against ${p.dstIp}:22.`,
          recommendation: "Quarantine IP, verify no successful login occurred, and disable password authentication."
        });
      }

      if (blockedSet.has(p.srcIp)) {
        reasons.push("Source IP is currently quarantined by firewall rule");
      }

      // Benign slight variance so scores feel organic
      if (reasons.length === 0) {
        score = Math.min(28, Math.max(4, Math.round(score + (Number(p.length) || 64) / 140)));
      }

      anomalyScoreSum += score;
      if (severity === "high" || severity === "critical" || severity === "medium") {
        threatPacketCount++;
      }

      return {
        ...p,
        protocol: proto,
        riskScore: score,
        severity,
        reasons: reasons.length ? reasons : ["Baseline traffic matches normal enterprise profile"],
        blocked: blockedSet.has(p.srcIp)
      };
    });

    const alerts = Array.from(alertsMap.values()).sort((a, b) => {
      const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (diff !== 0) return diff;
      return b.riskScore - a.riskScore;
    });

    const topTalkers = Array.from(srcBytes.entries())
      .map(([ip, bytes]) => ({
        ip,
        bytes,
        packets: packets.filter(p => p.srcIp === ip).length,
        isThreat: alerts.some(a => a.srcIp === ip && (a.severity === "high" || a.severity === "critical")),
        blocked: blockedSet.has(ip)
      }))
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, 6);

    const topPorts = Array.from(dstPortCounts.entries())
      .filter(([port]) => Number(port) > 0)
      .map(([port, count]) => ({
        port: Number(port),
        service: window.CYBERSHEILD_DATA.SERVICE_PORTS[port] || `PORT-${port}`,
        count
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 7);

    const protocols = Array.from(protoCounts.entries())
      .map(([protocol, count]) => ({ protocol, count }))
      .sort((a, b) => b.count - a.count);

    // Compute time window span
    let spanSec = 10;
    if (packets.length >= 2) {
      const times = packets.map(p => p.timestamp).sort((a, b) => a - b);
      spanSec = Math.max(1, (times[times.length - 1] - times[0]) / 1000);
    }

    const avgRisk = analyzed.length ? anomalyScoreSum / analyzed.length : 0;
    const peakAlertRisk = alerts.length ? alerts[0].riskScore : 0;
    const overallThreatScore = Math.min(100, Math.round(avgRisk * 0.45 + peakAlertRisk * 0.55));

    // Timeline buckets (18 slots)
    const buckets = [];
    const bucketCount = 18;
    const maxTs = packets.length ? Math.max(...packets.map(p => p.timestamp)) : Date.now();
    const minTs = packets.length ? Math.min(...packets.map(p => p.timestamp)) : maxTs - 60000;
    const range = Math.max(18000, maxTs - minTs);
    const step = range / bucketCount;

    for (let i = 0; i < bucketCount; i++) {
      const tStart = minTs + i * step;
      const tEnd = tStart + step;
      const slice = analyzed.filter(p => p.timestamp >= tStart && (i === bucketCount - 1 ? p.timestamp <= tEnd : p.timestamp < tEnd));
      const kbps = slice.reduce((acc, p) => acc + (Number(p.length) || 0) * 8, 0) / 1000 / Math.max(1, step / 1000);
      const anomalies = slice.filter(p => p.severity === "high" || p.severity === "critical").length;
      const d = new Date(tEnd);
      buckets.push({
        label: d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
        kbps: Math.round(kbps * 10) / 10,
        packets: slice.length,
        anomalies
      });
    }

    return {
      packets: analyzed,
      alerts,
      topTalkers,
      topPorts,
      protocols,
      timeline: buckets,
      metrics: {
        packetCount: analyzed.length,
        totalBytes,
        throughputMbps: (totalBytes * 8) / spanSec / 1_000_000,
        packetsPerSec: analyzed.length / spanSec,
        uniqueIps: ipSet.size,
        threatPacketCount,
        openCriticalAlerts: alerts.filter(a => a.severity === "critical" && a.status === "open").length,
        openAlerts: alerts.filter(a => a.status === "open").length,
        overallThreatScore
      }
    };
  }

  function parseUploadedFile(text, fileName) {
    const trimmed = text.trim();
    if (!trimmed) throw new Error("The selected file is empty.");

    // JSON / NDJSON
    if (fileName.toLowerCase().endsWith(".json") || trimmed.startsWith("[") || trimmed.startsWith("{")) {
      let rows = [];
      try {
        const parsed = JSON.parse(trimmed);
        rows = Array.isArray(parsed) ? parsed : (parsed.packets || parsed.records || [parsed]);
      } catch {
        // Try NDJSON
        rows = trimmed.split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));
      }
      return rows.map((r, idx) => normalizeRecord(r, idx));
    }

    // CSV
    const lines = trimmed.split(/\r?\n/).filter(Boolean);
    if (lines.length >= 2 && lines[0].includes(",")) {
      const headers = splitCsvLine(lines[0]).map(h => h.trim().toLowerCase());
      return lines.slice(1).map((line, idx) => {
        const vals = splitCsvLine(line);
        const obj = {};
        headers.forEach((h, i) => { obj[h] = (vals[i] || "").trim(); });
        return normalizeRecord(obj, idx);
      });
    }

    // Plain log lines (e.g. "2026-12-19 10:00:01 TCP 10.0.1.5:443 -> 194.26.135.72:51234 SYN len=64 ...")
    const parsedLines = [];
    lines.forEach((line, idx) => {
      const ipMatches = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g);
      if (ipMatches && ipMatches.length >= 2) {
        const protoMatch = line.match(/\b(TCP|UDP|DNS|TLS|HTTPS|HTTP|SSH|ICMP|SMB)\b/i);
        const lenMatch = line.match(/(?:len|length|bytes)[=:\s]+(\d+)/i);
        const portMatch = line.match(/:(\d{1,5})\b/g) || [];
        const srcPort = portMatch[0] ? parseInt(portMatch[0].slice(1), 10) : 0;
        const dstPort = portMatch[1] ? parseInt(portMatch[1].slice(1), 10) : 0;
        parsedLines.push({
          id: idx + 1,
          timestamp: Date.now() - (lines.length - idx) * 600,
          srcIp: ipMatches[0],
          dstIp: ipMatches[1],
          srcPort,
          dstPort,
          protocol: protoMatch ? protoMatch[1].toUpperCase() : "TCP",
          flags: (line.match(/\b(SYN|ACK|FIN|RST|PSH|QUERY)\b/i) || ["ACK"])[0].toUpperCase(),
          length: lenMatch ? parseInt(lenMatch[1], 10) : 128,
          ttl: 64,
          info: line.slice(0, 120),
          payload: line,
          geo: "Imported Log",
          direction: "imported"
        });
      }
    });

    if (parsedLines.length > 0) return parsedLines;
    throw new Error("Could not recognize format. Upload CSV, JSON/NDJSON, or IP packet logs.");
  }

  function splitCsvLine(line) {
    const out = [];
    let cur = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = !inQuotes;
      } else if (ch === "," && !inQuotes) {
        out.push(cur);
        cur = "";
      } else {
        cur += ch;
      }
    }
    out.push(cur);
    return out;
  }

  function normalizeRecord(r, idx) {
    const pickKey = keys => {
      for (const k of keys) {
        if (r[k] !== undefined && r[k] !== "") return r[k];
      }
      return undefined;
    };
    const tsRaw = pickKey(["timestamp", "time", "ts", "date"]);
    const parsedTs = tsRaw ? (Number(tsRaw) > 1e11 ? Number(tsRaw) : Date.parse(tsRaw)) : NaN;
    return {
      id: Number(pickKey(["id", "no", "frame", "seq"])) || (idx + 1),
      timestamp: Number.isFinite(parsedTs) ? parsedTs : Date.now() - (50 - idx) * 700,
      srcIp: String(pickKey(["srcip", "src_ip", "source", "src", "source_ip"]) || "10.0.0.10"),
      dstIp: String(pickKey(["dstip", "dst_ip", "destination", "dst", "dest_ip"]) || "10.0.1.12"),
      srcPort: Number(pickKey(["srcport", "src_port", "sport"])) || 0,
      dstPort: Number(pickKey(["dstport", "dst_port", "dport", "port"])) || 0,
      protocol: String(pickKey(["protocol", "proto"]) || "TCP").toUpperCase(),
      flags: String(pickKey(["flags", "flag"]) || "ACK").toUpperCase(),
      length: Number(pickKey(["length", "len", "bytes", "size"])) || 128,
      ttl: Number(pickKey(["ttl"])) || 64,
      info: String(pickKey(["info", "summary", "message", "msg"]) || "Imported packet frame"),
      payload: String(pickKey(["payload", "data", "info", "message"]) || ""),
      geo: String(pickKey(["geo", "country", "location"]) || "Imported Capture"),
      direction: String(pickKey(["direction", "dir"]) || "imported")
    };
  }

  function buildHexDump(packet) {
    const raw = `${packet.srcIp}:${packet.srcPort}->${packet.dstIp}:${packet.dstPort} [${packet.protocol} ${packet.flags}] ${packet.payload || packet.info}`;
    const bytes = [];
    for (let i = 0; i < Math.min(raw.length, 160); i++) {
      bytes.push(raw.charCodeAt(i) & 0xff);
    }
    const lines = [];
    for (let offset = 0; offset < bytes.length; offset += 16) {
      const chunk = bytes.slice(offset, offset + 16);
      const addr = offset.toString(16).padStart(4, "0");
      const hex = chunk.map(b => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
      const ascii = chunk.map(b => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");
      lines.push(`${addr}  ${hex}  |${ascii}|`);
    }
    return lines.join("\n");
  }

  function answerSecurityQuery(query, analysis, blockedIps) {
    const q = (query || "").trim().toLowerCase();
    const { metrics, alerts, topTalkers, protocols, topPorts } = analysis;

    if (!q) {
      return "Ask me about threats, top talkers, port scans, DNS tunneling, protocols, or firewall status in the current capture.";
    }

    if (q.includes("summary") || q.includes("overview") || q.includes("status") || q.includes("report")) {
      const topAlert = alerts[0];
      return [
        `CYBERSHEILD AI Capture Summary:`,
        `• Analyzed Packets: ${metrics.packetCount} (${metrics.uniqueIps} unique IPs)`,
        `• Threat Index: ${metrics.overallThreatScore}/100`,
        `• Open Alerts: ${metrics.openAlerts} (${metrics.openCriticalAlerts} critical)`,
        `• Quarantined IPs: ${blockedIps.length}`,
        topAlert
          ? `• Highest Priority: [${topAlert.severity.toUpperCase()}] ${topAlert.title} from ${topAlert.srcIp} (${topAlert.count} hits).`
          : `• No active threat alerts detected in this window.`
      ].join("\n");
    }

    if (q.includes("critical") || q.includes("threat") || q.includes("alert") || q.includes("attack")) {
      if (!alerts.length) {
        return "No suspicious alerts are active in the current capture window. Traffic appears within baseline.";
      }
      const lines = alerts.slice(0, 5).map(
        a => `• [${a.severity.toUpperCase()} | ${a.riskScore}] ${a.title} — ${a.srcIp} -> ${a.dstIp}:${a.dstPort} (${a.count}x, ${a.status})`
      );
      return `Active Detections (${alerts.length} total):\n${lines.join("\n")}\n\nTip: Switch to the Threat Alerts tab to quarantine offending IPs.`;
    }

    if (q.includes("talker") || q.includes("bandwidth") || q.includes("heavy") || q.includes("top ip")) {
      if (!topTalkers.length) return "No IP traffic recorded yet.";
      const lines = topTalkers.slice(0, 5).map(
        t => `• ${t.ip}: ${(t.bytes / 1024).toFixed(1)} KB (${t.packets} packets)${t.isThreat ? " [FLAGGED]" : ""}${t.blocked ? " [BLOCKED]" : ""}`
      );
      return `Top Source Talkers by Volume:\n${lines.join("\n")}`;
    }

    if (q.includes("dns") || q.includes("tunnel") || q.includes("exfil")) {
      const dnsAlerts = alerts.filter(a => a.protocol === "DNS" || a.ruleId === "CS-AI-DNS");
      if (!dnsAlerts.length) {
        return "No DNS tunneling or high-entropy exfiltration patterns were flagged in the current window.";
      }
      return dnsAlerts.map(a => `• ${a.title} from ${a.srcIp} -> ${a.dstIp}:53 (${a.count} queries). Recommendation: ${a.recommendation}`).join("\n");
    }

    if (q.includes("scan") || q.includes("recon")) {
      const scanAlerts = alerts.filter(a => a.ruleId === "CS-AI-SCAN" || a.ruleId === "CS-SIG-005");
      if (!scanAlerts.length) return "No port scan reconnaissance bursts are currently flagged.";
      return scanAlerts.map(a => `• ${a.title}: ${a.description}`).join("\n");
    }

    if (q.includes("ddos") || q.includes("syn") || q.includes("flood")) {
      const ddosAlerts = alerts.filter(a => a.ruleId === "CS-AI-DDOS");
      if (!ddosAlerts.length) return "No active SYN flood or DDoS saturation events detected.";
      return ddosAlerts.map(a => `• ${a.title}: ${a.description}\n  Action: ${a.recommendation}`).join("\n");
    }

    if (q.includes("ssh") || q.includes("brute")) {
      const sshAlerts = alerts.filter(a => a.protocol === "SSH" || a.ruleId === "CS-AI-SSH" || a.ruleId === "CS-SIG-004");
      if (!sshAlerts.length) return "No SSH brute-force attempts detected in this window.";
      return sshAlerts.map(a => `• ${a.title} from ${a.srcIp} (${a.count} hits). ${a.recommendation}`).join("\n");
    }

    if (q.includes("proto") || q.includes("port")) {
      const pList = protocols.slice(0, 5).map(p => `${p.protocol}: ${p.count}`).join(", ");
      const portList = topPorts.slice(0, 5).map(p => `${p.port}/${p.service} (${p.count})`).join(", ");
      return `Protocol Mix: ${pList || "n/a"}\nTop Destination Ports: ${portList || "n/a"}`;
    }

    if (q.includes("block") || q.includes("quarantine") || q.includes("firewall")) {
      return blockedIps.length
        ? `Currently quarantined IPs (${blockedIps.length}): ${blockedIps.join(", ")}.`
        : "No IPs are currently quarantined. Use the Threat Alerts view or Packet Inspector to block a suspicious source.";
    }

    return [
      `I analyzed ${metrics.packetCount} packets against "${query}".`,
      `Current Threat Index is ${metrics.overallThreatScore}/100 with ${alerts.length} alert rule(s) triggered.`,
      `Try asking: "summarize threats", "who are the top talkers?", "is there a DNS tunnel?", "check port scans", or "show protocol mix".`
    ].join("\n");
  }

  window.CYBERSHEILD_ANALYZER = {
    analyzePackets,
    parseUploadedFile,
    buildHexDump,
    answerSecurityQuery,
    shannonEntropy
  };
})();
