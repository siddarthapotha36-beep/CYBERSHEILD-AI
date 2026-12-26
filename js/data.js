(function () {
  const INTERNAL_HOSTS = [
    { ip: "10.0.1.12", label: "web-prod-01", role: "server" },
    { ip: "10.0.1.24", label: "api-gw-02", role: "server" },
    { ip: "10.0.1.40", label: "db-cluster-01", role: "database" },
    { ip: "10.0.2.15", label: "ws-admin-07", role: "workstation" },
    { ip: "10.0.2.33", label: "ws-dev-14", role: "workstation" },
    { ip: "10.0.2.58", label: "ws-fin-09", role: "workstation" },
    { ip: "10.0.0.1", label: "core-gw", role: "gateway" }
  ];

  const EXTERNAL_BENIGN = [
    { ip: "1.1.1.1", geo: "Global (Cloudflare DNS)" },
    { ip: "8.8.8.8", geo: "US (Google DNS)" },
    { ip: "151.101.1.140", geo: "US (CDN Edge)" },
    { ip: "13.107.42.14", geo: "US (Microsoft Cloud)" },
    { ip: "52.94.236.248", geo: "EU (AWS API)" },
    { ip: "140.82.121.4", geo: "US (GitHub)" },
    { ip: "34.117.59.81", geo: "EU (Cloud Storage)" }
  ];

  const EXTERNAL_SUSPECT = [
    { ip: "185.220.101.44", geo: "DE (Exit Relay)" },
    { ip: "91.214.124.88", geo: "RU (Unverified ASN)" },
    { ip: "45.155.205.233", geo: "NL (Bulletproof Host)" },
    { ip: "194.26.135.72", geo: "SC (Scanner Cluster)" },
    { ip: "103.149.28.19", geo: "HK (Proxy Node)" }
  ];

  const SERVICE_PORTS = {
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "TLS",
    445: "SMB",
    3306: "MYSQL",
    3389: "RDP",
    5432: "PGSQL",
    8080: "HTTP-ALT"
  };

  const BENIGN_DOMAINS = [
    "api.github.com",
    "cdn.cloudflare.net",
    "updates.microsoft.com",
    "telemetry.cybersheild.internal",
    "auth.corp.example",
    "assets.cloudfront.net",
    "slack.com"
  ];

  const SCENARIOS = {
    balanced: {
      id: "balanced",
      name: "Enterprise Live Monitor",
      description: "Normal corporate traffic mixed with occasional reconnaissance probes."
    },
    ddos: {
      id: "ddos",
      name: "DDoS SYN Flood Attack",
      description: "High-volume spoofed TCP SYN packets targeting api-gw-02:443."
    },
    dns_tunnel: {
      id: "dns_tunnel",
      name: "DNS Tunneling Exfiltration",
      description: "High-entropy encoded DNS subdomains leaking data from ws-fin-09."
    },
    port_scan: {
      id: "port_scan",
      name: "Port Scan Reconnaissance",
      description: "Automated horizontal & vertical port sweep from an external scanner."
    },
    ssh_brute: {
      id: "ssh_brute",
      name: "SSH Brute-Force Campaign",
      description: "Rapid credential-stuffing authentication bursts against web-prod-01:22."
    }
  };

  function pick(arr) {
    return arr[Math.floor(Math.random() * arr.length)];
  }

  function randInt(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
  }

  function randomHexToken(len) {
    const chars = "abcdef0123456789";
    let out = "";
    for (let i = 0; i < len; i++) {
      out += chars[Math.floor(Math.random() * chars.length)];
    }
    return out;
  }

  function randomBase32Token(len) {
    const chars = "abcdefghijklmnopqrstuvwxyz234567";
    let out = "";
    for (let i = 0; i < len; i++) {
      out += chars[Math.floor(Math.random() * chars.length)];
    }
    return out;
  }

  let seqId = 1000;
  let scanPortCursor = 20;
  const scanPorts = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017];

  function createBenignPacket(timestamp) {
    const roll = Math.random();
    const internal = pick(INTERNAL_HOSTS.filter(h => h.role !== "gateway"));
    const external = pick(EXTERNAL_BENIGN);
    const id = ++seqId;

    if (roll < 0.42) {
      return {
        id,
        timestamp,
        srcIp: internal.ip,
        dstIp: external.ip,
        srcPort: randInt(49152, 65000),
        dstPort: 443,
        protocol: "TLS",
        flags: Math.random() < 0.15 ? "SYN" : "ACK,PSH",
        length: randInt(180, 1460),
        ttl: 64,
        info: `TLSv1.3 Application Data (${pick(BENIGN_DOMAINS)})`,
        payload: `TLS13 app_data host=${pick(BENIGN_DOMAINS)} cipher=TLS_AES_256_GCM_SHA384`,
        geo: external.geo,
        direction: "outbound"
      };
    }

    if (roll < 0.62) {
      const domain = pick(BENIGN_DOMAINS);
      return {
        id,
        timestamp,
        srcIp: internal.ip,
        dstIp: Math.random() < 0.5 ? "1.1.1.1" : "8.8.8.8",
        srcPort: randInt(49152, 65000),
        dstPort: 53,
        protocol: "DNS",
        flags: "QUERY",
        length: randInt(64, 148),
        ttl: 64,
        info: `Standard query A ${domain}`,
        payload: `DNS Q A ${domain} recursion=1`,
        geo: "DNS Resolver",
        direction: "outbound"
      };
    }

    if (roll < 0.78) {
      return {
        id,
        timestamp,
        srcIp: external.ip,
        dstIp: "10.0.1.12",
        srcPort: randInt(40000, 65000),
        dstPort: 443,
        protocol: "HTTPS",
        flags: "ACK",
        length: randInt(240, 1380),
        ttl: randInt(48, 59),
        info: `HTTPS 200 OK GET /api/v2/health`,
        payload: `GET /api/v2/health HTTP/2 200 OK latency=${randInt(4, 28)}ms`,
        geo: external.geo,
        direction: "inbound"
      };
    }

    if (roll < 0.9) {
      return {
        id,
        timestamp,
        srcIp: internal.ip,
        dstIp: "10.0.1.40",
        srcPort: randInt(49152, 65000),
        dstPort: 5432,
        protocol: "TCP",
        flags: "ACK,PSH",
        length: randInt(120, 890),
        ttl: 64,
        info: `Internal DB session query 10.0.1.40:5432`,
        payload: `PGSQL BIND SELECT id, status FROM sessions WHERE active=true`,
        geo: "Internal LAN",
        direction: "internal"
      };
    }

    return {
      id,
      timestamp,
      srcIp: "10.0.0.1",
      dstIp: internal.ip,
      srcPort: 0,
      dstPort: 0,
      protocol: "ICMP",
      flags: "ECHO",
      length: 64,
      ttl: 64,
      info: `Echo (ping) request seq=${id % 500}`,
      payload: `ICMP echo request type=8 code=0`,
      geo: "Internal LAN",
      direction: "internal"
    };
  }

  function createScenarioPacket(scenario, timestamp) {
    const id = ++seqId;

    if (scenario === "ddos") {
      if (Math.random() < 0.72) {
        const spoofIp = `${randInt(11, 220)}.${randInt(1, 250)}.${randInt(1, 250)}.${randInt(1, 250)}`;
        return {
          id,
          timestamp,
          srcIp: spoofIp,
          dstIp: "10.0.1.24",
          srcPort: randInt(1024, 65500),
          dstPort: 443,
          protocol: "TCP",
          flags: "SYN",
          length: 60,
          ttl: randInt(32, 128),
          info: `[SYN] Seq=0 Win=64240 Len=0 (High-rate flood)`,
          payload: `TCP SYN flood burst dst=10.0.1.24:443 win=64240`,
          geo: "Distributed Botnet",
          direction: "inbound"
        };
      }
      return createBenignPacket(timestamp);
    }

    if (scenario === "dns_tunnel") {
      if (Math.random() < 0.56) {
        const encoded = `${randomBase32Token(28)}.${randomBase32Token(18)}.exfil-sync.top`;
        return {
          id,
          timestamp,
          srcIp: "10.0.2.58",
          dstIp: "103.149.28.19",
          srcPort: randInt(49152, 65000),
          dstPort: 53,
          protocol: "DNS",
          flags: "QUERY",
          length: randInt(190, 290),
          ttl: 64,
          info: `Standard query TXT ${encoded}`,
          payload: `DNS Q TXT ${encoded} chunk=${randomHexToken(16)}`,
          geo: "HK (Proxy Node)",
          direction: "outbound"
        };
      }
      return createBenignPacket(timestamp);
    }

    if (scenario === "port_scan") {
      if (Math.random() < 0.62) {
        const dstPort = scanPorts[scanPortCursor % scanPorts.length];
        scanPortCursor++;
        return {
          id,
          timestamp,
          srcIp: "194.26.135.72",
          dstIp: "10.0.1.12",
          srcPort: randInt(35000, 62000),
          dstPort,
          protocol: dstPort === 53 ? "UDP" : "TCP",
          flags: dstPort === 53 ? "PROBE" : "SYN",
          length: 54,
          ttl: 44,
          info: `Probe ${SERVICE_PORTS[dstPort] || "PORT-" + dstPort} (${dstPort}) [SYN]`,
          payload: `SYN scan probe target=10.0.1.12:${dstPort} tool=masscan`,
          geo: "SC (Scanner Cluster)",
          direction: "inbound"
        };
      }
      return createBenignPacket(timestamp);
    }

    if (scenario === "ssh_brute") {
      if (Math.random() < 0.58) {
        const attacker = pick(EXTERNAL_SUSPECT.slice(0, 3));
        const user = pick(["root", "admin", "ubuntu", "deploy", "postgres", "oracle"]);
        return {
          id,
          timestamp,
          srcIp: attacker.ip,
          dstIp: "10.0.1.12",
          srcPort: randInt(33000, 61000),
          dstPort: 22,
          protocol: "SSH",
          flags: "ACK,PSH",
          length: randInt(140, 260),
          ttl: 49,
          info: `SSHv2 Auth Failed user=${user} (password retry)`,
          payload: `SSH-2.0-OpenSSH_8.9 AUTH_FAIL user=${user} method=password`,
          geo: attacker.geo,
          direction: "inbound"
        };
      }
      return createBenignPacket(timestamp);
    }

    // Balanced enterprise traffic with occasional real threats
    const threatRoll = Math.random();
    if (threatRoll < 0.045) {
      const attacker = pick(EXTERNAL_SUSPECT);
      return {
        id,
        timestamp,
        srcIp: attacker.ip,
        dstIp: "10.0.1.12",
        srcPort: randInt(35000, 64000),
        dstPort: 80,
        protocol: "HTTP",
        flags: "ACK,PSH",
        length: randInt(420, 760),
        ttl: 46,
        info: `GET /login?user=admin' OR 1=1-- HTTP/1.1`,
        payload: `GET /login?user=admin' UNION SELECT password FROM users-- HTTP/1.1`,
        geo: attacker.geo,
        direction: "inbound"
      };
    }
    if (threatRoll < 0.085) {
      const dstPort = scanPorts[scanPortCursor % scanPorts.length];
      scanPortCursor++;
      return {
        id,
        timestamp,
        srcIp: "194.26.135.72",
        dstIp: "10.0.1.12",
        srcPort: randInt(40000, 64000),
        dstPort,
        protocol: "TCP",
        flags: "SYN",
        length: 54,
        ttl: 45,
        info: `Unusual SYN probe port ${dstPort} (${SERVICE_PORTS[dstPort] || "UNKNOWN"})`,
        payload: `TCP SYN scan attempt target=10.0.1.12:${dstPort}`,
        geo: "SC (Scanner Cluster)",
        direction: "inbound"
      };
    }
    if (threatRoll < 0.115) {
      const encoded = `${randomBase32Token(24)}.c2-relay.xyz`;
      return {
        id,
        timestamp,
        srcIp: "10.0.2.33",
        dstIp: "103.149.28.19",
        srcPort: randInt(49152, 65000),
        dstPort: 53,
        protocol: "DNS",
        flags: "QUERY",
        length: 218,
        ttl: 64,
        info: `Suspicious high-entropy DNS query TXT ${encoded}`,
        payload: `DNS Q TXT ${encoded} payload=${randomHexToken(20)}`,
        geo: "HK (Proxy Node)",
        direction: "outbound"
      };
    }

    return createBenignPacket(timestamp);
  }

  window.CYBERSHEILD_DATA = {
    INTERNAL_HOSTS,
    EXTERNAL_BENIGN,
    EXTERNAL_SUSPECT,
    SERVICE_PORTS,
    SCENARIOS,
    createScenarioPacket,
    seedBatch(scenario, count) {
      const packets = [];
      const now = Date.now();
      for (let i = count - 1; i >= 0; i--) {
        packets.push(createScenarioPacket(scenario, now - i * 850));
      }
      return packets;
    }
  };
})();
