// Advanced anomaly detection on top of the basic parser

export interface AnomalyAlert {
  type: "brute_force" | "directory_scan" | "404_spike" | "data_exfil" | "port_scan";
  severity: "critical" | "high" | "medium";
  ip?: string;
  description: string;
  evidence: string;
}

interface LogEntry {
  ip: string;
  hour: number;
  method: string;
  path: string;
  status: number;
  bytes: number;
}

export function detectAnomalies(entries: LogEntry[]): AnomalyAlert[] {
  const alerts: AnomalyAlert[] = [];

  // Group by IP
  const byIP: Record<string, LogEntry[]> = {};
  for (const e of entries) {
    if (!byIP[e.ip]) byIP[e.ip] = [];
    byIP[e.ip].push(e);
  }

  for (const [ip, reqs] of Object.entries(byIP)) {
    const failures = reqs.filter((r) => r.status === 401 || r.status === 403);
    const notFounds = reqs.filter((r) => r.status === 404);
    const loginAttempts = reqs.filter((r) => r.path.includes("login") || r.path.includes("auth"));

    // Brute force: many login attempts with high failure rate
    if (loginAttempts.length > 10) {
      const failRate = failures.length / reqs.length;
      if (failRate > 0.7) {
        alerts.push({
          type: "brute_force",
          severity: failRate > 0.9 ? "critical" : "high",
          ip,
          description: `Brute-force login attack from ${ip}`,
          evidence: `${loginAttempts.length} login attempts, ${Math.round(failRate * 100)}% failure rate`,
        });
      }
    }

    // Directory scan: many 404s hitting sensitive paths
    const sensitivePaths = [".env", "wp-admin", "phpmyadmin", ".git", "admin", "backup", "shell", "config"];
    const sensitiveHits = notFounds.filter((r) => sensitivePaths.some((p) => r.path.toLowerCase().includes(p)));
    if (sensitiveHits.length >= 3) {
      alerts.push({
        type: "directory_scan",
        severity: "high",
        ip,
        description: `Directory traversal scan from ${ip}`,
        evidence: `${sensitiveHits.length} probes to sensitive paths: ${Array.from(new Set(sensitiveHits.map((r) => r.path))).slice(0, 3).join(", ")}`,
      });
    }

    // Data exfiltration: large outbound bytes
    const totalBytes = reqs.reduce((a, r) => a + r.bytes, 0);
    const successReqs = reqs.filter((r) => r.status === 200);
    if (totalBytes > 50_000_000 && successReqs.length > 5) {
      alerts.push({
        type: "data_exfil",
        severity: "high",
        ip,
        description: `Potential data exfiltration from ${ip}`,
        evidence: `${(totalBytes / 1_000_000).toFixed(1)}MB transferred across ${successReqs.length} requests`,
      });
    }
  }

  // Global 404 spike detection (not IP-specific)
  const hourly404: number[] = new Array(24).fill(0);
  for (const e of entries) {
    if (e.status === 404 && e.hour >= 0 && e.hour < 24) hourly404[e.hour]++;
  }
  const avg404 = hourly404.reduce((a, b) => a + b, 0) / 24;
  const spikeHours = hourly404.map((v, i) => (v > avg404 * 3 && v > 10 ? i : -1)).filter((i) => i !== -1);
  if (spikeHours.length > 0) {
    alerts.push({
      type: "404_spike",
      severity: "medium",
      description: `Unusual 404 spike detected`,
      evidence: `Hours ${spikeHours.join(", ")}:00 UTC had 3x normal 404 rate — possible scan or broken deployment`,
    });
  }

  return alerts;
}

// Parse raw log text into structured entries for anomaly detection
export function parseEntries(text: string): LogEntry[] {
  const lines = text.trim().split("\n").filter(Boolean);
  const apacheRegex =
    /^(\S+)\s+\S+\s+\S+\s+\[(\d+)\/\w+\/\d+:(\d+):\d+:\d+[^\]]*\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)/;
  const entries: LogEntry[] = [];
  for (const line of lines) {
    const match = line.match(apacheRegex);
    if (!match) continue;
    const [, ip, , hour, method, path, status, bytes] = match;
    entries.push({
      ip,
      hour: parseInt(hour),
      method,
      path,
      status: parseInt(status),
      bytes: parseInt(bytes) || 0,
    });
  }
  return entries;
}
