// Rule-based anomaly detection on top of the basic parser.
// These deterministic rules run in the browser; the AI agents build on their output.

export interface AnomalyAlert {
  type: "brute_force" | "directory_scan" | "404_spike" | "data_exfil" | "port_scan" | "web_attack" | "rate_spike";
  severity: "critical" | "high" | "medium";
  ip?: string;
  description: string;
  evidence: string;
}

export interface LogEntry {
  ip: string;
  hour: number;
  minuteKey: string; // "DD/Mon/YYYY:HH:MM", used for per-minute rate detection
  method: string;
  path: string;
  status: number;
  bytes: number;
}

// Payload signatures for common web attacks. Matched against the URL-decoded path.
const WEB_ATTACK_SIGNATURES: { name: string; re: RegExp }[] = [
  { name: "SQL injection", re: /(\bunion\b[\s\S]{0,20}\bselect\b|'\s*or\s*'?1'?\s*=\s*'?1|\bsleep\s*\(\s*\d|information_schema|\bor\s+1\s*=\s*1\b)/i },
  { name: "Cross-site scripting", re: /(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*svg[^>]*on\w+\s*=|alert\s*\()/i },
  { name: "Path traversal", re: /(\.\.\/|\.\.\\|%2e%2e%2f|\/etc\/passwd|\/proc\/self|win\.ini|boot\.ini)/i },
  { name: "Command injection", re: /(;\s*(cat|ls|id|whoami|uname|wget|curl)\b|\|\s*(sh|bash)\b|\$\(|`[^`]+`|\bcmd\.exe\b|\/bin\/(ba)?sh)/i },
  { name: "Log4Shell (JNDI)", re: /\$\{\s*jndi\s*:/i },
  { name: "Remote file inclusion", re: /=(https?|ftp):\/\/[^&]+\.(txt|php|sh)\b/i },
];

function safeDecode(path: string): string {
  try {
    // Decode twice to catch double-encoded payloads like %252e%252e
    return decodeURIComponent(decodeURIComponent(path));
  } catch {
    try {
      return decodeURIComponent(path);
    } catch {
      return path;
    }
  }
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
    const loginAttempts = reqs.filter((r) => /login|auth|signin|wp-login|xmlrpc/i.test(r.path));

    // Brute force: many login attempts with a high failure rate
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
    const sensitivePaths = [".env", "wp-admin", "phpmyadmin", ".git", "admin", "backup", "shell", "config", ".aws", ".ssh", "server-status", ".DS_Store"];
    const sensitiveHits = notFounds.filter((r) => sensitivePaths.some((p) => r.path.toLowerCase().includes(p.toLowerCase())));
    if (sensitiveHits.length >= 3) {
      alerts.push({
        type: "directory_scan",
        severity: "high",
        ip,
        description: `Directory scan for sensitive files from ${ip}`,
        evidence: `${sensitiveHits.length} probes to sensitive paths: ${Array.from(new Set(sensitiveHits.map((r) => r.path))).slice(0, 3).join(", ")}`,
      });
    }

    // Web attack payloads in the request path
    const attackHits: Record<string, string[]> = {};
    for (const r of reqs) {
      const decoded = safeDecode(r.path);
      for (const sig of WEB_ATTACK_SIGNATURES) {
        if (sig.re.test(decoded)) {
          (attackHits[sig.name] ||= []).push(r.path);
        }
      }
    }
    const attackTypes = Object.keys(attackHits);
    if (attackTypes.length > 0) {
      const total = Object.values(attackHits).reduce((a, v) => a + v.length, 0);
      const succeeded = reqs.some((r) => r.status === 200 && WEB_ATTACK_SIGNATURES.some((s) => s.re.test(safeDecode(r.path))));
      alerts.push({
        type: "web_attack",
        severity: succeeded || attackTypes.length > 1 ? "critical" : "high",
        ip,
        description: `${attackTypes.join(" + ")} attempts from ${ip}`,
        evidence: `${total} malicious payload${total === 1 ? "" : "s"}${succeeded ? ", at least one returned HTTP 200" : ""}. Example: ${attackHits[attackTypes[0]][0].slice(0, 120)}`,
      });
    }

    // Rate spike: one IP sending a burst of requests within a single minute
    const perMinute: Record<string, number> = {};
    for (const r of reqs) perMinute[r.minuteKey] = (perMinute[r.minuteKey] || 0) + 1;
    const peak = Math.max(0, ...Object.values(perMinute));
    if (peak >= 120) {
      alerts.push({
        type: "rate_spike",
        severity: peak >= 600 ? "critical" : "high",
        ip,
        description: `Request flood from ${ip}`,
        evidence: `Peak of ${peak} requests in one minute: possible DoS, scraping or automated scanning`,
      });
    }

    // Data exfiltration: large volume of successful responses
    const totalBytes = reqs.reduce((a, r) => a + r.bytes, 0);
    const successReqs = reqs.filter((r) => r.status === 200);
    if (totalBytes > 50_000_000 && successReqs.length > 5) {
      alerts.push({
        type: "data_exfil",
        severity: "high",
        ip,
        description: `Potential data exfiltration to ${ip}`,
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
      evidence: `Hours ${spikeHours.join(", ")}:00 had 3x the normal 404 rate: possible scan or broken deployment`,
    });
  }

  const order = { critical: 0, high: 1, medium: 2 };
  return alerts.sort((a, b) => order[a.severity] - order[b.severity]);
}

// Parse raw log text (Apache/Nginx common or combined format) into structured entries
export function parseEntries(text: string): LogEntry[] {
  const lines = text.trim().split("\n").filter(Boolean).slice(0, 500_000);
  const regex =
    /^(\S+)\s+\S+\s+\S+\s+\[(\d{1,2}\/\w+\/\d{4}):(\d{2}):(\d{2}):\d{2}[^\]]*\]\s+"(\S+)\s+(\S+)[^"]*"\s+(\d{3})\s+(\d+|-)/;
  const entries: LogEntry[] = [];
  for (const line of lines) {
    if (line.length > 4000) continue; // guard against regex DoS on giant lines
    const match = line.match(regex);
    if (!match) continue;
    const [, ip, date, hour, minute, method, path, status, bytes] = match;
    entries.push({
      ip,
      hour: parseInt(hour, 10),
      minuteKey: `${date}:${hour}:${minute}`,
      method,
      path,
      status: parseInt(status, 10),
      bytes: bytes === "-" ? 0 : parseInt(bytes, 10) || 0,
    });
  }
  return entries;
}
