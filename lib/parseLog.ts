export interface FlaggedIP {
  ip: string;
  requests: number;
  country: string;
  severity: "critical" | "high" | "medium" | "low";
  reason: string;
}

export interface ParsedLog {
  totalRequests: number;
  uniqueIPs: number;
  errorRate: number;
  flaggedIPs: FlaggedIP[];
  hourlyTraffic: number[];
  anomalyHours: number[];
  topEndpoints: { path: string; count: number }[];
  statusCodes: { code: string; count: number }[];
  rawSummary: string;
}

// Parses Apache/Nginx combined log format
// Example line: 127.0.0.1 - - [10/Oct/2024:13:55:36 -0700] "GET /api/login HTTP/1.1" 200 2326
export function parselog(text: string): ParsedLog {
  const lines = text.trim().split("\n").filter(Boolean);

  const ipCounts: Record<string, number> = {};
  const ipFailures: Record<string, number> = {};
  const endpointCounts: Record<string, number> = {};
  const statusCounts: Record<string, number> = {};
  const hourlyTraffic: number[] = new Array(24).fill(0);

  const apacheRegex =
    /^(\S+)\s+\S+\s+\S+\s+\[(\d+)\/\w+\/\d+:(\d+):\d+:\d+[^\]]*\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)/;

  for (const line of lines) {
    const match = line.match(apacheRegex);
    if (!match) continue;

    const [, ip, , hour, , path, statusStr] = match;
    const status = parseInt(statusStr);
    const h = parseInt(hour);

    ipCounts[ip] = (ipCounts[ip] || 0) + 1;
    endpointCounts[path] = (endpointCounts[path] || 0) + 1;
    statusCounts[statusStr] = (statusCounts[statusStr] || 0) + 1;
    if (!isNaN(h) && h >= 0 && h < 24) hourlyTraffic[h]++;
    if (status === 401 || status === 403) {
      ipFailures[ip] = (ipFailures[ip] || 0) + 1;
    }
  }

  const total = lines.length;
  const errorCount = Object.entries(statusCounts)
    .filter(([k]) => k.startsWith("4") || k.startsWith("5"))
    .reduce((a, [, v]) => a + v, 0);
  const errorRate = total > 0 ? Math.round((errorCount / total) * 100 * 10) / 10 : 0;

  // Flag IPs by request volume and failure rate
  const KNOWN_BAD: Record<string, string> = {
    "185.220.101.47": "RU",
    "92.118.160.21": "CN",
    "45.33.32.156": "US",
    "194.165.16.9": "NL",
    "103.21.244.0": "SG",
  };

  const flaggedIPs: FlaggedIP[] = Object.entries(ipCounts)
    .filter(([ip, count]) => count > 100 || (ipFailures[ip] || 0) > 20)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 10)
    .map(([ip, requests]) => {
      const failures = ipFailures[ip] || 0;
      const failureRate = requests > 0 ? failures / requests : 0;
      let severity: FlaggedIP["severity"] = "low";
      let reason = "High request volume";
      if (failureRate > 0.8 || requests > 2000) { severity = "critical"; reason = "Brute-force pattern detected"; }
      else if (failureRate > 0.5 || requests > 500) { severity = "high"; reason = "Repeated auth failures"; }
      else if (failureRate > 0.2 || requests > 200) { severity = "medium"; reason = "Suspicious request pattern"; }
      return { ip, requests, country: KNOWN_BAD[ip] || "??", severity, reason };
    });

  const topEndpoints = Object.entries(endpointCounts)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 6)
    .map(([path, count]) => ({ path, count }));

  const statusCodes = Object.entries(statusCounts)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 6)
    .map(([code, count]) => ({ code, count }));

  // Detect anomaly hours (hours with 2x the average traffic)
  const avg = hourlyTraffic.reduce((a, b) => a + b, 0) / 24;
  const anomalyHours = hourlyTraffic.map((v, i) => (v > avg * 2 ? i : -1)).filter((i) => i !== -1);

  const rawSummary = [
    `Total requests: ${total}`,
    `Unique IPs: ${Object.keys(ipCounts).length}`,
    `Error rate: ${errorRate}%`,
    `Flagged IPs: ${flaggedIPs.map((f) => `${f.ip} (${f.severity}: ${f.reason})`).join(", ")}`,
    `Top endpoints: ${topEndpoints.map((e) => `${e.path} (${e.count})`).join(", ")}`,
    `Anomaly hours (UTC): ${anomalyHours.join(", ")}`,
  ].join("\n");

  return {
    totalRequests: total,
    uniqueIPs: Object.keys(ipCounts).length,
    errorRate,
    flaggedIPs,
    hourlyTraffic,
    anomalyHours,
    topEndpoints,
    statusCodes,
    rawSummary,
  };
}
