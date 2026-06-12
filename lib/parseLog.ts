export interface GeoData {
  country: string;
  countryCode: string;
  city: string;
  isp: string;
  proxy: boolean;
  lat: number;
  lon: number;
}

export interface FlaggedIP {
  ip: string;
  requests: number;
  country: string;
  countryCode: string;
  city: string;
  isp: string;
  proxy: boolean;
  lat: number;
  lon: number;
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

// Validates that a string looks like a real IPv4 or IPv6 address
// Prevents path traversal or injection via malformed IPs
function isValidIP(ip: string): boolean {
  // IPv4
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/;
  // IPv6 (simplified)
  const ipv6 = /^[0-9a-fA-F:]{2,39}$/;
  if (!ipv4.test(ip) && !ipv6.test(ip)) return false;
  if (ipv4.test(ip)) {
    return ip.split(".").every((part) => parseInt(part) <= 255);
  }
  return true;
}

// Sanitizes a URL path for safe display — strips any HTML/script content
function sanitizePath(path: string): string {
  return path
    .replace(/<[^>]*>/g, "")        // strip HTML tags
    .replace(/[^\x20-\x7E]/g, "")   // printable ASCII only
    .slice(0, 200);                  // hard length cap
}

export async function getGeoData(ip: string): Promise<GeoData> {
  // Validate IP before making external request
  if (!isValidIP(ip)) {
    return { country: "Invalid", countryCode: "??", city: "Invalid", isp: "Invalid", proxy: false, lat: 0, lon: 0 };
  }

  // Only call geo API for public IPs — skip RFC1918 private ranges
  const privateRanges = [
    /^10\./,
    /^192\.168\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^127\./,
    /^::1$/,
  ];
  if (privateRanges.some((r) => r.test(ip))) {
    return { country: "Private", countryCode: "LAN", city: "Internal", isp: "Internal Network", proxy: false, lat: 0, lon: 0 };
  }

  try {
    // Use HTTPS endpoint (requires ip-api.com Pro) — fallback to HTTP for free tier
    const res = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,city,isp,proxy,lat,lon`,
      { signal: AbortSignal.timeout(5000) }  // 5s timeout — don't hang forever
    );
    if (!res.ok) throw new Error(`ip-api returned ${res.status}`);
    const data = await res.json();
    if (data.status === "success") {
      return {
        country: String(data.country || "Unknown").slice(0, 100),
        countryCode: String(data.countryCode || "??").slice(0, 5),
        city: String(data.city || "Unknown").slice(0, 100),
        isp: String(data.isp || "Unknown").slice(0, 200),
        proxy: Boolean(data.proxy),
        lat: typeof data.lat === "number" ? data.lat : 0,
        lon: typeof data.lon === "number" ? data.lon : 0,
      };
    }
  } catch {
    // Network error or timeout — silently fall back
  }
  return { country: "Unknown", countryCode: "??", city: "Unknown", isp: "Unknown", proxy: false, lat: 0, lon: 0 };
}

export async function enrichWithGeo(
  flaggedIPs: Omit<FlaggedIP, "country" | "countryCode" | "city" | "isp" | "proxy" | "lat" | "lon">[]
): Promise<FlaggedIP[]> {
  const results: FlaggedIP[] = [];
  for (const entry of flaggedIPs) {
    const geo = await getGeoData(entry.ip);
    results.push({ ...entry, ...geo });
    await new Promise((r) => setTimeout(r, 150)); // Respect ip-api rate limit (45 req/min)
  }
  return results;
}

// Hard limits to prevent DoS from massive log files
const MAX_LINES = 500_000;
const MAX_LINE_LENGTH = 2000;

export function parselog(text: string): {
  totalRequests: number;
  uniqueIPs: number;
  errorRate: number;
  rawFlaggedIPs: Omit<FlaggedIP, "country" | "countryCode" | "city" | "isp" | "proxy" | "lat" | "lon">[];
  hourlyTraffic: number[];
  anomalyHours: number[];
  topEndpoints: { path: string; count: number }[];
  statusCodes: { code: string; count: number }[];
  rawSummary: string;
} {
  const allLines = text.trim().split("\n").filter(Boolean);
  // Cap lines to prevent browser freeze on huge files
  const lines = allLines.slice(0, MAX_LINES);

  const ipCounts: Record<string, number> = {};
  const ipFailures: Record<string, number> = {};
  const endpointCounts: Record<string, number> = {};
  const statusCounts: Record<string, number> = {};
  const hourlyTraffic: number[] = new Array(24).fill(0);

  const apacheRegex =
    /^(\S+)\s+\S+\s+\S+\s+\[(\d+)\/\w+\/\d+:(\d+):\d+:\d+[^\]]*\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)/;

  for (const rawLine of lines) {
    // Skip lines that are too long (prevents regex DoS)
    if (rawLine.length > MAX_LINE_LENGTH) continue;

    const match = rawLine.match(apacheRegex);
    if (!match) continue;

    const [, ip, , hour, , rawPath, statusStr] = match;

    // Validate IP before using as object key
    if (!isValidIP(ip)) continue;

    const path = sanitizePath(rawPath);
    const status = parseInt(statusStr);
    const h = parseInt(hour);

    // Bounds check all values before using them
    if (isNaN(status) || status < 100 || status > 599) continue;

    ipCounts[ip] = (ipCounts[ip] || 0) + 1;
    endpointCounts[path] = (endpointCounts[path] || 0) + 1;
    statusCounts[statusStr] = (statusCounts[statusStr] || 0) + 1;
    if (!isNaN(h) && h >= 0 && h < 24) hourlyTraffic[h]++;
    if (status === 401 || status === 403) ipFailures[ip] = (ipFailures[ip] || 0) + 1;
  }

  const total = lines.length;
  const errorCount = Object.entries(statusCounts)
    .filter(([k]) => k.startsWith("4") || k.startsWith("5"))
    .reduce((a, [, v]) => a + v, 0);
  const errorRate = total > 0 ? Math.round((errorCount / total) * 100 * 10) / 10 : 0;

  const rawFlaggedIPs = Object.entries(ipCounts)
    .filter(([ip, count]) => count > 10 || (ipFailures[ip] || 0) > 5)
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
      return { ip, requests, severity, reason };
    });

  const topEndpoints = Object.entries(endpointCounts)
    .sort(([, a], [, b]) => b - a).slice(0, 6)
    .map(([path, count]) => ({ path, count }));

  const statusCodes = Object.entries(statusCounts)
    .sort(([, a], [, b]) => b - a).slice(0, 6)
    .map(([code, count]) => ({ code, count }));

  const avg = hourlyTraffic.reduce((a, b) => a + b, 0) / 24;
  const anomalyHours = hourlyTraffic.map((v, i) => (v > avg * 2 ? i : -1)).filter((i) => i !== -1);

  // rawSummary is only used server-side for the AI prompt — sanitize it
  const rawSummary = [
    `Total requests: ${total}`,
    `Unique IPs: ${Object.keys(ipCounts).length}`,
    `Error rate: ${errorRate}%`,
    `Flagged IPs: ${rawFlaggedIPs.map((f) => `${f.ip} (${f.severity}: ${f.reason})`).join(", ")}`,
    `Top endpoints: ${topEndpoints.map((e) => `${e.path} (${e.count})`).join(", ")}`,
    `Anomaly hours (UTC): ${anomalyHours.join(", ")}`,
  ].join("\n").slice(0, 2000); // matches server-side cap

  return { totalRequests: total, uniqueIPs: Object.keys(ipCounts).length, errorRate, rawFlaggedIPs, hourlyTraffic, anomalyHours, topEndpoints, statusCodes, rawSummary };
}
