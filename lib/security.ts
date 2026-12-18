// Shared validation and sanitization helpers.
// Log content is attacker-controlled: every string from a log is treated as hostile.

export function isValidIPv4(ip: string): boolean {
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) return false;
  return ip.split(".").every((p) => Number(p) <= 255);
}

export function isValidIPv6(ip: string): boolean {
  return /^[0-9a-fA-F:]{2,39}$/.test(ip) && ip.includes(":");
}

export function isValidIP(ip: string): boolean {
  return isValidIPv4(ip) || isValidIPv6(ip);
}

/** RFC1918, loopback, link-local, CGNAT and other non-routable ranges. */
export function isPrivateIP(ip: string): boolean {
  return [
    /^10\./,
    /^192\.168\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^127\./,
    /^169\.254\./,
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
    /^0\./,
    /^::1$/,
    /^fe80:/i,
    /^f[cd][0-9a-f]{2}:/i,
  ].some((r) => r.test(ip));
}

/** Strip markup and control characters, collapse to printable ASCII, cap length. */
export function cleanText(value: unknown, max = 200): string {
  if (typeof value !== "string") return "";
  return value
    .replace(/<[^>]*>/g, "")
    .replace(/[^\x20-\x7E]/g, "")
    .slice(0, max);
}

export function clampInt(value: unknown, min: number, max: number): number {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n)) return min;
  return Math.min(max, Math.max(min, Math.round(n)));
}

/**
 * Wrap untrusted data for an LLM prompt. The tag name is fixed and any
 * attempt by the data to close the tag early is neutralized.
 */
export function untrusted(label: string, data: unknown): string {
  const json = JSON.stringify(data, null, 2).replace(/<\/?untrusted_data/gi, "[tag-removed]");
  return `<untrusted_data source="${label}">\n${json}\n</untrusted_data>`;
}
