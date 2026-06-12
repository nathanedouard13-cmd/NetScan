import type { FlaggedIP } from "./parseLog";

// Sanitize a cell value for safe CSV output
function csvCell(value: string): string {
  // Remove any characters that could break CSV or inject formulas
  // Excel/Sheets formula injection: cells starting with =, +, -, @
  const sanitized = value
    .replace(/[\r\n]/g, " ")   // no newlines inside cells
    .replace(/"/g, '""')        // escape double quotes
    .slice(0, 500);             // length cap per cell

  // Block CSV formula injection (=SUM(), @, etc.)
  const dangerous = /^[=+\-@\t]/;
  const safe = dangerous.test(sanitized) ? "'" + sanitized : sanitized;

  return `"${safe}"`;
}

export function exportFlaggedIPsCSV(ips: FlaggedIP[], fileName = "netscan-report.csv") {
  if (ips.length === 0) return;

  const headers = ["IP Address", "Country", "City", "ISP", "Proxy/VPN", "Requests", "Severity", "Reason"];

  const rows = ips.map((ip) => [
    ip.ip,
    ip.country,
    ip.city,
    ip.isp,
    ip.proxy ? "Yes" : "No",
    ip.requests.toString(),
    ip.severity,
    ip.reason,
  ]);

  const csv = [headers, ...rows]
    .map((row) => row.map(csvCell).join(","))
    .join("\n");

  // Sanitize filename — only allow safe characters
  const safeFileName = fileName.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 100);

  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = safeFileName.endsWith(".csv") ? safeFileName : "netscan-report.csv";
  link.click();
  URL.revokeObjectURL(url);
}
