// Strict validation of the /api/agents request body. Anything unexpected is
// dropped or clamped; nothing from the client reaches a prompt unchecked.

import { cleanText, clampInt, isValidIP } from "../security";
import type { PipelineInput, Severity } from "./types";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const sev = (v: unknown): Severity => (SEVERITIES.includes(v as Severity) ? (v as Severity) : "low");
const obj = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
const arr = (v: unknown, max: number): unknown[] => (Array.isArray(v) ? v.slice(0, max) : []);

export function validatePipelineInput(body: unknown): PipelineInput | null {
  const b = obj(body);
  const s = obj(b.stats);

  const flaggedIPs = arr(b.flaggedIPs, 10)
    .map(obj)
    .filter((f) => typeof f.ip === "string" && isValidIP(f.ip))
    .map((f) => ({
      ip: f.ip as string,
      requests: clampInt(f.requests, 0, 10_000_000),
      severity: sev(f.severity),
      reason: cleanText(f.reason, 120),
    }));

  const alerts = arr(b.alerts, 25)
    .map(obj)
    .map((a) => ({
      type: cleanText(a.type, 40),
      severity: sev(a.severity),
      ip: typeof a.ip === "string" && isValidIP(a.ip) ? a.ip : undefined,
      description: cleanText(a.description, 200),
      evidence: cleanText(a.evidence, 400),
    }))
    .filter((a) => a.type && a.description);

  if (flaggedIPs.length === 0 && alerts.length === 0) return null;

  return {
    stats: {
      totalRequests: clampInt(s.totalRequests, 0, 100_000_000),
      uniqueIPs: clampInt(s.uniqueIPs, 0, 100_000_000),
      errorRate: Math.min(100, Math.max(0, Number(s.errorRate) || 0)),
      anomalyHours: arr(s.anomalyHours, 24).filter((h): h is number => Number.isInteger(h) && (h as number) >= 0 && (h as number) <= 23),
      topEndpoints: arr(s.topEndpoints, 10)
        .map(obj)
        .map((e) => ({ path: cleanText(e.path, 200), count: clampInt(e.count, 0, 100_000_000) })),
      statusCodes: arr(s.statusCodes, 10)
        .map(obj)
        .map((c) => ({ code: cleanText(c.code, 3), count: clampInt(c.count, 0, 100_000_000) })),
    },
    flaggedIPs,
    alerts,
  };
}
