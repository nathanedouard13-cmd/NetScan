import { NextRequest, NextResponse } from "next/server";
import { geoBatch } from "@/lib/intel";
import { isValidIP } from "@/lib/security";
import { rateLimit, clientKey } from "@/lib/rateLimit";

export const runtime = "nodejs";

// Geolocation runs here instead of in the browser. ip-api's free tier is HTTP-only,
// and browsers block HTTP requests from an HTTPS page (mixed content), so the old
// client-side lookup returned "Unknown" for every IP on the deployed site.
export async function POST(req: NextRequest) {
  const limit = rateLimit(`geo:${clientKey(req.headers)}`, 30, 60 * 1000);
  if (!limit.ok) {
    return NextResponse.json({ error: "Rate limit reached" }, { status: 429 });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  }

  const ips = (body as { ips?: unknown })?.ips;
  if (!Array.isArray(ips)) {
    return NextResponse.json({ error: "Expected { ips: string[] }" }, { status: 400 });
  }

  const valid = ips.filter((ip): ip is string => typeof ip === "string" && isValidIP(ip)).slice(0, 50);
  const results = await geoBatch(valid);
  return NextResponse.json({ results });
}
