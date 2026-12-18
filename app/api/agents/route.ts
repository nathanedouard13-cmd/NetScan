import { NextRequest, NextResponse } from "next/server";
import { runPipeline } from "@/lib/agents/pipeline";
import { validatePipelineInput } from "@/lib/agents/validate";
import type { PipelineEvent } from "@/lib/agents/types";
import { rateLimit, clientKey } from "@/lib/rateLimit";

export const runtime = "nodejs";
export const maxDuration = 60; // seconds. Safe on every Vercel plan; raise it if your plan allows and runs get cut off

const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || null;
const MAX_BODY_BYTES = 64 * 1024;

export async function POST(req: NextRequest) {
  const origin = req.headers.get("origin");
  if (ALLOWED_ORIGIN && origin !== ALLOWED_ORIGIN) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  if (!process.env.ANTHROPIC_API_KEY) {
    return NextResponse.json({ error: "AI agents are not configured on this server" }, { status: 503 });
  }

  // Each run makes ~4 model calls and up to 20 intel lookups, so keep it tight
  const limit = rateLimit(`agents:${clientKey(req.headers)}`, 5, 10 * 60 * 1000);
  if (!limit.ok) {
    return NextResponse.json(
      { error: `Rate limit reached. Try again in ${limit.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSec) } }
    );
  }

  const raw = await req.text();
  if (raw.length > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "Request too large" }, { status: 413 });
  }

  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  }

  const input = validatePipelineInput(body);
  if (!input) {
    return NextResponse.json({ error: "Nothing to analyze: no flagged IPs or alerts" }, { status: 400 });
  }

  // Stream progress as newline-delimited JSON so the UI can show each agent live
  const encoder = new TextEncoder();
  const stream = new ReadableStream({
    async start(controller) {
      const emit = (e: PipelineEvent) => controller.enqueue(encoder.encode(JSON.stringify(e) + "\n"));
      try {
        const report = await runPipeline(input, emit);
        emit({ type: "complete", report });
      } catch (err) {
        console.error("[agents] pipeline crashed:", err);
        emit({ type: "fatal", error: "Pipeline failed unexpectedly" });
      } finally {
        controller.close();
      }
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no",
    },
  });
}
