// Orchestrator for the multi-agent pipeline.
//
//            ┌──────────────────┐
//            │  Recon (tools)   │  ip-api · AbuseIPDB · Shodan
//            └────────┬─────────┘
//          ┌──────────┴──────────┐
//   ┌──────▼───────┐     ┌───────▼──────┐
//   │ Threat Intel │     │   Tactics    │   (run in parallel)
//   └──────┬───────┘     └───────┬──────┘
//          └──────────┬──────────┘
//              ┌──────▼──────┐
//              │  Responder  │
//              └──────┬──────┘
//              ┌──────▼──────┐
//              │ Lead Analyst│  → final report
//              └─────────────┘
//
// A failed agent never kills the run: downstream agents get null for its output
// and the lead analyst is told what is missing.

import { gatherIntel } from "../intel";
import { MODEL } from "./claude";
import { threatIntelAgent, tacticsAgent, responderAgent, leadAnalystAgent } from "./agents";
import type { AgentId, FullReport, PipelineEvent, PipelineInput } from "./types";

type Emit = (e: PipelineEvent) => void;

async function step<T>(agent: AgentId, message: string, emit: Emit, fn: () => Promise<T>): Promise<T | null> {
  emit({ type: "agent_start", agent, message });
  const t0 = Date.now();
  try {
    const data = await fn();
    emit({ type: "agent_done", agent, ms: Date.now() - t0, data });
    return data;
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Agent failed";
    emit({ type: "agent_error", agent, error: msg });
    return null;
  }
}

export async function runPipeline(input: PipelineInput, emit: Emit): Promise<FullReport> {
  const targetIPs = Array.from(
    new Set([...input.flaggedIPs.map((f) => f.ip), ...input.alerts.map((a) => a.ip).filter((x): x is string => !!x)])
  );

  const intel =
    (await step("recon", `Gathering intel on ${targetIPs.length} IPs`, emit, () => gatherIntel(targetIPs))) ?? [];

  const [threatIntel, tactics] = await Promise.all([
    step("threat_intel", "Scoring IP reputation", emit, () => threatIntelAgent(input, intel)),
    step("tactics", "Mapping to MITRE ATT&CK", emit, () => tacticsAgent(input)),
  ]);

  const responder = await step("responder", "Building response plan", emit, () =>
    responderAgent(input, threatIntel, tactics)
  );

  const lead = await step("lead", "Writing final report", emit, () =>
    leadAnalystAgent(input, threatIntel, tactics, responder)
  );

  return { generatedAt: new Date().toISOString(), model: MODEL, intel, threatIntel, tactics, responder, lead };
}
