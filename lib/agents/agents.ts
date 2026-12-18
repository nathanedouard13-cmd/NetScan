// The four LLM agents. Each has one job, one fixed output schema, and only
// sees the evidence it needs.

import { runStructuredAgent } from "./claude";
import { untrusted } from "../security";
import type {
  IPIntel,
  PipelineInput,
  ThreatIntelOutput,
  TacticsOutput,
  ResponderOutput,
  LeadReportOutput,
} from "./types";

const SEVERITY = { type: "string", enum: ["critical", "high", "medium", "low"] };
const STR = { type: "string" };
const STR_LIST = { type: "array", items: { type: "string" } };

// ---------------------------------------------------------------- Threat Intel

export function threatIntelAgent(input: PipelineInput, intel: IPIntel[]) {
  return runStructuredAgent<ThreatIntelOutput>({
    role:
      "Threat Intelligence Analyst. You judge each source IP by combining its behaviour in the log with external reputation data (AbuseIPDB, Shodan, geolocation/ASN).",
    task: [
      "For every IP below, give a verdict, a 0-100 confidence, a one-sentence actor profile (e.g. 'Tor exit node running credential stuffing', 'cloud-hosted vulnerability scanner') and the 2-4 strongest pieces of evidence.",
      "Weigh log behaviour and reputation together. A high AbuseIPDB score with matching log behaviour is strong evidence; a private IP or one with no external data must rely on log behaviour alone, so lower the confidence.",
      "If a reputation source is missing, do not invent its result.",
      untrusted("log-behaviour", { flaggedIPs: input.flaggedIPs, alerts: input.alerts }),
      untrusted("external-intel", intel),
    ].join("\n\n"),
    tool: {
      name: "report_ip_verdicts",
      description: "Report the reputation verdict for each IP.",
      input_schema: {
        type: "object",
        properties: {
          ips: {
            type: "array",
            items: {
              type: "object",
              properties: {
                ip: STR,
                verdict: { type: "string", enum: ["malicious", "suspicious", "benign", "unknown"] },
                confidence: { type: "integer", minimum: 0, maximum: 100 },
                actorProfile: STR,
                keyEvidence: STR_LIST,
              },
              required: ["ip", "verdict", "confidence", "actorProfile", "keyEvidence"],
            },
          },
          summary: { type: "string", description: "2-3 sentences on the overall threat landscape in this log." },
        },
        required: ["ips", "summary"],
      },
    },
  });
}

// --------------------------------------------------------------------- Tactics

export function tacticsAgent(input: PipelineInput) {
  return runStructuredAgent<TacticsOutput>({
    role:
      "Detection Engineer specialising in MITRE ATT&CK (Enterprise). You map observed activity to real technique IDs.",
    task: [
      "Map the observed activity to MITRE ATT&CK Enterprise techniques. Use only real technique and sub-technique IDs (e.g. T1110.001 Password Guessing, T1595.003 Wordlist Scanning, T1190 Exploit Public-Facing Application, T1498 Network Denial of Service).",
      "Only include a technique when the log evidence supports it, and quote that evidence. Then name the furthest kill-chain stage the attacker reached (Reconnaissance, Initial Access attempt, Initial Access, etc.).",
      untrusted("log-analysis", input),
    ].join("\n\n"),
    tool: {
      name: "report_attack_mapping",
      description: "Report the ATT&CK techniques observed.",
      input_schema: {
        type: "object",
        properties: {
          techniques: {
            type: "array",
            items: {
              type: "object",
              properties: {
                id: STR,
                name: STR,
                tactic: STR,
                relatedIPs: STR_LIST,
                evidence: STR,
              },
              required: ["id", "name", "tactic", "relatedIPs", "evidence"],
            },
          },
          killChainStage: STR,
          summary: STR,
        },
        required: ["techniques", "killChainStage", "summary"],
      },
    },
  });
}

// ------------------------------------------------------------------- Responder

export function responderAgent(
  input: PipelineInput,
  threat: ThreatIntelOutput | null,
  tactics: TacticsOutput | null
) {
  return runStructuredAgent<ResponderOutput>({
    role:
      "Incident Responder. You turn findings into concrete, prioritised actions a small IT or help desk team can carry out today.",
    task: [
      "Write the response plan.",
      "1. actions: ordered steps grouped as immediate (within the hour), short_term (this week) or long_term (hardening). Be specific to these findings: name the endpoints, IPs and controls. No generic filler.",
      "2. blockRules: only for IPs judged malicious or suspicious with confidence >= 60. Give a valid iptables command (iptables -A INPUT -s <ip> -j DROP) and a valid nginx directive (deny <ip>;). Never block private/internal IPs; recommend investigating them instead.",
      "3. detectionRules: 2-4 detection rules that would catch this activity next time, written as plain logic (thresholds, fields, time windows) that could be ported to a SIEM such as Wazuh or Splunk.",
      untrusted("log-analysis", input),
      untrusted("threat-intel-agent", threat),
      untrusted("tactics-agent", tactics),
    ].join("\n\n"),
    maxTokens: 3000,
    tool: {
      name: "report_response_plan",
      description: "Report the incident response plan.",
      input_schema: {
        type: "object",
        properties: {
          actions: {
            type: "array",
            items: {
              type: "object",
              properties: {
                priority: { type: "string", enum: ["immediate", "short_term", "long_term"] },
                title: STR,
                detail: STR,
              },
              required: ["priority", "title", "detail"],
            },
          },
          blockRules: {
            type: "array",
            items: {
              type: "object",
              properties: { ip: STR, iptables: STR, nginx: STR, reason: STR },
              required: ["ip", "iptables", "nginx", "reason"],
            },
          },
          detectionRules: {
            type: "array",
            items: {
              type: "object",
              properties: { name: STR, description: STR, logic: STR },
              required: ["name", "description", "logic"],
            },
          },
        },
        required: ["actions", "blockRules", "detectionRules"],
      },
    },
  });
}

// ------------------------------------------------------------------------ Lead

export function leadAnalystAgent(
  input: PipelineInput,
  threat: ThreatIntelOutput | null,
  tactics: TacticsOutput | null,
  responder: ResponderOutput | null
) {
  return runStructuredAgent<LeadReportOutput>({
    role:
      "Lead SOC Analyst. You review the other agents' work, challenge it, and write the final report for a non-technical manager.",
    task: [
      "Write the final assessment.",
      "riskScore: 0-100 for the whole log (0 = clean, 100 = active compromise). riskLevel must match the score (>=80 critical, >=60 high, >=30 medium, else low).",
      "headline: one sentence a manager would read first.",
      "executiveSummary: 3-5 plain-English sentences, no jargon without explanation.",
      "keyFindings: the 3-6 most important facts, most severe first.",
      "falsePositiveNotes: where the other agents may be overstating things (e.g. a busy internal IP, a health-check bot, thin evidence). Empty if none.",
      "nextSteps: the 3 things to do first.",
      "If an agent's output is missing, work with what you have and say what is missing.",
      untrusted("log-analysis", input),
      untrusted("threat-intel-agent", threat),
      untrusted("tactics-agent", tactics),
      untrusted("responder-agent", responder),
    ].join("\n\n"),
    tool: {
      name: "report_final_assessment",
      description: "Report the final assessment.",
      input_schema: {
        type: "object",
        properties: {
          riskScore: { type: "integer", minimum: 0, maximum: 100 },
          riskLevel: SEVERITY,
          headline: STR,
          executiveSummary: STR,
          keyFindings: STR_LIST,
          falsePositiveNotes: STR_LIST,
          nextSteps: STR_LIST,
        },
        required: ["riskScore", "riskLevel", "headline", "executiveSummary", "keyFindings", "falsePositiveNotes", "nextSteps"],
      },
    },
  });
}
