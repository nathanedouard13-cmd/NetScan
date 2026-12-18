// Shared types for the NetScan multi-agent pipeline.

export type Severity = "critical" | "high" | "medium" | "low";

/** What the browser sends to /api/agents. Built from the parsed log, never the raw log. */
export interface PipelineInput {
  stats: {
    totalRequests: number;
    uniqueIPs: number;
    errorRate: number;
    anomalyHours: number[];
    topEndpoints: { path: string; count: number }[];
    statusCodes: { code: string; count: number }[];
  };
  flaggedIPs: {
    ip: string;
    requests: number;
    severity: Severity;
    reason: string;
  }[];
  alerts: {
    type: string;
    severity: Severity;
    ip?: string;
    description: string;
    evidence: string;
  }[];
}

/** Raw intel gathered by the tool layer (no LLM involved). */
export interface IPIntel {
  ip: string;
  isPrivate: boolean;
  geo?: {
    country: string;
    countryCode: string;
    city: string;
    isp: string;
    org: string;
    asn: string;
    proxy: boolean;
    hosting: boolean;
  };
  abuseipdb?: {
    abuseConfidenceScore: number;
    totalReports: number;
    numDistinctUsers: number;
    lastReportedAt: string | null;
    usageType: string | null;
    isTor: boolean;
  };
  shodan?: {
    ports: number[];
    vulns: string[];
    tags: string[];
    hostnames: string[];
    cpes: string[];
    source: "shodan-api" | "internetdb";
  };
  sources: string[];
  errors: string[];
}

// ---- Agent outputs ----

export interface ThreatIntelOutput {
  ips: {
    ip: string;
    verdict: "malicious" | "suspicious" | "benign" | "unknown";
    confidence: number; // 0-100
    actorProfile: string;
    keyEvidence: string[];
  }[];
  summary: string;
}

export interface TacticsOutput {
  techniques: {
    id: string; // e.g. T1110.001
    name: string;
    tactic: string;
    relatedIPs: string[];
    evidence: string;
  }[];
  killChainStage: string;
  summary: string;
}

export interface ResponderOutput {
  actions: {
    priority: "immediate" | "short_term" | "long_term";
    title: string;
    detail: string;
  }[];
  blockRules: {
    ip: string;
    iptables: string;
    nginx: string;
    reason: string;
  }[];
  detectionRules: {
    name: string;
    description: string;
    logic: string;
  }[];
}

export interface LeadReportOutput {
  riskScore: number; // 0-100
  riskLevel: Severity;
  headline: string;
  executiveSummary: string;
  keyFindings: string[];
  falsePositiveNotes: string[];
  nextSteps: string[];
}

export interface FullReport {
  generatedAt: string;
  model: string;
  intel: IPIntel[];
  threatIntel: ThreatIntelOutput | null;
  tactics: TacticsOutput | null;
  responder: ResponderOutput | null;
  lead: LeadReportOutput | null;
}

export type AgentId = "recon" | "threat_intel" | "tactics" | "responder" | "lead";

/** Events streamed to the browser as NDJSON, one per line. */
export type PipelineEvent =
  | { type: "agent_start"; agent: AgentId; message: string }
  | { type: "agent_done"; agent: AgentId; ms: number; data: unknown }
  | { type: "agent_error"; agent: AgentId; error: string }
  | { type: "complete"; report: FullReport }
  | { type: "fatal"; error: string };
