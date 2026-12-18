"use client";

import { useState } from "react";
import type { AgentId, FullReport, PipelineEvent, PipelineInput } from "@/lib/agents/types";
import { reportToMarkdown, downloadText } from "@/lib/reportExport";

type Status = "idle" | "running" | "done" | "error";

const AGENTS: { id: AgentId; name: string; role: string }[] = [
  { id: "recon", name: "Recon", role: "ip-api · AbuseIPDB · Shodan lookups" },
  { id: "threat_intel", name: "Threat Intel", role: "IP reputation verdicts" },
  { id: "tactics", name: "Tactics", role: "MITRE ATT&CK mapping" },
  { id: "responder", name: "Responder", role: "Remediation & block rules" },
  { id: "lead", name: "Lead Analyst", role: "Final report & risk score" },
];

const sevColor: Record<string, string> = {
  critical: "text-red-400 border-red-500/40 bg-red-500/10",
  high: "text-orange-400 border-orange-500/40 bg-orange-500/10",
  medium: "text-yellow-400 border-yellow-500/40 bg-yellow-500/10",
  low: "text-emerald-400 border-emerald-500/40 bg-emerald-500/10",
};

const verdictColor: Record<string, string> = {
  malicious: "text-red-400",
  suspicious: "text-orange-400",
  benign: "text-emerald-400",
  unknown: "text-white/40",
};

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="bg-white/[0.03] border border-white/10 rounded-xl p-5">
      <div className="font-mono text-xs text-white/40 mb-4">{title}</div>
      {children}
    </div>
  );
}

export default function AgentPipeline({ input, fileName }: { input: PipelineInput; fileName: string }) {
  const [status, setStatus] = useState<Record<AgentId, { s: Status; ms?: number; err?: string }>>(
    () => Object.fromEntries(AGENTS.map((a) => [a.id, { s: "idle" as Status }])) as Record<AgentId, { s: Status }>
  );
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<FullReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const nothingToAnalyze = input.flaggedIPs.length === 0 && input.alerts.length === 0;

  async function run() {
    setRunning(true);
    setReport(null);
    setError(null);
    setStatus(Object.fromEntries(AGENTS.map((a) => [a.id, { s: "idle" as Status }])) as typeof status);

    try {
      const res = await fetch("/api/agents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(input),
      });
      if (!res.ok || !res.body) {
        const j = await res.json().catch(() => ({}));
        throw new Error((j as { error?: string }).error || `Server error ${res.status}`);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        for (const line of lines) {
          if (!line.trim()) continue;
          const ev = JSON.parse(line) as PipelineEvent;
          if (ev.type === "agent_start") setStatus((p) => ({ ...p, [ev.agent]: { s: "running" } }));
          else if (ev.type === "agent_done") setStatus((p) => ({ ...p, [ev.agent]: { s: "done", ms: ev.ms } }));
          else if (ev.type === "agent_error") setStatus((p) => ({ ...p, [ev.agent]: { s: "error", err: ev.error } }));
          else if (ev.type === "complete") setReport(ev.report);
          else if (ev.type === "fatal") throw new Error(ev.error);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run agents");
    }
    setRunning(false);
  }

  async function copyRules() {
    if (!report?.responder) return;
    const text = report.responder.blockRules.map((b) => b.iptables).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked: ignore */
    }
  }

  const base = fileName.replace(/\.[^.]+$/, "");

  return (
    <div className="space-y-4">
      {/* PIPELINE */}
      <div className="bg-white/[0.03] border border-emerald-500/30 rounded-xl p-5">
        <div className="flex items-center justify-between mb-5">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-emerald-400">✦</span>
              <span className="font-mono text-xs text-white/60">Multi-agent threat analysis</span>
            </div>
            <p className="text-xs text-white/30 mt-1">
              5 specialist agents enrich, classify and respond to the threats in this log.
            </p>
          </div>
          <div className="flex gap-2">
            {report && (
              <>
                <button
                  onClick={() => downloadText(reportToMarkdown(report, fileName), `${base}-report.md`, "text/markdown")}
                  className="font-mono text-xs px-3 py-1.5 border border-white/20 hover:border-white/40 text-white/60 hover:text-white rounded-md"
                >
                  ↓ Markdown
                </button>
                <button
                  onClick={() => downloadText(JSON.stringify(report, null, 2), `${base}-report.json`, "application/json")}
                  className="font-mono text-xs px-3 py-1.5 border border-white/20 hover:border-white/40 text-white/60 hover:text-white rounded-md"
                >
                  ↓ JSON
                </button>
              </>
            )}
            <button
              onClick={run}
              disabled={running || nothingToAnalyze}
              className="font-mono text-xs px-4 py-1.5 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 disabled:cursor-not-allowed text-black font-bold rounded-md"
            >
              {running ? "Agents running..." : report ? "Run again" : "Run AI agents"}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-5 gap-2">
          {AGENTS.map((a, i) => {
            const st = status[a.id];
            const ring =
              st.s === "running"
                ? "border-emerald-400 animate-pulse"
                : st.s === "done"
                ? "border-emerald-500/50"
                : st.s === "error"
                ? "border-red-500/50"
                : "border-white/10";
            return (
              <div key={a.id} className={`relative border rounded-lg p-3 ${ring}`} data-testid={`agent-${a.id}`}>
                <div className="font-mono text-[10px] text-white/30">0{i + 1}</div>
                <div className="text-sm text-white/80">{a.name}</div>
                <div className="text-[11px] text-white/30 leading-tight mt-0.5">{a.role}</div>
                <div className="font-mono text-[10px] mt-2">
                  {st.s === "idle" && <span className="text-white/20">waiting</span>}
                  {st.s === "running" && <span className="text-emerald-400">● working</span>}
                  {st.s === "done" && <span className="text-emerald-400">✓ {((st.ms ?? 0) / 1000).toFixed(1)}s</span>}
                  {st.s === "error" && <span className="text-red-400" title={st.err}>✗ failed</span>}
                </div>
              </div>
            );
          })}
        </div>

        {nothingToAnalyze && (
          <p className="text-xs text-white/30 mt-4">No flagged IPs or alerts in this log, so there is nothing for the agents to investigate.</p>
        )}
        {error && <p className="text-sm text-red-400 mt-4">{error}</p>}
      </div>

      {/* FINAL REPORT */}
      {report?.lead && (
        <div className={`border rounded-xl p-5 ${sevColor[report.lead.riskLevel]}`}>
          <div className="flex items-start gap-5">
            <div className="text-center shrink-0">
              <div className="text-4xl font-semibold">{report.lead.riskScore}</div>
              <div className="font-mono text-[10px] uppercase tracking-wider">{report.lead.riskLevel} risk</div>
            </div>
            <div className="flex-1 text-white/80">
              <p className="font-medium text-white mb-2">{report.lead.headline}</p>
              <p className="text-sm leading-relaxed">{report.lead.executiveSummary}</p>
            </div>
          </div>
        </div>
      )}

      {report?.lead && (
        <div className="grid grid-cols-2 gap-4">
          <Card title="Key findings">
            <ul className="space-y-2 text-sm text-white/70 list-disc pl-4">
              {report.lead.keyFindings.map((f, i) => <li key={i}>{f}</li>)}
            </ul>
          </Card>
          <Card title="Next steps">
            <ol className="space-y-2 text-sm text-white/70 list-decimal pl-4">
              {report.lead.nextSteps.map((s, i) => <li key={i}>{s}</li>)}
            </ol>
            {report.lead.falsePositiveNotes.length > 0 && (
              <div className="mt-4 pt-3 border-t border-white/10">
                <div className="font-mono text-[10px] text-yellow-400/70 mb-1">POSSIBLE FALSE POSITIVES</div>
                <ul className="space-y-1 text-xs text-white/50 list-disc pl-4">
                  {report.lead.falsePositiveNotes.map((n, i) => <li key={i}>{n}</li>)}
                </ul>
              </div>
            )}
          </Card>
        </div>
      )}

      {report?.threatIntel && (
        <Card title="IP reputation (Threat Intel agent + Recon)">
          <p className="text-sm text-white/50 mb-4">{report.threatIntel.summary}</p>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-white/30 font-mono border-b border-white/10">
                  <th className="text-left pb-2 font-normal">IP</th>
                  <th className="text-left pb-2 font-normal">Verdict</th>
                  <th className="text-left pb-2 font-normal">AbuseIPDB</th>
                  <th className="text-left pb-2 font-normal">Shodan</th>
                  <th className="text-left pb-2 font-normal">Network</th>
                  <th className="text-left pb-2 font-normal">Profile</th>
                </tr>
              </thead>
              <tbody>
                {report.threatIntel.ips.map((v) => {
                  const intel = report.intel.find((x) => x.ip === v.ip);
                  return (
                    <tr key={v.ip} className="border-b border-white/5 last:border-0 align-top">
                      <td className="py-2 font-mono text-white/70">{v.ip}</td>
                      <td className={`py-2 font-mono ${verdictColor[v.verdict]}`}>
                        {v.verdict} <span className="text-white/30">{v.confidence}%</span>
                      </td>
                      <td className="py-2 text-white/50">
                        {intel?.abuseipdb ? (
                          <>
                            {intel.abuseipdb.abuseConfidenceScore}%
                            <span className="text-white/30"> · {intel.abuseipdb.totalReports} reports</span>
                            {intel.abuseipdb.isTor && <span className="text-red-400"> · Tor</span>}
                          </>
                        ) : (
                          <span className="text-white/20">n/a</span>
                        )}
                      </td>
                      <td className="py-2 text-white/50">
                        {intel?.shodan && (intel.shodan.ports.length || intel.shodan.vulns.length) ? (
                          <>
                            {intel.shodan.ports.length > 0 && <div>ports {intel.shodan.ports.slice(0, 6).join(", ")}</div>}
                            {intel.shodan.vulns.length > 0 && (
                              <div className="text-red-400">{intel.shodan.vulns.length} CVEs</div>
                            )}
                          </>
                        ) : (
                          <span className="text-white/20">none</span>
                        )}
                      </td>
                      <td className="py-2 text-white/40 max-w-[160px]">
                        {intel?.geo ? `${intel.geo.countryCode} · ${intel.geo.isp}` : "n/a"}
                        {intel?.geo?.hosting && <span className="text-orange-400"> · hosting</span>}
                        {intel?.geo?.proxy && <span className="text-red-400"> · proxy</span>}
                      </td>
                      <td className="py-2 text-white/60 max-w-[260px]">{v.actorProfile}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {report?.tactics && (
        <Card title={`MITRE ATT&CK · furthest stage: ${report.tactics.killChainStage}`}>
          <div className="space-y-2">
            {report.tactics.techniques.map((t) => (
              <div key={t.id + t.relatedIPs.join()} className="flex gap-3 border border-white/10 rounded-lg px-3 py-2">
                <a
                  href={`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-mono text-xs text-emerald-400 hover:underline shrink-0 w-20"
                >
                  {t.id}
                </a>
                <div className="flex-1 min-w-0">
                  <div className="text-sm text-white/80">
                    {t.name} <span className="text-white/30 text-xs">· {t.tactic}</span>
                  </div>
                  <div className="text-xs text-white/40">{t.evidence}</div>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      {report?.responder && (
        <div className="grid grid-cols-2 gap-4">
          <Card title="Response plan">
            {(["immediate", "short_term", "long_term"] as const).map((p) => {
              const items = report.responder!.actions.filter((a) => a.priority === p);
              if (!items.length) return null;
              return (
                <div key={p} className="mb-4 last:mb-0">
                  <div className="font-mono text-[10px] text-white/30 mb-1 uppercase">
                    {p === "immediate" ? "Immediate" : p === "short_term" ? "This week" : "Long-term"}
                  </div>
                  <ul className="space-y-2">
                    {items.map((a, i) => (
                      <li key={i} className="text-sm">
                        <span className="text-white/80">{a.title}</span>
                        <p className="text-xs text-white/40">{a.detail}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </Card>
          <div className="space-y-4">
            <Card title="Block rules">
              {report.responder.blockRules.length === 0 ? (
                <p className="text-xs text-white/30">No IPs met the confidence bar for blocking.</p>
              ) : (
                <>
                  <pre className="text-[11px] font-mono text-emerald-300/80 bg-black/40 rounded-md p-3 overflow-x-auto">
                    {report.responder.blockRules.map((b) => b.iptables).join("\n")}
                  </pre>
                  <pre className="text-[11px] font-mono text-sky-300/80 bg-black/40 rounded-md p-3 mt-2 overflow-x-auto">
                    {report.responder.blockRules.map((b) => b.nginx).join("\n")}
                  </pre>
                  <button onClick={copyRules} className="font-mono text-[11px] mt-2 text-white/40 hover:text-white">
                    {copied ? "✓ copied" : "copy iptables rules"}
                  </button>
                  <p className="text-[11px] text-white/25 mt-1">Review before applying. AI-generated rules can be wrong.</p>
                </>
              )}
            </Card>
            <Card title="Detection rules (port to Wazuh / Splunk)">
              <div className="space-y-3">
                {report.responder.detectionRules.map((d, i) => (
                  <div key={i}>
                    <div className="text-sm text-white/80">{d.name}</div>
                    <div className="text-xs text-white/40">{d.description}</div>
                    <code className="block text-[11px] font-mono text-white/50 bg-black/40 rounded px-2 py-1 mt-1">{d.logic}</code>
                  </div>
                ))}
              </div>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
