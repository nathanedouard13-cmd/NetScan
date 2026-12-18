import type { FullReport } from "./agents/types";

/** Render the agent report as Markdown, ready to paste into a ticket, wiki or GitHub issue. */
export function reportToMarkdown(r: FullReport, sourceFile: string): string {
  const L: string[] = [];
  const md = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

  L.push(`# NetScan Incident Report`);
  L.push("");
  L.push(`- **Log file:** ${md(sourceFile)}`);
  L.push(`- **Generated:** ${new Date(r.generatedAt).toLocaleString()}`);
  L.push(`- **Model:** ${r.model}`);
  L.push("");

  if (r.lead) {
    L.push(`## Risk: ${r.lead.riskScore}/100 (${r.lead.riskLevel.toUpperCase()})`);
    L.push("");
    L.push(`**${r.lead.headline}**`);
    L.push("");
    L.push(r.lead.executiveSummary);
    L.push("");
    L.push(`### Key findings`);
    r.lead.keyFindings.forEach((f) => L.push(`- ${f}`));
    if (r.lead.falsePositiveNotes.length) {
      L.push("");
      L.push(`### Possible false positives`);
      r.lead.falsePositiveNotes.forEach((f) => L.push(`- ${f}`));
    }
    L.push("");
    L.push(`### Next steps`);
    r.lead.nextSteps.forEach((s, i) => L.push(`${i + 1}. ${s}`));
    L.push("");
  }

  if (r.threatIntel) {
    L.push(`## IP reputation`);
    L.push("");
    L.push(r.threatIntel.summary);
    L.push("");
    L.push(`| IP | Verdict | Confidence | AbuseIPDB | Open ports | Profile |`);
    L.push(`|---|---|---|---|---|---|`);
    for (const v of r.threatIntel.ips) {
      const intel = r.intel.find((i) => i.ip === v.ip);
      const abuse = intel?.abuseipdb ? `${intel.abuseipdb.abuseConfidenceScore}%` : "n/a";
      const ports = intel?.shodan?.ports.length ? intel.shodan.ports.slice(0, 8).join(", ") : "n/a";
      L.push(`| ${v.ip} | ${v.verdict} | ${v.confidence}% | ${abuse} | ${ports} | ${md(v.actorProfile)} |`);
    }
    L.push("");
  }

  if (r.tactics) {
    L.push(`## MITRE ATT&CK mapping`);
    L.push("");
    L.push(`**Furthest stage reached:** ${r.tactics.killChainStage}`);
    L.push("");
    L.push(`| Technique | Tactic | IPs | Evidence |`);
    L.push(`|---|---|---|---|`);
    for (const t of r.tactics.techniques) {
      L.push(`| ${t.id} ${md(t.name)} | ${md(t.tactic)} | ${t.relatedIPs.join(", ")} | ${md(t.evidence)} |`);
    }
    L.push("");
  }

  if (r.responder) {
    L.push(`## Response plan`);
    for (const p of ["immediate", "short_term", "long_term"] as const) {
      const items = r.responder.actions.filter((a) => a.priority === p);
      if (!items.length) continue;
      L.push("");
      L.push(`### ${p === "immediate" ? "Immediate" : p === "short_term" ? "This week" : "Long-term hardening"}`);
      items.forEach((a) => L.push(`- **${a.title}:** ${a.detail}`));
    }
    if (r.responder.blockRules.length) {
      L.push("");
      L.push(`### Block rules`);
      L.push("```bash");
      r.responder.blockRules.forEach((b) => L.push(`${b.iptables}   # ${b.reason}`));
      L.push("```");
      L.push("```nginx");
      r.responder.blockRules.forEach((b) => L.push(b.nginx));
      L.push("```");
    }
    if (r.responder.detectionRules.length) {
      L.push("");
      L.push(`### Detection rules`);
      r.responder.detectionRules.forEach((d) => {
        L.push(`- **${d.name}:** ${d.description}`);
        L.push(`  - Logic: \`${d.logic.replace(/`/g, "'")}\``);
      });
    }
    L.push("");
  }

  L.push(`---`);
  L.push(`*AI-generated analysis. Verify findings before acting on block rules.*`);
  return L.join("\n");
}

export function downloadText(content: string, fileName: string, type: string) {
  const safe = fileName.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 100);
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = safe;
  a.click();
  URL.revokeObjectURL(url);
}
