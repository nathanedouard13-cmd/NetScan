"use client";

import { useState, useRef } from "react";
import Link from "next/link";
import TrafficChart from "@/components/TrafficChart";
import FlaggedIPs from "@/components/FlaggedIPs";
import EndpointBars from "@/components/EndpointBars";
import AIAnalysis from "@/components/AIAnalysis";
import WorldMap from "@/components/WorldMap";
import AnomalyAlerts from "@/components/AnomalyAlerts";
import AgentPipeline from "@/components/AgentPipeline";
import type { PipelineInput } from "@/lib/agents/types";
import { parselog, enrichWithGeo, type FlaggedIP } from "@/lib/parseLog";
import { detectAnomalies, parseEntries, type AnomalyAlert } from "@/lib/detectAnomalies";
import { exportFlaggedIPsCSV } from "@/lib/exportCSV";
import { SAMPLE_LOG } from "@/lib/sampleLog";

interface DashboardData {
  totalRequests: number;
  uniqueIPs: number;
  errorRate: number;
  flaggedIPs: FlaggedIP[];
  hourlyTraffic: number[];
  anomalyHours: number[];
  topEndpoints: { path: string; count: number }[];
  statusCodes: { code: string; count: number }[];
  rawSummary: string;
  alerts: AnomalyAlert[];
}

type Tab = "overview" | "agents" | "map" | "alerts";

export default function Dashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(false);
  const [geoLoading, setGeoLoading] = useState(false);
  const [fileName, setFileName] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<Tab>("overview");
  const fileRef = useRef<HTMLInputElement>(null);

  async function processLog(text: string, name: string) {
    setLoading(true);
    setFileName(name);
    setActiveTab("overview");

    const parsed = parselog(text);
    const entries = parseEntries(text);
    const alerts = detectAnomalies(entries);

    // An IP can trip a detection rule (e.g. one SQL injection request) without
    // being a high-volume source, so make sure every alerting IP is in the table
    const known = new Set(parsed.rawFlaggedIPs.map((f) => f.ip));
    for (const a of alerts) {
      if (!a.ip || known.has(a.ip)) continue;
      known.add(a.ip);
      parsed.rawFlaggedIPs.push({
        ip: a.ip,
        requests: entries.filter((e) => e.ip === a.ip).length,
        severity: a.severity,
        reason: a.description.replace(/ from .*$/, ""),
      });
    }

    setData({
      ...parsed,
      alerts,
      flaggedIPs: parsed.rawFlaggedIPs.map((ip) => ({
        ...ip,
        country: "Loading...",
        countryCode: "??",
        city: "Loading...",
        isp: "Loading...",
        proxy: false,
        lat: 0,
        lon: 0,
      })),
    });
    setLoading(false);

    setGeoLoading(true);
    const enriched = await enrichWithGeo(parsed.rawFlaggedIPs);
    setData((prev) => prev ? { ...prev, flaggedIPs: enriched } : prev);
    setGeoLoading(false);
  }

  async function handleFile(file: File) {
    const text = await file.text();
    await processLog(text, file.name);
  }

  async function loadSample() {
    await processLog(SAMPLE_LOG, "sample_access.log");
  }

  function handleDrop(e: React.DragEvent) {
    e.preventDefault();
    const file = e.dataTransfer.files[0];
    if (file) handleFile(file);
  }

  const tabs: { id: Tab; label: string }[] = [
    { id: "overview", label: "Overview" },
    { id: "agents", label: "✦ AI Agents" },
    { id: "map", label: "World Map" },
    { id: "alerts", label: `Alerts${data?.alerts.length ? ` (${data.alerts.length})` : ""}` },
  ];

  return (
    <main className="min-h-screen bg-[#0a0d0f] text-white font-sans">
      {/* NAV */}
      <nav className="flex items-center justify-between px-8 py-4 border-b border-white/10">
        <Link href="/" className="font-mono text-sm font-bold flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse inline-block" />
          NetScan<span className="text-white/40 font-normal">.io</span>
        </Link>
        <div className="flex items-center gap-3">
          {geoLoading && (
            <span className="font-mono text-xs text-emerald-400 animate-pulse">● fetching geolocation...</span>
          )}
          {fileName && (
            <span className="font-mono text-xs text-white/40 border border-white/10 px-3 py-1 rounded-full">
              {fileName}
            </span>
          )}
          {data && (
            <button
              onClick={() => exportFlaggedIPsCSV(data.flaggedIPs)}
              className="font-mono text-xs px-4 py-2 border border-emerald-500/40 hover:border-emerald-500 text-emerald-400 hover:text-emerald-300 rounded-md transition-colors"
            >
              ↓ Export CSV
            </button>
          )}
        </div>
        <button
          onClick={() => { setData(null); setFileName(null); }}
          className="font-mono text-xs px-4 py-2 border border-white/20 hover:border-white/40 rounded-md text-white/50 hover:text-white transition-colors"
        >
          New analysis
        </button>
      </nav>

      <div className="max-w-6xl mx-auto px-8 py-8">
        {/* UPLOAD ZONE */}
        {!data && !loading && (
          <div
            className="border border-dashed border-white/20 hover:border-emerald-500/50 rounded-xl p-16 text-center cursor-pointer transition-colors"
            onClick={() => fileRef.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={handleDrop}
          >
            <div className="text-4xl mb-4">📂</div>
            <p className="text-white/60 mb-1">
              Drag & drop your <span className="font-mono text-emerald-400">.log</span> or{" "}
              <span className="font-mono text-emerald-400">.txt</span> file here
            </p>
            <p className="text-white/30 text-sm mb-6">Apache, Nginx, and firewall formats supported</p>
            <div className="flex items-center justify-center gap-3">
              <button className="font-mono text-xs px-5 py-2 bg-emerald-500 hover:bg-emerald-400 text-black font-bold rounded-md transition-colors">
                Browse files
              </button>
              <button
                onClick={(e) => { e.stopPropagation(); loadSample(); }}
                className="font-mono text-xs px-5 py-2 border border-white/20 hover:border-white/40 text-white/50 hover:text-white rounded-md transition-colors"
              >
                Use sample log
              </button>
            </div>
            <input
              ref={fileRef}
              type="file"
              accept=".log,.txt"
              className="hidden"
              onChange={(e) => e.target.files?.[0] && handleFile(e.target.files[0])}
            />
          </div>
        )}

        {/* LOADING */}
        {loading && (
          <div className="text-center py-24">
            <p className="font-mono text-sm text-emerald-400 animate-pulse">Parsing log entries...</p>
          </div>
        )}

        {/* DASHBOARD */}
        {data && !loading && (
          <div className="space-y-4">
            {/* METRICS */}
            <div className="grid grid-cols-4 gap-3">
              {[
                { label: "Total requests", value: data.totalRequests.toLocaleString(), color: "text-white" },
                { label: "Flagged IPs", value: data.flaggedIPs.length, color: "text-red-400" },
                { label: "Error rate", value: `${data.errorRate}%`, color: "text-yellow-400" },
                { label: "Alerts", value: data.alerts.length, color: data.alerts.length > 0 ? "text-orange-400" : "text-emerald-400" },
              ].map((m) => (
                <div key={m.label} className="bg-white/[0.03] border border-white/10 rounded-lg p-4">
                  <div className="font-mono text-xs text-white/40 mb-1">{m.label}</div>
                  <div className={`text-2xl font-medium ${m.color}`}>{m.value}</div>
                </div>
              ))}
            </div>

            {/* TABS */}
            <div className="flex gap-0 border-b border-white/10">
              {tabs.map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`font-mono text-xs px-5 py-3 border-b-2 transition-colors ${
                    activeTab === tab.id
                      ? "border-emerald-400 text-white"
                      : "border-transparent text-white/40 hover:text-white/70"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {/* OVERVIEW TAB */}
            {activeTab === "overview" && (
              <div className="space-y-4">
                <div className="bg-white/[0.03] border border-white/10 rounded-xl p-5">
                  <div className="font-mono text-xs text-white/40 mb-4">Traffic over time</div>
                  <TrafficChart hourly={data.hourlyTraffic} anomalyHours={data.anomalyHours} />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="bg-white/[0.03] border border-white/10 rounded-xl p-5">
                    <div className="flex items-center justify-between mb-4">
                      <div className="font-mono text-xs text-white/40">
                        Flagged IPs
                        {geoLoading && <span className="ml-2 text-emerald-400 animate-pulse">● enriching...</span>}
                      </div>
                    </div>
                    <FlaggedIPs ips={data.flaggedIPs} />
                  </div>
                  <div className="bg-white/[0.03] border border-white/10 rounded-xl p-5">
                    <div className="font-mono text-xs text-white/40 mb-4">Top endpoints</div>
                    <EndpointBars endpoints={data.topEndpoints} />
                  </div>
                </div>
                <AIAnalysis data={data} />
              </div>
            )}

            {/* AGENTS TAB */}
            {activeTab === "agents" && (
              <AgentPipeline input={toPipelineInput(data)} fileName={fileName ?? "log"} />
            )}

            {/* MAP TAB */}
            {activeTab === "map" && (
              <div className="bg-white/[0.03] border border-white/10 rounded-xl p-5">
                <div className="font-mono text-xs text-white/40 mb-4">
                  Threat origin map
                  {geoLoading && <span className="ml-2 text-emerald-400 animate-pulse">● fetching coordinates...</span>}
                </div>
                <WorldMap ips={data.flaggedIPs} />
                <div className="mt-4 grid grid-cols-3 gap-3">
                  {data.flaggedIPs.filter(ip => ip.lat !== 0).map((ip) => (
                    <div key={ip.ip} className="bg-white/[0.02] border border-white/10 rounded-lg px-3 py-2 flex items-center gap-2">
                      <span className="font-mono text-xs text-white/60">{ip.ip}</span>
                      <span className="text-xs text-white/30">{ip.city}, {ip.countryCode}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* ALERTS TAB */}
            {activeTab === "alerts" && (
              <div className="space-y-3">
                {data.alerts.length === 0 ? (
                  <div className="bg-white/[0.03] border border-white/10 rounded-xl p-10 text-center">
                    <div className="text-3xl mb-3">✅</div>
                    <p className="text-white/40 font-mono text-sm">No anomalies detected in this log</p>
                  </div>
                ) : (
                  <>
                    <div className="font-mono text-xs text-white/30 mb-2">
                      {data.alerts.length} anomaly {data.alerts.length === 1 ? "pattern" : "patterns"} detected
                    </div>
                    <AnomalyAlerts alerts={data.alerts} />
                  </>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </main>
  );
}

function toPipelineInput(d: DashboardData): PipelineInput {
  return {
    stats: {
      totalRequests: d.totalRequests,
      uniqueIPs: d.uniqueIPs,
      errorRate: d.errorRate,
      anomalyHours: d.anomalyHours,
      topEndpoints: d.topEndpoints,
      statusCodes: d.statusCodes,
    },
    flaggedIPs: d.flaggedIPs.map(({ ip, requests, severity, reason }) => ({ ip, requests, severity, reason })),
    alerts: d.alerts.map(({ type, severity, ip, description, evidence }) => ({ type, severity, ip, description, evidence })),
  };
}
