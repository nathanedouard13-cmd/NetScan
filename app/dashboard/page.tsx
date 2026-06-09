"use client";

import { useState, useRef } from "react";
import Link from "next/link";
import TrafficChart from "@/components/TrafficChart";
import FlaggedIPs from "@/components/FlaggedIPs";
import EndpointBars from "@/components/EndpointBars";
import AIAnalysis from "@/components/AIAnalysis";
import { parselog, type ParsedLog } from "@/lib/parseLog";
import { SAMPLE_LOG } from "@/lib/sampleLog";

export default function Dashboard() {
  const [data, setData] = useState<ParsedLog | null>(null);
  const [loading, setLoading] = useState(false);
  const [fileName, setFileName] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  async function handleFile(file: File) {
    setLoading(true);
    setFileName(file.name);
    const text = await file.text();
    const parsed = parselog(text);
    setData(parsed);
    setLoading(false);
  }

  function loadSample() {
    setLoading(true);
    setFileName("sample_access.log");
    setTimeout(() => {
      const parsed = parselog(SAMPLE_LOG);
      setData(parsed);
      setLoading(false);
    }, 600);
  }

  function handleDrop(e: React.DragEvent) {
    e.preventDefault();
    const file = e.dataTransfer.files[0];
    if (file) handleFile(file);
  }

  return (
    <main className="min-h-screen bg-[#0a0d0f] text-white font-sans">
      {/* NAV */}
      <nav className="flex items-center justify-between px-8 py-4 border-b border-white/10">
        <Link href="/" className="font-mono text-sm font-bold flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse inline-block" />
          NetScan<span className="text-white/40 font-normal">.io</span>
        </Link>
        {fileName && (
          <span className="font-mono text-xs text-white/40 border border-white/10 px-3 py-1 rounded-full">
            {fileName}
          </span>
        )}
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
            className="border border-dashed border-white/20 hover:border-emerald-500/50 rounded-xl p-16 text-center cursor-pointer transition-colors mb-8"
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
            <div className="font-mono text-sm text-emerald-400 space-y-2">
              <p className="animate-pulse">Parsing log entries...</p>
            </div>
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
                { label: "Unique IPs", value: data.uniqueIPs.toLocaleString(), color: "text-emerald-400" },
              ].map((m) => (
                <div key={m.label} className="bg-white/[0.03] border border-white/10 rounded-lg p-4">
                  <div className="font-mono text-xs text-white/40 mb-1">{m.label}</div>
                  <div className={`text-2xl font-medium ${m.color}`}>{m.value}</div>
                </div>
              ))}
            </div>

            {/* TRAFFIC CHART */}
            <div className="bg-white/[0.03] border border-white/10 rounded-xl p-5">
              <div className="font-mono text-xs text-white/40 mb-4">Traffic over time</div>
              <TrafficChart hourly={data.hourlyTraffic} anomalyHours={data.anomalyHours} />
            </div>

            {/* LOWER GRID */}
            <div className="grid grid-cols-2 gap-4">
              <div className="bg-white/[0.03] border border-white/10 rounded-xl p-5">
                <div className="font-mono text-xs text-white/40 mb-4">Flagged IPs</div>
                <FlaggedIPs ips={data.flaggedIPs} />
              </div>
              <div className="bg-white/[0.03] border border-white/10 rounded-xl p-5">
                <div className="font-mono text-xs text-white/40 mb-4">Top endpoints</div>
                <EndpointBars endpoints={data.topEndpoints} />
              </div>
            </div>

            {/* AI SUMMARY */}
            <AIAnalysis data={data} />
          </div>
        )}
      </div>
    </main>
  );
}
