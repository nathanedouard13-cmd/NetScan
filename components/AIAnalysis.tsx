"use client";

import { useState } from "react";
import type { ParsedLog } from "@/lib/parseLog";

export default function AIAnalysis({ data }: { data: ParsedLog }) {
  const [analysis, setAnalysis] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function runAnalysis() {
    setLoading(true);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ summary: data.rawSummary }),
      });
      const json = await response.json();
      setAnalysis(json.analysis);
    } catch {
      setAnalysis("Failed to connect to AI. Make sure your ANTHROPIC_API_KEY is set.");
    }
    setLoading(false);
  }

  return (
    <div className="bg-white/[0.03] border border-emerald-500/30 rounded-xl p-5">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <span className="text-emerald-400 text-base">✦</span>
          <span className="font-mono text-xs text-white/40">AI analysis</span>
        </div>
        {!analysis && !loading && (
          <button
            onClick={runAnalysis}
            className="font-mono text-xs px-4 py-1.5 bg-emerald-500 hover:bg-emerald-400 text-black font-bold rounded-md transition-colors"
          >
            Run AI analysis
          </button>
        )}
      </div>

      {loading && (
        <div className="flex items-center gap-2 text-white/40 text-sm">
          <span className="w-1.5 h-1.5 bg-emerald-400 rounded-full animate-pulse" />
          Analyzing log patterns...
        </div>
      )}

      {analysis && (
        <p className="text-sm text-white/60 leading-relaxed">{analysis}</p>
      )}

      {!analysis && !loading && (
        <p className="text-sm text-white/30">
          Click &ldquo;Run AI analysis&rdquo; to get a plain-English summary of threats detected in this log.
        </p>
      )}
    </div>
  );
}
