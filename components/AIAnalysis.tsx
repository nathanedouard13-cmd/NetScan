"use client";

import { useState } from "react";
import type { ParsedLog } from "@/lib/parseLog";

// Only send the fields we need — never the full raw data
interface SafeSummary {
  rawSummary: string;
}

export default function AIAnalysis({ data }: { data: SafeSummary }) {
  const [analysis, setAnalysis] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runAnalysis() {
    setLoading(true);
    setError(null);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        // Only send the sanitized summary — not the raw log text
        body: JSON.stringify({ summary: data.rawSummary }),
      });

      if (!response.ok) {
        const err = await response.json().catch(() => ({}));
        throw new Error((err as { error?: string }).error || `Server error ${response.status}`);
      }

      const json = await response.json();

      if (!json.analysis || typeof json.analysis !== "string") {
        throw new Error("Unexpected response from server");
      }

      setAnalysis(json.analysis);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to AI service");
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

      {error && (
        <p className="text-sm text-red-400">{error}</p>
      )}

      {analysis && (
        <p className="text-sm text-white/60 leading-relaxed">{analysis}</p>
      )}

      {!analysis && !loading && !error && (
        <p className="text-sm text-white/30">
          Click &ldquo;Run AI analysis&rdquo; to get a plain-English summary of threats detected in this log.
        </p>
      )}
    </div>
  );
}
