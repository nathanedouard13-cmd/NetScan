"use client";

import { useEffect, useRef } from "react";

interface Props {
  hourly: number[];
  anomalyHours: number[];
}

export default function TrafficChart({ hourly, anomalyHours }: Props) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const chartRef = useRef<unknown>(null);

  useEffect(() => {
    if (!canvasRef.current) return;

    async function initChart() {
      const { Chart, registerables } = await import("chart.js");
      Chart.register(...registerables);

      if (chartRef.current) {
        (chartRef.current as { destroy: () => void }).destroy();
      }

      const anomalyData = hourly.map((v, i) => (anomalyHours.includes(i) ? v : 0));
      const normalData = hourly.map((v, i) => (anomalyHours.includes(i) ? 0 : v));
      const labels = Array.from({ length: 24 }, (_, i) => `${i}:00`);

      chartRef.current = new Chart(canvasRef.current!, {
        type: "bar",
        data: {
          labels,
          datasets: [
            {
              label: "Normal traffic",
              data: normalData,
              backgroundColor: "rgba(52, 211, 153, 0.5)",
              borderColor: "#34d399",
              borderWidth: 1,
            },
            {
              label: "Anomaly",
              data: anomalyData,
              backgroundColor: "rgba(248, 113, 113, 0.5)",
              borderColor: "#f87171",
              borderWidth: 1,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { display: false },
          },
          scales: {
            x: {
              stacked: true,
              ticks: { color: "rgba(255,255,255,0.3)", font: { size: 10, family: "monospace" }, maxRotation: 0, autoSkip: true, maxTicksLimit: 12 },
              grid: { display: false },
            },
            y: {
              stacked: true,
              ticks: { color: "rgba(255,255,255,0.3)", font: { size: 10 } },
              grid: { color: "rgba(255,255,255,0.05)" },
            },
          },
        },
      });
    }

    initChart();
    return () => {
      if (chartRef.current) (chartRef.current as { destroy: () => void }).destroy();
    };
  }, [hourly, anomalyHours]);

  return (
    <div className="flex items-center gap-4 mb-3 text-xs font-mono">
      <span className="flex items-center gap-1.5 text-white/40">
        <span className="w-2.5 h-2.5 rounded-sm bg-emerald-400/50 inline-block" />
        Normal
      </span>
      <span className="flex items-center gap-1.5 text-white/40">
        <span className="w-2.5 h-2.5 rounded-sm bg-red-400/50 inline-block" />
        Anomaly
      </span>
      <div style={{ position: "relative", width: "100%", height: 160 }}>
        <canvas
          ref={canvasRef}
          role="img"
          aria-label="Bar chart of hourly network traffic with anomaly hours highlighted in red"
        >
          Hourly traffic distribution across 24 hours.
        </canvas>
      </div>
    </div>
  );
}
