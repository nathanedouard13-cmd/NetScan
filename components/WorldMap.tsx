"use client";

import { useEffect, useRef } from "react";
import type { FlaggedIP } from "@/lib/parseLog";

const severityColors = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
};

interface Props {
  ips: FlaggedIP[];
}

export default function WorldMap({ ips }: Props) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const W = canvas.width;
    const H = canvas.height;

    // Clear
    ctx.clearRect(0, 0, W, H);

    // Draw simple grid background
    ctx.strokeStyle = "rgba(255,255,255,0.04)";
    ctx.lineWidth = 0.5;
    for (let x = 0; x <= W; x += W / 12) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
    }
    for (let y = 0; y <= H; y += H / 6) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
    }

    // Draw equator and prime meridian
    ctx.strokeStyle = "rgba(255,255,255,0.08)";
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(0, H / 2); ctx.lineTo(W, H / 2); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(W / 2, 0); ctx.lineTo(W / 2, H); ctx.stroke();

    // Continent outlines (simplified polygons)
    ctx.fillStyle = "rgba(255,255,255,0.06)";
    ctx.strokeStyle = "rgba(255,255,255,0.12)";
    ctx.lineWidth = 0.8;

    const continents = [
      // North America
      [[0.08,0.12],[0.28,0.10],[0.30,0.18],[0.25,0.28],[0.22,0.45],[0.15,0.50],[0.10,0.42],[0.06,0.30],[0.08,0.12]],
      // South America
      [[0.22,0.50],[0.30,0.48],[0.34,0.55],[0.32,0.72],[0.25,0.78],[0.20,0.70],[0.18,0.58],[0.22,0.50]],
      // Europe
      [[0.44,0.12],[0.56,0.10],[0.58,0.20],[0.54,0.28],[0.46,0.26],[0.43,0.18],[0.44,0.12]],
      // Africa
      [[0.46,0.30],[0.56,0.28],[0.60,0.38],[0.58,0.55],[0.52,0.68],[0.46,0.65],[0.42,0.52],[0.44,0.38],[0.46,0.30]],
      // Asia
      [[0.56,0.10],[0.88,0.08],[0.90,0.25],[0.82,0.38],[0.72,0.42],[0.62,0.38],[0.56,0.28],[0.58,0.18],[0.56,0.10]],
      // Australia
      [[0.72,0.55],[0.86,0.52],[0.88,0.65],[0.80,0.72],[0.70,0.68],[0.68,0.60],[0.72,0.55]],
    ];

    for (const continent of continents) {
      ctx.beginPath();
      continent.forEach(([x, y], i) => {
        if (i === 0) ctx.moveTo(x * W, y * H);
        else ctx.lineTo(x * W, y * H);
      });
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    }

    // Convert lat/lon to canvas x/y (Mercator-ish)
    function latLonToXY(lat: number, lon: number): [number, number] {
      const x = ((lon + 180) / 360) * W;
      const y = ((90 - lat) / 180) * H;
      return [x, y];
    }

    // Plot flagged IPs
    const validIPs = ips.filter((ip) => ip.lat !== 0 || ip.lon !== 0);

    for (const ip of validIPs) {
      const [x, y] = latLonToXY(ip.lat, ip.lon);
      const color = severityColors[ip.severity];

      // Pulse ring
      ctx.beginPath();
      ctx.arc(x, y, 10, 0, Math.PI * 2);
      ctx.fillStyle = color + "22";
      ctx.fill();

      // Outer ring
      ctx.beginPath();
      ctx.arc(x, y, 6, 0, Math.PI * 2);
      ctx.fillStyle = color + "44";
      ctx.fill();

      // Inner dot
      ctx.beginPath();
      ctx.arc(x, y, 3, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();

      // Label
      ctx.fillStyle = "rgba(255,255,255,0.7)";
      ctx.font = "9px monospace";
      ctx.fillText(ip.ip, x + 8, y + 3);
    }

    // If no valid IPs yet, show placeholder text
    if (validIPs.length === 0) {
      ctx.fillStyle = "rgba(255,255,255,0.2)";
      ctx.font = "12px monospace";
      ctx.textAlign = "center";
      ctx.fillText("Fetching geolocation data...", W / 2, H / 2);
      ctx.textAlign = "left";
    }
  }, [ips]);

  return (
    <div className="relative">
      <canvas
        ref={canvasRef}
        width={800}
        height={380}
        className="w-full rounded-lg"
        style={{ background: "rgba(255,255,255,0.02)" }}
        aria-label="World map showing locations of flagged IP addresses"
      />
      {/* Legend */}
      <div className="flex items-center gap-4 mt-3">
        {Object.entries(severityColors).map(([sev, color]) => (
          <div key={sev} className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full inline-block" style={{ background: color }} />
            <span className="font-mono text-[10px] text-white/40">{sev}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
