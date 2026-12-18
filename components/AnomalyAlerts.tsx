import type { AnomalyAlert } from "@/lib/detectAnomalies";

const icons = {
  brute_force: "🔨",
  directory_scan: "🔍",
  "404_spike": "📈",
  data_exfil: "📤",
  port_scan: "🔌",
  web_attack: "💉",
  rate_spike: "🌊",
};

const severityStyles = {
  critical: "border-red-500/40 bg-red-500/10",
  high: "border-orange-500/40 bg-orange-500/10",
  medium: "border-yellow-500/40 bg-yellow-500/10",
};

const severityText = {
  critical: "text-red-400",
  high: "text-orange-400",
  medium: "text-yellow-400",
};

export default function AnomalyAlerts({ alerts }: { alerts: AnomalyAlert[] }) {
  if (alerts.length === 0) return null;

  return (
    <div className="space-y-2">
      {alerts.map((alert, i) => (
        <div
          key={i}
          className={`border rounded-lg px-4 py-3 flex items-start gap-3 ${severityStyles[alert.severity]}`}
        >
          <span className="text-lg mt-0.5">{icons[alert.type]}</span>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-0.5">
              <span className={`font-mono text-xs font-bold ${severityText[alert.severity]}`}>
                {alert.severity.toUpperCase()}
              </span>
              {alert.ip && (
                <span className="font-mono text-xs text-white/40">{alert.ip}</span>
              )}
            </div>
            <p className="text-sm text-white/80">{alert.description}</p>
            <p className="text-xs text-white/40 mt-0.5">{alert.evidence}</p>
          </div>
        </div>
      ))}
    </div>
  );
}
