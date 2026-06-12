import type { FlaggedIP } from "@/lib/parseLog";

const severityStyles = {
  critical: "bg-red-500/20 text-red-400 border border-red-500/30",
  high: "bg-orange-500/20 text-orange-400 border border-orange-500/30",
  medium: "bg-yellow-500/20 text-yellow-400 border border-yellow-500/30",
  low: "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30",
};

export default function FlaggedIPs({ ips }: { ips: FlaggedIP[] }) {
  if (ips.length === 0) {
    return <p className="text-white/30 text-sm text-center py-6">No flagged IPs detected</p>;
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="text-white/30 font-mono border-b border-white/10">
            <th className="text-left pb-2 font-normal">IP address</th>
            <th className="text-left pb-2 font-normal">Location</th>
            <th className="text-left pb-2 font-normal">ISP</th>
            <th className="text-right pb-2 font-normal">Reqs</th>
            <th className="text-right pb-2 font-normal">Proxy</th>
            <th className="text-right pb-2 font-normal">Severity</th>
          </tr>
        </thead>
        <tbody>
          {ips.map((ip) => (
            <tr key={ip.ip} className="border-b border-white/5 last:border-0">
              <td className="py-2 font-mono text-white/70">{ip.ip}</td>
              <td className="py-2 text-white/50">
                {ip.city === "Loading..." ? (
                  <span className="text-white/20 animate-pulse">fetching...</span>
                ) : (
                  `${ip.city}, ${ip.countryCode}`
                )}
              </td>
              <td className="py-2 text-white/40 max-w-[120px] truncate">
                {ip.isp === "Loading..." ? "" : ip.isp}
              </td>
              <td className="py-2 text-right text-white/60">{ip.requests.toLocaleString()}</td>
              <td className="py-2 text-right">
                {ip.proxy ? (
                  <span className="text-red-400 font-mono">YES</span>
                ) : (
                  <span className="text-white/20">—</span>
                )}
              </td>
              <td className="py-2 text-right">
                <span className={`font-mono text-[10px] px-2 py-0.5 rounded-full ${severityStyles[ip.severity]}`}>
                  {ip.severity}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
