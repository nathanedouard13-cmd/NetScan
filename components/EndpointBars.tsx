interface Endpoint {
  path: string;
  count: number;
}

export default function EndpointBars({ endpoints }: { endpoints: Endpoint[] }) {
  if (endpoints.length === 0) return null;
  const max = endpoints[0].count;

  const isHighRisk = (path: string) =>
    ["/api/login", "/admin", "/.env", "/wp-admin", "/phpmyadmin"].some((p) =>
      path.toLowerCase().includes(p)
    );

  return (
    <div className="space-y-3">
      {endpoints.map((ep) => {
        const pct = Math.round((ep.count / max) * 100);
        const risky = isHighRisk(ep.path);
        return (
          <div key={ep.path} className="flex items-center gap-3">
            <div className="w-28 font-mono text-[10px] text-white/40 truncate">{ep.path}</div>
            <div className="flex-1 h-1.5 bg-white/10 rounded-full overflow-hidden">
              <div
                className={`h-full rounded-full transition-all ${risky ? "bg-red-400" : "bg-emerald-400"}`}
                style={{ width: `${pct}%` }}
              />
            </div>
            <div className="font-mono text-[10px] text-white/40 w-10 text-right">
              {ep.count.toLocaleString()}
            </div>
          </div>
        );
      })}
    </div>
  );
}
