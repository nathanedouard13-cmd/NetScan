import Link from "next/link";

export default function Home() {
  return (
    <main className="min-h-screen bg-[#0a0d0f] text-white font-sans">
      {/* NAV */}
      <nav className="flex items-center justify-between px-8 py-4 border-b border-white/10">
        <div className="font-mono text-sm font-bold flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse inline-block" />
          NetScan<span className="text-white/40 font-normal">.io</span>
        </div>
        <div className="flex items-center gap-8 text-sm text-white/50">
          <a href="#" className="hover:text-white transition-colors">Docs</a>
          <a
            href="https://github.com"
            target="_blank"
            rel="noopener noreferrer"
            className="hover:text-white transition-colors"
          >
            GitHub
          </a>
          <a href="#" className="hover:text-white transition-colors">About</a>
        </div>
        <Link
          href="/dashboard"
          className="font-mono text-xs px-4 py-2 bg-emerald-500 hover:bg-emerald-400 text-black font-bold rounded-md transition-colors"
        >
          Open dashboard →
        </Link>
      </nav>

      {/* HERO */}
      <section className="max-w-3xl mx-auto px-8 pt-24 pb-16 text-center">
        <div className="inline-block font-mono text-xs px-3 py-1 border border-emerald-500/40 rounded-full text-emerald-400 bg-emerald-500/10 mb-6">
          ● live threat detection
        </div>
        <h1 className="text-5xl font-semibold tracking-tight leading-tight mb-5">
          Analyze network logs.<br />
          <span className="text-white/40">Catch threats instantly.</span>
        </h1>
        <p className="text-white/50 text-lg leading-relaxed max-w-xl mx-auto mb-10">
          Upload a server or firewall log and get instant anomaly detection, IP
          reputation scoring, and visual traffic breakdowns — powered by AI.
        </p>
        <div className="flex items-center justify-center gap-3">
          <Link
            href="/dashboard"
            className="font-mono text-sm px-6 py-3 bg-emerald-500 hover:bg-emerald-400 text-black font-bold rounded-md transition-colors"
          >
            Upload a log file
          </Link>
          <Link
            href="/dashboard"
            className="font-mono text-sm px-6 py-3 border border-white/20 hover:border-white/40 text-white/70 hover:text-white rounded-md transition-colors"
          >
            View sample report
          </Link>
        </div>
      </section>

      {/* FEATURES */}
      <section className="max-w-4xl mx-auto px-8 pb-20 grid grid-cols-3 gap-4">
        {[
          {
            icon: "🛡️",
            title: "Anomaly detection",
            desc: "Flags brute-force attempts, port scans, and unusual traffic spikes automatically.",
          },
          {
            icon: "📍",
            title: "IP geolocation",
            desc: "Maps every source IP to a country and cross-references known threat databases.",
          },
          {
            icon: "📈",
            title: "Traffic visualization",
            desc: "Timeline charts, top endpoints, and error rate breakdowns at a glance.",
          },
        ].map((f) => (
          <div
            key={f.title}
            className="bg-white/[0.03] border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors"
          >
            <div className="text-2xl mb-3">{f.icon}</div>
            <h3 className="text-sm font-medium mb-1">{f.title}</h3>
            <p className="text-xs text-white/40 leading-relaxed">{f.desc}</p>
          </div>
        ))}
      </section>

      {/* TERMINAL PREVIEW */}
      <section className="max-w-4xl mx-auto px-8 pb-24">
        <div className="bg-white/[0.03] border border-white/10 rounded-xl overflow-hidden">
          <div className="flex items-center gap-2 px-4 py-3 border-b border-white/10 bg-white/[0.02]">
            <span className="w-3 h-3 rounded-full bg-red-500/60" />
            <span className="w-3 h-3 rounded-full bg-yellow-500/60" />
            <span className="w-3 h-3 rounded-full bg-emerald-500/60" />
            <span className="font-mono text-xs text-white/30 ml-2">netscan — analysis output</span>
          </div>
          <div className="p-6 font-mono text-sm space-y-2">
            <p className="text-white/30">$ netscan analyze access.log</p>
            <p className="text-emerald-400">✓ Parsed 48,291 log entries</p>
            <p className="text-emerald-400">✓ Identified 1,204 unique IPs</p>
            <p className="text-yellow-400">⚠ 17 IPs flagged for suspicious activity</p>
            <p className="text-red-400">✗ CRITICAL: Brute-force detected from 185.220.101.47</p>
            <p className="text-red-400">✗ HIGH: Directory scan from 92.118.160.21</p>
            <p className="text-white/30">→ Running AI analysis...</p>
            <p className="text-emerald-400">✓ Report ready. Open dashboard to view.</p>
            <p className="text-white/20 mt-4">Analysis complete in 1.3s</p>
          </div>
        </div>
      </section>

      {/* FOOTER */}
      <footer className="border-t border-white/10 px-8 py-6 flex items-center justify-between text-xs text-white/30 font-mono">
        <span>NetScan.io — built with Next.js, Tailwind, Claude API</span>
        <a
          href="https://github.com"
          target="_blank"
          rel="noopener noreferrer"
          className="hover:text-white/60 transition-colors"
        >
          View on GitHub →
        </a>
      </footer>
    </main>
  );
}
