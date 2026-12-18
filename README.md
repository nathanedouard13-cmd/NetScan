# NetScan.io — AI-Powered Network Security Analysis

Upload a server or firewall log and NetScan detects attacks, enriches every suspicious IP with live threat intelligence, and runs a team of five AI agents that map the activity to MITRE ATT&CK, write a response plan with firewall rules, and deliver a risk-scored incident report.

**Live demo:** https://net-scan-one.vercel.app  
**Built with:** Next.js, TypeScript, Tailwind CSS, Chart.js, Claude API, AbuseIPDB, Shodan, Playwright

---

## Features

### Detection (runs in the browser, no data uploaded)
- 📂 **Log upload:** drag and drop Apache/Nginx access logs (common and combined formats)
- 🔨 **Brute force:** repeated failed logins from one source
- 🔍 **Directory scans:** probes for `.env`, `.git`, `wp-admin`, `phpmyadmin`, cloud keys and more
- 💉 **Web attacks:** SQL injection, XSS, path traversal, command injection, Log4Shell (JNDI) and remote file inclusion payloads, including URL- and double-encoded ones
- 🌊 **Request floods:** bursts of 120+ requests per minute from one IP
- 📤 **Data exfiltration:** unusually large successful transfers
- 📈 **404 spikes:** hours with 3x the normal error rate

### Multi-agent AI pipeline
| # | Agent | Job |
|---|---|---|
| 01 | **Recon** | Tool layer (no LLM). Looks up every flagged IP in ip-api (geo, ISP, ASN, proxy/hosting), AbuseIPDB (abuse score, reports, Tor) and Shodan (open ports, CVEs, tags) |
| 02 | **Threat Intel** | Combines log behaviour with reputation data into a verdict, confidence and actor profile per IP |
| 03 | **Tactics** | Maps the activity to MITRE ATT&CK techniques and the furthest kill-chain stage reached |
| 04 | **Responder** | Prioritised action plan, `iptables` and `nginx` block rules, and SIEM detection logic (Wazuh/Splunk) |
| 05 | **Lead Analyst** | Reviews the other agents, flags possible false positives, and writes the 0-100 risk score and executive summary |

```
              Recon (tools)
          ┌────────┴────────┐
    Threat Intel        Tactics        ← run in parallel
          └────────┬────────┘
               Responder
                   │
             Lead Analyst  → report
```

Progress streams to the dashboard live, agent by agent. If one agent fails, the rest still run and the Lead Analyst says what is missing.

### Reporting
- 📊 Traffic charts, top endpoints, world threat map
- 📝 Export the agent report as **Markdown** (paste into a ticket or GitHub issue) or **JSON**
- ↓ Export flagged IPs as **CSV**

---

## Getting started

```bash
git clone https://github.com/nathanedouard13-cmd/NetScan.git
cd NetScan
npm install
npx playwright install chromium
cp .env.example .env.local
```

Fill in `.env.local`:

| Variable | Required | Where to get it |
|---|---|---|
| `ANTHROPIC_API_KEY` | Yes, for AI features | https://console.anthropic.com |
| `ABUSEIPDB_API_KEY` | Optional | https://www.abuseipdb.com/account/api (free: 1,000 checks/day) |
| `SHODAN_API_KEY` | Optional | https://account.shodan.io. Without it, the free Shodan InternetDB API is used |
| `ANTHROPIC_MODEL` | Optional | Defaults to `claude-sonnet-5-5` |
| `ALLOWED_ORIGIN` | Optional | Your deployed URL, to lock the API routes to your site |

Run it:

```bash
npm run dev
# open http://localhost:3000, click "Use sample log", then the "✦ AI Agents" tab
```

---

## Tests

```bash
npm test          # Playwright starts the dev server for you
npm run test:ui   # interactive mode
```

| Test | What it checks |
|---|---|
| Landing page loads | Nav, hero text and feature cards visible |
| Dashboard upload zone | Drag-drop area and "Use sample log" button present |
| Sample log renders dashboard | Metric cards appear |
| Flagged IP severity badges | Severity badges render in the IP table |
| File upload via input | A real file upload renders the dashboard |
| New analysis resets view | Upload zone returns |
| Nav logo links to landing | Logo navigates back to `/` |
| Web attack alert | SQL injection payloads in the sample log raise an alert |
| AI agents tab | All five agents render and the run button is enabled |
| Agent report rendering | A mocked streamed run renders the risk score, ATT&CK mapping and block rules (no API key needed) |

GitHub Actions runs the typecheck, production build and full Playwright suite on every push and pull request (`.github/workflows/ci.yml`).

---

## Security design

- **Log text stays in the browser.** Parsing and rule-based detection run client-side. Only a structured summary (stats, flagged IPs, alerts) goes to the server.
- **Prompt-injection defence.** Log content is attacker-controlled, so every agent receives it inside `<untrusted_data>` tags with a system prompt that forbids following instructions found there. Agents must answer through a forced tool call with a fixed JSON schema, so injected text can't change the output shape.
- **Strict input validation.** `/api/agents` validates IPs, clamps every number, strips markup and caps list sizes and body size (64 KB) before anything reaches a prompt.
- **Rate limiting.** Per-client limits on `/api/agents` (5 runs / 10 min), `/api/analyze` and `/api/geo` protect the API keys on the public demo.
- **All external calls are server-side.** API keys never reach the browser, and the CSP restricts the browser to `connect-src 'self'`.
- **Safe exports.** CSV cells are protected against formula injection, and download filenames are sanitised.

---

## Project structure

```
NetScan/
├── app/
│   ├── page.tsx                 # Landing page
│   ├── dashboard/page.tsx       # Upload, dashboard and tabs
│   └── api/
│       ├── agents/route.ts      # Multi-agent pipeline (streams NDJSON)
│       ├── analyze/route.ts     # Quick one-call AI summary
│       └── geo/route.ts         # Server-side geolocation
├── components/
│   ├── AgentPipeline.tsx        # Agent timeline and report UI
│   ├── AIAnalysis.tsx           # Quick AI summary card
│   ├── AnomalyAlerts.tsx        # Alert list
│   ├── FlaggedIPs.tsx           # IP severity table
│   ├── TrafficChart.tsx         # Hourly traffic chart
│   ├── EndpointBars.tsx         # Top endpoints
│   └── WorldMap.tsx             # Threat origin map
├── lib/
│   ├── agents/
│   │   ├── pipeline.ts          # Orchestrator
│   │   ├── agents.ts            # The four LLM agents
│   │   ├── claude.ts            # Anthropic client with forced tool output
│   │   ├── validate.ts          # Request validation
│   │   └── types.ts
│   ├── intel.ts                 # ip-api, AbuseIPDB and Shodan tools
│   ├── detectAnomalies.ts       # Rule-based detection
│   ├── parseLog.ts              # Log parser and stats
│   ├── security.ts              # Validation and sanitisation helpers
│   ├── rateLimit.ts
│   ├── reportExport.ts          # Markdown/JSON report export
│   └── exportCSV.ts
├── tests/upload.spec.ts         # Playwright e2e tests
└── .github/workflows/ci.yml
```

---

## Deploying to Vercel

```bash
npm install -g vercel
vercel
```

Add the environment variables above in **Vercel → Project → Settings → Environment Variables**. The agent route is capped at 60 seconds (`maxDuration` in `app/api/agents/route.ts`), which every Vercel plan allows. If long logs get cut off, raise it as far as your plan permits.

---

## Roadmap

- Firewall (iptables/UFW), Windows Event and Wazuh alert log formats
- Scheduled scanning of a log source with alerts when risk crosses a threshold
- Persistent report history
- Integration with the Break/Fix/Protect home lab (Wazuh SIEM feed)

---

*Built by Nathan Edouard, George Mason University, BS Information Technology (AI concentration)*
