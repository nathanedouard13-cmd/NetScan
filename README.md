# NetScan.io — Network Log Analyzer

An AI-powered web app for analyzing server and firewall logs. Upload a log file and get instant anomaly detection, flagged IP scoring, traffic visualizations, and a plain-English AI threat summary.

**Live demo:** https://net-scan-one.vercel.app  
**Built with:** Next.js, Tailwind CSS, Chart.js, Claude API, Playwright

---

## Features

- 📂 **Log upload** — drag & drop Apache/Nginx access logs
- 🛡️ **Anomaly detection** — flags brute-force attempts, directory scans, auth failures
- 📍 **IP analysis** — severity scoring (critical / high / medium / low) per source IP
- 📈 **Traffic charts** — hourly breakdown with anomaly hours highlighted
- ✦ **AI analysis** — Claude generates a plain-English threat summary
- 🤖 **UI automation** — Playwright end-to-end tests covering the full upload → dashboard flow

---

## Getting started

```bash
git clone https://github.com/yourusername/netscan
cd netscan
npm install
npx playwright install
```

Add your Anthropic API key:
```bash
# .env.local
ANTHROPIC_API_KEY=sk-ant-...
```

Run the dev server:
```bash
npm run dev
# open http://localhost:3000
```

---

## Running the Playwright tests

```bash
# Make sure the dev server is running first
npm run dev

# In a second terminal:
npm test

# Or open the Playwright UI:
npm run test:ui
```

### What the tests cover

| Test | What it checks |
|------|---------------|
| Landing page loads | Nav, hero text, feature cards all visible |
| Dashboard upload zone | Drag-drop area and "Use sample log" button present |
| Sample log renders dashboard | Metrics cards appear after clicking sample log |
| Flagged IP severity badges | At least one severity badge renders in the table |
| File upload via input | Real file upload triggers dashboard render |
| New analysis resets view | Upload zone returns after clicking "New analysis" |
| Nav logo links to landing | Logo click navigates back to `/` |

---

## Project structure

```
netscan/
├── app/
│   ├── page.tsx              # Landing page
│   ├── layout.tsx            # Root layout
│   ├── globals.css           # Tailwind base
│   ├── dashboard/
│   │   └── page.tsx          # Dashboard with upload + analysis
│   └── api/analyze/
│       └── route.ts          # Claude API route
├── components/
│   ├── TrafficChart.tsx      # Chart.js hourly bar chart
│   ├── FlaggedIPs.tsx        # IP severity table
│   ├── EndpointBars.tsx      # Top endpoints bar chart
│   └── AIAnalysis.tsx        # AI summary card
├── lib/
│   ├── parseLog.ts           # Apache/Nginx log parser
│   └── sampleLog.ts          # Built-in sample log for demo
├── tests/
│   └── upload.spec.ts        # Playwright e2e tests
└── playwright.config.ts
```

---

## Deploying to Vercel

```bash
npm install -g vercel
vercel
```

Add `ANTHROPIC_API_KEY` in your Vercel project environment variables.

---

## Tech decisions

- **Next.js App Router** — file-based routing, API routes colocated with the app
- **Chart.js** — lightweight, no build-time issues with SSR
- **Client-side parsing** — log files are parsed in the browser, no data leaves the user's machine (except for the AI analysis call)
- **Playwright** — Microsoft's end-to-end testing framework, industry standard for UI automation

---

*Built by Nathan Edouard — George Mason University, IT*
