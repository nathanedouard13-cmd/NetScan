// Server-side threat intelligence tools. No LLM here: these are the "tools"
// the Recon agent runs to collect facts before any model sees the data.
//
//  - ip-api.com batch      geolocation, ISP, ASN, proxy and hosting flags (free, no key)
//  - AbuseIPDB v2 /check   abuse confidence score and report counts (ABUSEIPDB_API_KEY)
//  - Shodan                open ports, CVEs, tags. Uses the full host API when
//                          SHODAN_API_KEY is set, otherwise the free InternetDB API.

import type { IPIntel } from "./agents/types";
import { isPrivateIP, isValidIP, cleanText, clampInt } from "./security";

export interface GeoResult {
  ip: string;
  country: string;
  countryCode: string;
  city: string;
  isp: string;
  org: string;
  asn: string;
  proxy: boolean;
  hosting: boolean;
  lat: number;
  lon: number;
}

const UNKNOWN_GEO = (ip: string, label = "Unknown"): GeoResult => ({
  ip,
  country: label,
  countryCode: label === "Private" ? "LAN" : "??",
  city: label === "Private" ? "Internal" : label,
  isp: label === "Private" ? "Internal Network" : label,
  org: "",
  asn: "",
  proxy: false,
  hosting: false,
  lat: 0,
  lon: 0,
});

/** Geolocate up to 100 IPs in one request. Runs on the server, so plain HTTP is fine. */
export async function geoBatch(ips: string[]): Promise<GeoResult[]> {
  const valid = ips.filter(isValidIP).slice(0, 100);
  const out = new Map<string, GeoResult>();
  const publicIPs: string[] = [];

  for (const ip of valid) {
    if (isPrivateIP(ip)) out.set(ip, UNKNOWN_GEO(ip, "Private"));
    else publicIPs.push(ip);
  }

  if (publicIPs.length > 0) {
    try {
      const res = await fetch(
        "http://ip-api.com/batch?fields=status,query,country,countryCode,city,isp,org,as,proxy,hosting,lat,lon",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(publicIPs.map((query) => ({ query }))),
          signal: AbortSignal.timeout(8000),
        }
      );
      if (res.ok) {
        const rows = (await res.json()) as Record<string, unknown>[];
        for (const r of rows) {
          const ip = String(r.query || "");
          if (!publicIPs.includes(ip)) continue;
          if (r.status !== "success") {
            out.set(ip, UNKNOWN_GEO(ip));
            continue;
          }
          out.set(ip, {
            ip,
            country: cleanText(r.country, 100) || "Unknown",
            countryCode: cleanText(r.countryCode, 5) || "??",
            city: cleanText(r.city, 100) || "Unknown",
            isp: cleanText(r.isp, 200) || "Unknown",
            org: cleanText(r.org, 200),
            asn: cleanText(r.as, 200),
            proxy: Boolean(r.proxy),
            hosting: Boolean(r.hosting),
            lat: typeof r.lat === "number" ? r.lat : 0,
            lon: typeof r.lon === "number" ? r.lon : 0,
          });
        }
      }
    } catch (err) {
      console.error("[intel] ip-api batch failed:", err);
    }
  }

  return valid.map((ip) => out.get(ip) ?? UNKNOWN_GEO(ip));
}

async function abuseIPDB(ip: string): Promise<IPIntel["abuseipdb"]> {
  const key = process.env.ABUSEIPDB_API_KEY;
  if (!key) return undefined;
  const res = await fetch(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
    { headers: { Key: key, Accept: "application/json" }, signal: AbortSignal.timeout(8000) }
  );
  if (!res.ok) throw new Error(`AbuseIPDB ${res.status}`);
  const { data } = (await res.json()) as { data?: Record<string, unknown> };
  if (!data) throw new Error("AbuseIPDB empty response");
  return {
    abuseConfidenceScore: clampInt(data.abuseConfidenceScore, 0, 100),
    totalReports: clampInt(data.totalReports, 0, 10_000_000),
    numDistinctUsers: clampInt(data.numDistinctUsers, 0, 10_000_000),
    lastReportedAt: typeof data.lastReportedAt === "string" ? cleanText(data.lastReportedAt, 40) : null,
    usageType: typeof data.usageType === "string" ? cleanText(data.usageType, 100) : null,
    isTor: Boolean(data.isTor),
  };
}

const cleanList = (v: unknown, max = 25): string[] =>
  Array.isArray(v) ? v.slice(0, max).map((x) => cleanText(String(x), 120)).filter(Boolean) : [];

const cleanPorts = (v: unknown): number[] =>
  Array.isArray(v)
    ? v.map(Number).filter((p) => Number.isInteger(p) && p > 0 && p < 65536).slice(0, 50)
    : [];

async function shodan(ip: string): Promise<IPIntel["shodan"]> {
  const key = process.env.SHODAN_API_KEY;

  if (key) {
    const res = await fetch(
      `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(key)}&minify=true`,
      { signal: AbortSignal.timeout(10000) }
    );
    if (res.status === 404) return { ports: [], vulns: [], tags: [], hostnames: [], cpes: [], source: "shodan-api" };
    if (res.ok) {
      const d = (await res.json()) as Record<string, unknown>;
      const vulns = Array.isArray(d.vulns) ? d.vulns : d.vulns && typeof d.vulns === "object" ? Object.keys(d.vulns) : [];
      return {
        ports: cleanPorts(d.ports),
        vulns: cleanList(vulns),
        tags: cleanList(d.tags),
        hostnames: cleanList(d.hostnames, 10),
        cpes: cleanList(d.cpes ?? d.cpe, 15),
        source: "shodan-api",
      };
    }
    // Key present but rejected or out of credits: fall through to the free API
    console.error(`[intel] Shodan host API ${res.status}, falling back to InternetDB`);
  }

  const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {
    signal: AbortSignal.timeout(8000),
  });
  if (res.status === 404) return { ports: [], vulns: [], tags: [], hostnames: [], cpes: [], source: "internetdb" };
  if (!res.ok) throw new Error(`InternetDB ${res.status}`);
  const d = (await res.json()) as Record<string, unknown>;
  return {
    ports: cleanPorts(d.ports),
    vulns: cleanList(d.vulns),
    tags: cleanList(d.tags),
    hostnames: cleanList(d.hostnames, 10),
    cpes: cleanList(d.cpes, 15),
    source: "internetdb",
  };
}

/** Run every intel source for each IP in parallel. Never throws: failures are recorded per IP. */
export async function gatherIntel(ips: string[]): Promise<IPIntel[]> {
  const list = Array.from(new Set(ips.filter(isValidIP))).slice(0, 10);
  const geos = await geoBatch(list);

  return Promise.all(
    list.map(async (ip, i): Promise<IPIntel> => {
      const intel: IPIntel = { ip, isPrivate: isPrivateIP(ip), sources: [], errors: [] };
      const g = geos[i];
      if (g) {
        intel.geo = {
          country: g.country,
          countryCode: g.countryCode,
          city: g.city,
          isp: g.isp,
          org: g.org,
          asn: g.asn,
          proxy: g.proxy,
          hosting: g.hosting,
        };
        intel.sources.push("ip-api");
      }
      if (intel.isPrivate) return intel; // nothing external to look up

      const [abuse, sho] = await Promise.allSettled([abuseIPDB(ip), shodan(ip)]);
      if (abuse.status === "fulfilled" && abuse.value) {
        intel.abuseipdb = abuse.value;
        intel.sources.push("abuseipdb");
      } else if (abuse.status === "rejected") {
        intel.errors.push(cleanText(String(abuse.reason), 100));
      }
      if (sho.status === "fulfilled" && sho.value) {
        intel.shodan = sho.value;
        intel.sources.push(sho.value.source === "shodan-api" ? "shodan" : "shodan-internetdb");
      } else if (sho.status === "rejected") {
        intel.errors.push(cleanText(String(sho.reason), 100));
      }
      return intel;
    })
  );
}
