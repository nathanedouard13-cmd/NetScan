import { test, expect } from "@playwright/test";
import path from "path";
import fs from "fs";

// Sample log content for upload testing
const SAMPLE_LOG = `185.220.101.47 - - [10/Oct/2024:13:00:01 -0700] "POST /api/login HTTP/1.1" 401 512
185.220.101.47 - - [10/Oct/2024:13:00:03 -0700] "POST /api/login HTTP/1.1" 401 512
185.220.101.47 - - [10/Oct/2024:13:00:05 -0700] "POST /api/login HTTP/1.1" 401 512
92.118.160.21 - - [10/Oct/2024:09:00:01 -0700] "GET /.env HTTP/1.1" 404 128
10.0.0.1 - - [10/Oct/2024:08:00:00 -0700] "GET /dashboard HTTP/1.1" 200 4096
10.0.0.2 - - [10/Oct/2024:09:00:00 -0700] "GET /api/users HTTP/1.1" 200 2048`;

test.describe("NetScan — upload and dashboard flow", () => {
  let tmpLog: string;

  test.beforeAll(() => {
    // Write a temp log file for file-upload tests
    tmpLog = path.join(__dirname, "tmp_test.log");
    fs.writeFileSync(tmpLog, SAMPLE_LOG);
  });

  test.afterAll(() => {
    if (fs.existsSync(tmpLog)) fs.unlinkSync(tmpLog);
  });

  test("landing page loads correctly", async ({ page }) => {
    await page.goto("http://localhost:3000");
    await expect(page.getByText("NetScan").first()).toBeVisible();
    await expect(page.getByText("Analyze network logs.")).toBeVisible();
    await expect(page.getByText("Anomaly detection", { exact: true })).toBeVisible();
    await expect(page.getByText("IP geolocation", { exact: true })).toBeVisible();
    await expect(page.getByText("Traffic visualization", { exact: true })).toBeVisible();
  });

  test("dashboard loads with upload zone", async ({ page }) => {
    await page.goto("http://localhost:3000/dashboard");
    await expect(page.getByText("Drag & drop")).toBeVisible();
    await expect(page.getByText("Use sample log")).toBeVisible();
  });

  test("sample log loads and renders dashboard", async ({ page }) => {
    await page.goto("http://localhost:3000/dashboard");

    // Click 'Use sample log'
    await page.getByText("Use sample log").click();

    // Wait for metrics to appear
    await expect(page.getByText("Total requests")).toBeVisible({ timeout: 5000 });
    await expect(page.getByText("Flagged IPs").first()).toBeVisible();
    await expect(page.getByText("Error rate")).toBeVisible();
    await expect(page.getByText("Alerts").first()).toBeVisible();
  });

  test("flagged IP table renders with severity badges", async ({ page }) => {
    await page.goto("http://localhost:3000/dashboard");
    await page.getByText("Use sample log").click();

    // At least one severity badge should be visible
    await expect(page.locator("text=/critical|high|medium|low/i").first()).toBeVisible({ timeout: 5000 });
  });

  test("file upload via input renders dashboard", async ({ page }) => {
    await page.goto("http://localhost:3000/dashboard");

    const input = page.locator('input[type="file"]');
    await input.setInputFiles(tmpLog);

    await expect(page.getByText("Total requests")).toBeVisible({ timeout: 5000 });
    await expect(page.getByText("tmp_test.log")).toBeVisible();
  });

  test("new analysis button resets to upload zone", async ({ page }) => {
    await page.goto("http://localhost:3000/dashboard");
    await page.getByText("Use sample log").click();
    await expect(page.getByText("Total requests")).toBeVisible({ timeout: 5000 });

    await page.getByText("New analysis").click();
    await expect(page.getByText("Drag & drop")).toBeVisible();
  });

  test("nav logo links back to landing page", async ({ page }) => {
    await page.goto("http://localhost:3000/dashboard");
    await page.getByText("NetScan").first().click();
    await expect(page).toHaveURL("http://localhost:3000");
  });

  test("web attack payloads raise an alert", async ({ page }) => {
    await page.goto("http://localhost:3000/dashboard");
    await page.getByText("Use sample log").click();
    await page.getByRole("button", { name: /^Alerts/ }).click();
    await expect(page.getByText(/SQL injection/).first()).toBeVisible({ timeout: 5000 });
    await expect(page.getByText("45.155.205.233").first()).toBeVisible();
  });

  test("AI agents tab shows all five agents", async ({ page }) => {
    await page.goto("http://localhost:3000/dashboard");
    await page.getByText("Use sample log").click();
    await page.getByRole("button", { name: "✦ AI Agents" }).click();
    for (const id of ["recon", "threat_intel", "tactics", "responder", "lead"]) {
      await expect(page.getByTestId(`agent-${id}`)).toBeVisible();
    }
    await expect(page.getByRole("button", { name: "Run AI agents" })).toBeEnabled();
  });

  test("agent pipeline renders a streamed report", async ({ page }) => {
    // Mock the API so the test needs no Anthropic key and costs nothing
    const report = {
      generatedAt: new Date().toISOString(),
      model: "test-model",
      intel: [{ ip: "185.220.101.47", isPrivate: false, sources: ["abuseipdb"], errors: [],
        abuseipdb: { abuseConfidenceScore: 100, totalReports: 4210, numDistinctUsers: 900, lastReportedAt: null, usageType: null, isTor: true } }],
      threatIntel: { summary: "One Tor exit node is brute-forcing the login.", ips: [
        { ip: "185.220.101.47", verdict: "malicious", confidence: 97, actorProfile: "Tor exit node credential stuffing", keyEvidence: ["100% AbuseIPDB"] }] },
      tactics: { killChainStage: "Initial Access attempt", summary: "s", techniques: [
        { id: "T1110.001", name: "Password Guessing", tactic: "Credential Access", relatedIPs: ["185.220.101.47"], evidence: "12 failed logins" }] },
      responder: { actions: [{ priority: "immediate", title: "Block the Tor exit node", detail: "Drop traffic at the firewall." }],
        blockRules: [{ ip: "185.220.101.47", iptables: "iptables -A INPUT -s 185.220.101.47 -j DROP", nginx: "deny 185.220.101.47;", reason: "brute force" }],
        detectionRules: [{ name: "Login burst", description: "Many 401s", logic: "count(status=401) by ip > 10 in 5m" }] },
      lead: { riskScore: 82, riskLevel: "critical", headline: "Active brute-force attack on the login page",
        executiveSummary: "An attacker is guessing passwords.", keyFindings: ["Tor brute force"], falsePositiveNotes: [], nextSteps: ["Block the IP"] },
    };
    const events = [
      ...["recon", "threat_intel", "tactics", "responder", "lead"].flatMap((agent) => [
        { type: "agent_start", agent, message: "" },
        { type: "agent_done", agent, ms: 1200, data: {} },
      ]),
      { type: "complete", report },
    ];
    await page.route("**/api/agents", (route) =>
      route.fulfill({ status: 200, contentType: "application/x-ndjson", body: events.map((e) => JSON.stringify(e)).join("\n") + "\n" })
    );

    await page.goto("http://localhost:3000/dashboard");
    await page.getByText("Use sample log").click();
    await page.getByRole("button", { name: "✦ AI Agents" }).click();
    await page.getByRole("button", { name: "Run AI agents" }).click();

    await expect(page.getByText("Active brute-force attack on the login page")).toBeVisible({ timeout: 5000 });
    await expect(page.getByText("82", { exact: true })).toBeVisible();
    await expect(page.getByText("T1110.001")).toBeVisible();
    await expect(page.getByText("iptables -A INPUT -s 185.220.101.47 -j DROP")).toBeVisible();
    await expect(page.getByRole("button", { name: "↓ Markdown" })).toBeVisible();
  });
});
