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
    await expect(page.getByText("NetScan")).toBeVisible();
    await expect(page.getByText("Analyze network logs.")).toBeVisible();
    await expect(page.getByText("Anomaly detection")).toBeVisible();
    await expect(page.getByText("IP geolocation")).toBeVisible();
    await expect(page.getByText("Traffic visualization")).toBeVisible();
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
    await expect(page.getByText("Flagged IPs")).toBeVisible();
    await expect(page.getByText("Error rate")).toBeVisible();
    await expect(page.getByText("Unique IPs")).toBeVisible();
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
});
