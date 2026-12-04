import { defineConfig, devices } from "@playwright/test";

// CI runs this against a production build. Locally it needs a Chromium of the Playwright
// version in package.json: `pnpm exec playwright install chromium`.
export default defineConfig({
  testDir: "e2e",
  outputDir: "test-results",
  reporter: [["list"], ["html", { open: "never", outputFolder: "playwright-report" }]],
  forbidOnly: !!process.env["CI"],
  use: { baseURL: "http://localhost:3000", colorScheme: "light" },
  projects: [
    {
      name: "desktop",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 } },
    },
    { name: "phone", use: { ...devices["Pixel 7"], viewport: { width: 390, height: 844 } } },
  ],
  webServer: {
    command: "pnpm start",
    url: "http://localhost:3000/de",
    reuseExistingServer: !process.env["CI"],
    timeout: 120_000,
  },
});
