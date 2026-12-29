import { defineConfig, devices } from "@playwright/test";

// Two projects: the dev server (5173) and the production build served by `vite preview` (4173).
// Both send the same CSP header, so e2e catches CSP breakage in either.
export default defineConfig({
  testDir: "e2e",
  reporter: "list",
  use: { ...devices["Desktop Chrome"] },
  projects: [
    { name: "dev", use: { baseURL: "http://localhost:5173" } },
    { name: "preview", use: { baseURL: "http://localhost:4173" } },
  ],
  webServer: [
    { command: "npm run e2e:api", port: 8787, reuseExistingServer: false, timeout: 60_000 },
    { command: "npm run dev -- --port 5173 --strictPort", port: 5173, reuseExistingServer: false },
    {
      command: "npm run build && npm run preview -- --port 4173 --strictPort",
      port: 4173,
      reuseExistingServer: false,
      timeout: 180_000,
    },
  ],
});
