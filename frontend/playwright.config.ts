import { defineConfig } from "@playwright/test";
import fs from "node:fs";

const hasEdge =
  process.platform === "win32" &&
  fs.existsSync("C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe");

export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  retries: 0,
  use: {
    baseURL: "http://127.0.0.1:4173",
    viewport: { width: 1440, height: 900 },
    headless: true,
    ...(hasEdge ? { channel: "msedge" as const } : {}),
  },
  webServer: [
    {
      command: "npx vite preview --outDir dist-demo --host 127.0.0.1 --port 4173 --strictPort",
      url: "http://127.0.0.1:4173",
      reuseExistingServer: true,
      timeout: 20_000,
    },
  ],
});
