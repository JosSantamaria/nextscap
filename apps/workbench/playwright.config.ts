// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { defineConfig } from "@playwright/test";

// The UI is exercised in a plain browser with the Tauri IPC layer mocked
// (see e2e/ui.spec.ts). Real IPC is covered by the Rust unit tests.
export default defineConfig({
  testDir: "e2e",
  webServer: {
    command: "npm run build && npx vite preview --port 4173 --strictPort",
    url: "http://localhost:4173",
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
  use: {
    // PW_SCREENSHOT=1 keeps an end-of-test screenshot for visual review.
    screenshot: process.env.PW_SCREENSHOT ? "on" : "off",
    baseURL: "http://localhost:4173",
    launchOptions: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE
      ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE }
      : {},
  },
});
