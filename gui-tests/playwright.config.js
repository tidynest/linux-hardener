// @ts-check
const { defineConfig } = require('@playwright/test');
const { outputDir, jsonReport } = require('./output-dir');

const baseURL = process.env.GUI_BASE_URL || 'http://localhost:8787';

// GUI_DESIGN=strip-board runs the suite in that design. Every design shares the
// markup, so every test has to pass in every one of them. Unset, the app opens
// in its default design.
const storageState = process.env.GUI_DESIGN && {
  cookies: [],
  origins: [
    { origin: baseURL, localStorage: [{ name: 'design', value: process.env.GUI_DESIGN }] },
  ],
};

module.exports = defineConfig({
  testDir: './tests',
  timeout: 30000,
  retries: 0,
  workers: 1, // Sequential - shared HTTP server

  use: {
    baseURL,
    storageState: storageState || undefined,
    headless: true,
    screenshot: 'only-on-failure',
    trace: 'off',
    // Generous timeouts for WASM loading inside containers
    navigationTimeout: 30000,
    actionTimeout: 10000,
    // Use system Chromium instead of Playwright-bundled browser
    launchOptions: {
      executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined,
      args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage'],
    },
  },

  reporter: [
    ['list'],
    ['json', { outputFile: jsonReport }],
  ],

  outputDir,
});
