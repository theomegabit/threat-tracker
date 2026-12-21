import { defineConfig } from '@playwright/test'
export default defineConfig({
  testDir: '.', testMatch: process.env.TT_UI_SPEC || 'ui.spec.ts', timeout: 600_000, workers: 1,
  reporter: './reporter.ts',
  use: { actionTimeout: 10_000, connectOptions: process.env.TT_PLAYWRIGHT_WS ? { wsEndpoint: process.env.TT_PLAYWRIGHT_WS, exposeNetwork: '<loopback>' } : undefined, baseURL: process.env.TT_UI_URL, ignoreHTTPSErrors: true, browserName: 'chromium', trace: 'off', screenshot: 'off', video: 'off' },
})
