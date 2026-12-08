import { defineConfig } from '@playwright/test'
export default defineConfig({
  testDir: '.', testMatch: 'auth.spec.ts', timeout: 240_000, workers: 1,
  reporter: './reporter.ts',
  use: { actionTimeout: 10_000, connectOptions: process.env.TT_PLAYWRIGHT_WS ? { wsEndpoint: process.env.TT_PLAYWRIGHT_WS, exposeNetwork: '<loopback>' } : undefined, baseURL: process.env.TT_AUTH_URL, ignoreHTTPSErrors: true, browserName: 'chromium', trace: 'off', screenshot: 'off', video: 'off' },
})
