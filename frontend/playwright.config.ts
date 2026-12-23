import { defineConfig, devices } from '@playwright/test'

// End-to-end tests run against a running stack (`docker compose up --build`).
// Set PLAYWRIGHT_BASE_URL to point elsewhere; see tests/e2e/README in AGENTS.md.
const baseURL = process.env.PLAYWRIGHT_BASE_URL || 'http://localhost:3000'
const authFile = 'tests/e2e/.auth/user.json'

export default defineConfig({
  testDir: './tests/e2e',
  // One account is shared by every test, and the backend rate-limits sign-ups,
  // so tests run one at a time and use unique note titles.
  workers: 1,
  fullyParallel: false,
  retries: process.env.CI ? 1 : 0,
  // Hard limits so a hung run fails fast instead of stalling
  globalTimeout: 10 * 60_000,
  timeout: 30_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL,
    actionTimeout: 10_000,
    navigationTimeout: 10_000,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    { name: 'setup', testMatch: /global\.setup\.ts/ },
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'], storageState: authFile },
      dependencies: ['setup'],
    },
  ],
})
