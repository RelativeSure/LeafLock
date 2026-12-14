import fs from 'node:fs'
import { expect, test as setup } from '@playwright/test'
import { accountFile, authDir, authFile } from './helpers'

// Register one account and save its signed-in state for every other test.
setup('register and sign in', async ({ page }) => {
  const email = `e2e-${Date.now()}@example.com`
  const password = 'E2e-Test-Passw0rd!2026'

  await page.goto('/register')
  await page.fill('#register-email', email)
  await page.fill('#register-password', password)
  await page.fill('#register-confirm-password', password)
  await page.click('button[type=submit]')
  await page.waitForURL(/\/login|\/$/)

  if (page.url().includes('/login')) {
    await page.fill('#login-email', email)
    await page.fill('#login-password', password)
    await page.click('button[type=submit]')
  }
  await expect(page.getByPlaceholder('Add Title')).toBeVisible({ timeout: 10_000 })

  fs.mkdirSync(authDir, { recursive: true })
  fs.writeFileSync(accountFile, JSON.stringify({ email, password }))
  await page.context().storageState({ path: authFile })
})
