import { expect, test } from '@playwright/test'
import { account } from './helpers'

test.describe('signed out', () => {
  test.use({ storageState: { cookies: [], origins: [] } })

  test('protected pages send you to the login page', async ({ page }) => {
    await page.goto('/settings')
    await expect(page).toHaveURL(/\/login/)
  })

  test('a wrong password is rejected without signing in', async ({ page }) => {
    await page.goto('/login')
    await page.fill('#login-email', account().email)
    await page.fill('#login-password', 'not-the-password-1A!')
    await page.click('button[type=submit]')
    await expect(
      page
        .getByRole('alert')
        .or(page.getByText(/invalid|incorrect/i))
        .first()
    ).toBeVisible()
    await expect(page).toHaveURL(/\/login/)
  })
})

test('the saved session opens the app', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByText(account().email)).toBeVisible({ timeout: 10_000 })
  await expect(page).not.toHaveURL(/\/login/)
})
