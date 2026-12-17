import { expect, test, type Page } from '@playwright/test'

const securityTab = '/settings?tab=security'

test('Security lists account activity, including the sign-in', async ({ page }) => {
  await page.goto(securityTab)
  const list = page.getByRole('list', { name: 'Account activity' })
  await expect(list.getByText('Signed in').first()).toBeVisible()
})

test('Backup downloads the account data as JSON', async ({ page }) => {
  await page.goto('/settings?tab=backup')
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download account data' }).click()
  expect((await download).suggestedFilename()).toMatch(/^leaflock-account-data-.*\.json$/)
  await expect(
    page.locator('[data-sonner-toast]', { hasText: 'Account data downloaded' })
  ).toBeVisible()
})

test.describe('deleting the account', () => {
  // Its own account, so the shared one survives
  test.use({ storageState: { cookies: [], origins: [] } })

  async function registerAndSignIn(page: Page, email: string, password: string) {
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
  }

  test('refuses a wrong password without signing out, then deletes for good', async ({ page }) => {
    const email = `e2e-delete-${Date.now()}@example.com`
    const password = 'E2e-Delete-Passw0rd!2026'
    await registerAndSignIn(page, email, password)
    await page.goto(securityTab)

    const confirm = async (pw: string) => {
      await page.getByRole('button', { name: 'Delete account' }).click()
      const dialog = page.getByRole('alertdialog')
      await dialog.getByLabel('Password').fill(pw)
      await dialog.getByRole('button', { name: 'Delete account' }).click()
      return dialog
    }

    const dialog = await confirm('not-the-password')
    await expect(dialog.getByRole('alert')).toHaveText(
      'That password is wrong. Your account was not deleted.'
    )
    await expect(page).toHaveURL(/\/settings/)
    await dialog.getByRole('button', { name: 'Cancel' }).click()

    await confirm(password)
    await page.waitForURL(/\/login/)

    // The account is gone: signing in again fails
    await page.fill('#login-email', email)
    await page.fill('#login-password', password)
    await page.click('button[type=submit]')
    await expect(page.getByRole('alert')).toBeVisible()
    await expect(page).toHaveURL(/\/login/)
  })
})
