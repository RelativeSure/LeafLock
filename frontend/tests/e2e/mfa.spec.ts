import crypto from 'node:crypto'
import { expect, test, type Page } from '@playwright/test'
import { registerAndSignIn } from './helpers'

// Its own account: the shared one must not need a second factor
test.use({ storageState: { cookies: [], origins: [] } })

/** RFC 6238 code for a base32 secret, as an authenticator app computes it. */
function totp(secret: string, at = Date.now()): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const char of secret.replace(/=+$/, '')) {
    bits += alphabet.indexOf(char).toString(2).padStart(5, '0')
  }
  const key = Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)))
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / 30)))
  const hmac = crypto.createHmac('sha1', key).update(counter).digest()
  const offset = hmac[hmac.length - 1] & 0xf
  return String((hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

async function signInAgain(page: Page, email: string, password: string) {
  await page.evaluate(() => {
    localStorage.clear()
    sessionStorage.clear()
  })
  await page.goto('/login')
  await page.fill('#login-email', email)
  await page.fill('#login-password', password)
  await page.click('button[type=submit]')
}

test('turn on two-factor sign-in, sign in with a backup code, turn it off', async ({ page }) => {
  const email = `e2e-mfa-${Date.now()}@example.com`
  const password = 'E2e-Mfa-Passw0rd!2026'
  await registerAndSignIn(page, email, password)
  await page.goto('/settings?tab=security')

  await page.getByRole('button', { name: 'Turn on two-factor sign-in' }).click()
  await expect(page.getByRole('img', { name: /QR code/ })).toBeVisible()
  const secret = await page.getByLabel('Setup key').inputValue()
  const turnOn = page.getByRole('button', { name: 'Turn on', exact: true })
  const passwordField = page.getByLabel('Password', { exact: true })
  await passwordField.fill('not-the-password')
  await page.getByLabel('Code from the app').fill(totp(secret))
  await turnOn.click()

  // A wrong password is refused without signing out
  await expect(page.getByText('That password is wrong.')).toBeVisible()
  await expect(passwordField).toHaveAttribute('aria-invalid', 'true')
  await expect(page).toHaveURL(/\/settings/)

  await passwordField.fill(password)
  await page.getByLabel('Code from the app').fill(totp(secret))
  await turnOn.click()

  const list = page.getByRole('list', { name: 'Backup codes' })
  await expect(list.getByRole('listitem')).toHaveCount(10)
  const backupCode = (await list.getByRole('listitem').first().textContent())!.trim()
  await page.getByRole('button', { name: 'I saved them' }).click()
  await expect(page.getByText('10 of 10 backup codes left')).toBeVisible()

  // Sign-in now asks for a second factor; a backup code typed without dashes works
  await signInAgain(page, email, password)
  await page.getByLabel('Verification code').fill(backupCode.replace(/-/g, '').toLowerCase())
  await page.getByRole('button', { name: /verify/i }).click()
  await expect(page.getByPlaceholder('Add Title')).toBeVisible({ timeout: 10_000 })

  await page.goto('/settings?tab=security')
  await expect(page.getByText('9 of 10 backup codes left')).toBeVisible()
  await page.getByRole('button', { name: 'Turn off' }).click()
  const dialog = page.getByRole('alertdialog')
  await dialog.getByLabel('Code').fill(totp(secret))
  await dialog.getByRole('button', { name: 'Turn off' }).click()
  await expect(page.getByRole('button', { name: 'Turn on two-factor sign-in' })).toBeVisible()

  // And sign-in asks only for the password again
  await signInAgain(page, email, password)
  await expect(page.getByPlaceholder('Add Title')).toBeVisible({ timeout: 10_000 })
})
