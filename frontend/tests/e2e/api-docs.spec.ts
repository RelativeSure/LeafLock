import { expect, test } from '@playwright/test'
import { openUnlocked } from './helpers'

// The page was blank, because the Content-Security-Policy refused its scripts
test('Swagger UI shows the API and can call it with a session token', async ({ page }) => {
  const violations: string[] = []
  page.on('console', (message) => {
    if (message.text().includes('Content Security Policy')) violations.push(message.text())
  })
  await openUnlocked(page)
  const token = await page.evaluate(
    () => JSON.parse(localStorage.getItem('leaflock-auth') ?? '{}').state?.token as string
  )

  await page.goto('/api/v1/docs')
  await expect(page.locator('.opblock').first()).toBeVisible()

  await page.getByRole('button', { name: 'Authorize' }).first().click()
  await page.getByRole('textbox').last().fill(token)
  await page.getByRole('button', { name: 'Apply credentials' }).click()
  await page.getByRole('button', { name: 'Close' }).last().click()

  const settings = page.locator('#operations-Settings-get_settings')
  await settings.locator('.opblock-summary').click()
  await settings.getByRole('button', { name: 'Try it out' }).click()
  const [response] = await Promise.all([
    page.waitForResponse((r) => r.url().endsWith('/api/v1/settings')),
    settings.getByRole('button', { name: 'Execute' }).click(),
  ])
  expect(response.status()).toBe(200)
  expect(new URL(response.url()).origin).toBe(new URL(page.url()).origin)
  expect(violations).toEqual([])
})
