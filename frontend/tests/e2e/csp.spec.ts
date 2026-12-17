import { expect, test } from '@playwright/test'
import { openUnlocked, unique, writeNote } from './helpers'

// #889: scripts only from this origin, no 'unsafe-eval' or 'unsafe-inline',
// and nothing the app does may trip the policy

test('the CSP header allows no eval and no inline scripts', async ({ request }) => {
  const res = await request.get('/')
  const csp = res.headers()['content-security-policy'] ?? ''
  const scriptSrc = csp.split(';').find((d) => d.trim().startsWith('script-src')) ?? ''

  expect(scriptSrc.trim()).toBe("script-src 'self' 'wasm-unsafe-eval'")
  expect(csp).toContain("connect-src 'self'")
  expect(csp).not.toContain('adguard')
})

test('unlocking, writing a note and opening settings cause no CSP violations', async ({ page }) => {
  // Collect violations from the first byte, before the app's scripts run
  await page.addInitScript(() => {
    const store: string[] = []
    ;(window as unknown as { __csp: string[] }).__csp = store
    document.addEventListener('securitypolicyviolation', (e) => {
      store.push(`${e.effectiveDirective} blocked ${e.blockedURI || '(inline)'}`)
    })
  })
  const consoleCsp: string[] = []
  page.on('console', (m) => {
    if (m.text().includes('Content Security Policy')) consoleCsp.push(m.text())
  })

  // Unlocking derives the key with libsodium (WebAssembly); saving encrypts
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, unique('CSP'), 'encrypted under the strict policy')
  for (const tab of ['profile', 'security', 'preferences']) {
    await page.goto(`/settings?tab=${tab}`)
    await expect(page.getByRole('tab', { selected: true })).toBeVisible()
  }

  const violations = await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp)
  expect(violations).toEqual([])
  expect(consoleCsp).toEqual([])
})
