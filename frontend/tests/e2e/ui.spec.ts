import { expect, test } from '@playwright/test'
import { account, openNote, openUnlocked, toast, unique, unlock, writeNote } from './helpers'

test('the app uses a sans-serif font and styles editor content', async ({ page }) => {
  await openUnlocked(page)
  const font = await page.evaluate(() => getComputedStyle(document.body).fontFamily)
  const first = font.split(',')[0].trim().replace(/["']/g, '')
  expect(first).not.toMatch(/times/i)
  expect(first).not.toBe('serif')

  await page.getByRole('button', { name: 'New Note' }).first().click()
  const editor = page.locator('.ProseMirror').first()
  await expect(editor.locator('p.is-editor-empty')).toBeVisible()
  await editor.click()
  await page.keyboard.type('# Heading')
  await page.keyboard.press('Enter')
  await page.keyboard.type('- item')
  const sizes = await page.evaluate(() => {
    const h = document.querySelector('.ProseMirror h1')
    const p = document.querySelector('.ProseMirror li p')
    return h && p
      ? [parseFloat(getComputedStyle(h).fontSize), parseFloat(getComputedStyle(p).fontSize)]
      : null
  })
  expect(sizes).not.toBeNull()
  expect(sizes![0]).toBeGreaterThan(sizes![1] * 1.4)
})

test('the theme can be switched from the user menu', async ({ page }) => {
  await openUnlocked(page)
  await page
    .getByRole('button', { name: new RegExp(account().email.replace(/\./g, '\\.')) })
    .click()
  await page.getByRole('menuitem', { name: 'Theme' }).click()
  await page.getByRole('menuitemradio', { name: 'Dark' }).click()
  await expect(page.locator('html')).toHaveClass(/dark/)

  await page
    .getByRole('button', { name: new RegExp(account().email.replace(/\./g, '\\.')) })
    .click()
  await page.getByRole('menuitem', { name: 'Theme' }).click()
  await page.getByRole('menuitemradio', { name: 'Light' }).click()
  await expect(page.locator('html')).not.toHaveClass(/dark/)
})

test('settings shows the real encryption state', async ({ page }) => {
  await openUnlocked(page)
  await page.goto('/settings?tab=security')
  await expect(page.getByText('Unlocked in this tab')).toBeVisible()
  await expect(page.getByText('Auto-save')).toHaveCount(0)
})

test('deleting a folder asks first', async ({ page }) => {
  const name = unique('Folder')
  await openUnlocked(page, '/manage')
  await page.getByRole('button', { name: 'New Folder' }).click()
  await page.getByLabel(/name/i).first().fill(name)
  await page
    .getByRole('button', { name: /^create/i })
    .last()
    .click()
  await expect(page.getByText(name, { exact: true }).first()).toBeVisible()

  const row = page
    .locator('div', { hasText: name })
    .filter({ has: page.getByRole('button', { name: 'More actions' }) })
    .last()
  await row.getByRole('button', { name: 'More actions' }).click()
  await page.getByRole('menuitem', { name: 'Delete' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Cancel' }).click()
  await expect(row).toBeVisible()

  await row.getByRole('button', { name: 'More actions' }).click()
  await page.getByRole('menuitem', { name: 'Delete' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click()
  await expect(toast(page, `Deleted "${name}"`)).toBeVisible()
  await expect(page.locator('main').getByText(name, { exact: true })).toHaveCount(0)
})

test('the console stays quiet and never shows user data', async ({ page }) => {
  const messages: string[] = []
  page.on('console', (m) => messages.push(`${m.type()}: ${m.text()}`))
  page.on('pageerror', (e) => messages.push(`pageerror: ${e.message}`))
  const title = unique('Quiet')

  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await page.getByPlaceholder('Add Title').fill(title)
  await page.locator('.ProseMirror').first().click()
  await page.keyboard.type('quiet body')
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })
  await page.reload()
  await openUnlocked(page)

  const all = messages.join('\n')
  expect(messages.filter((m) => /^(log|debug|info|error|pageerror):/.test(m))).toEqual([])
  expect(all).not.toContain(account().email)
  expect(all).not.toContain(title)
})

// #815: links go through a dialog (no window.prompt) and only web, mail or phone links
test('add a link through the dialog; script URLs are refused', async ({ page }) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, unique('Links'), 'see docs')
  const editor = page.locator('.ProseMirror').first()
  // Select the line with the keyboard
  await editor.locator('p').first().click()
  await page.keyboard.press('End')
  await page.keyboard.press('Shift+Home')
  await page.getByRole('button', { name: 'Link', exact: true }).click()

  const dialog = page.getByRole('dialog', { name: 'Add link' })
  await dialog.getByLabel('Address').fill('javascript:alert(1)')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog.getByRole('alert')).toBeVisible()

  await dialog.getByLabel('Address').fill('example.com')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog).toBeHidden()
  await expect(editor.locator('a[href="https://example.com"]')).toHaveCount(1)
})

// #815: a visible lock control; edits typed just before locking are kept
test('Lock notes saves pending edits, locks the tab, and unlocks again', async ({ page }) => {
  const title = unique('Locking')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, 'first line')
  await page.locator('.ProseMirror').first().click()
  await page.keyboard.press('End')
  await page.keyboard.type(' typed right before locking')

  await page.getByRole('button', { name: 'Lock notes' }).click()
  await expect(toast(page, 'Notes locked')).toBeVisible()
  await expect(page.getByText('This note is encrypted')).toBeVisible()
  await expect(page.getByRole('status').filter({ hasText: 'Notes locked' })).toBeAttached()

  await page.getByRole('button', { name: 'Unlock notes' }).click()
  await unlock(page)
  await expect(page.getByRole('button', { name: 'Lock notes' })).toBeVisible()
  await page.reload()
  await openUnlocked(page)
  await openNote(page, title)
  await expect(page.locator('.ProseMirror').first()).toContainText('typed right before locking')
})

// #914: settings were saved but never loaded, so a reload showed the defaults
test('a saved setting is still there after a reload', async ({ page }) => {
  await openUnlocked(page, '/settings?tab=preferences')
  const toggle = page.getByRole('switch', { name: 'Email Notifications' })
  const before = await toggle.getAttribute('aria-checked')
  const flipped = before === 'true' ? 'false' : 'true'

  const save = (expected: string) =>
    Promise.all([
      page.waitForResponse(
        (r) => r.url().endsWith('/settings') && r.request().method() === 'PUT' && r.ok()
      ),
      toggle.click(),
    ]).then(() => expect(toggle).toHaveAttribute('aria-checked', expected))

  await save(flipped)
  await page.reload()
  await openUnlocked(page, '/settings?tab=preferences')
  await expect(toggle).toHaveAttribute('aria-checked', flipped)

  // The suite shares one account: put it back
  await save(before ?? 'true')
})
