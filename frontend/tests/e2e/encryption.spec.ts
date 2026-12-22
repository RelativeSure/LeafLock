import { expect, test } from '@playwright/test'
import {
  api,
  apiPost,
  hasKey,
  lock,
  noteCount,
  openNote,
  openUnlocked,
  unique,
  unlock,
  unlockAfterLoad,
  unlockPrompt,
  writeNote,
} from './helpers'

test('note text never leaves the browser in plaintext', async ({ page }) => {
  const title = unique('Secret title')
  const body = unique('secret body')
  const leaks: string[] = []
  page.on('request', (r) => {
    const data = r.postData() ?? ''
    if (r.url().includes('/api/') && (data.includes(title) || data.includes(body))) {
      leaks.push(`${r.method()} ${r.url()}`)
    }
  })

  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await page.getByPlaceholder('Add Title').fill(title)
  await page.locator('.ProseMirror').first().click()
  await page.keyboard.type(body)
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })

  expect(leaks).toEqual([])
})

test('the key lives in sessionStorage only and survives a reload', async ({ page }) => {
  await openUnlocked(page)
  const stored = () =>
    page.evaluate(() => ({
      session: sessionStorage.getItem('encryptionKey') !== null,
      local: localStorage.getItem('encryptionKey') !== null,
    }))
  expect(await stored()).toEqual({ session: true, local: false })

  await page.reload()
  await expect(page.getByRole('button', { name: 'New Note' }).first()).toBeVisible({
    timeout: 10_000,
  })
  expect(await stored()).toEqual({ session: true, local: false })
  await expect(unlockPrompt(page)).toBeHidden()
})

test('a new tab starts locked and unlocks with the password', async ({ page, context }) => {
  await openUnlocked(page)
  const tab = await context.newPage()
  await tab.goto('/')
  await expect(
    unlockPrompt(tab)
      .or(tab.getByRole('button', { name: 'New Note' }).first())
      .first()
  ).toBeVisible({ timeout: 10_000 })
  expect(await hasKey(tab)).toBe(false)
  await unlockAfterLoad(tab)
  expect(await hasKey(tab)).toBe(true)
})

// #837: the password opens the account key, which opens each note's key
test('a wrong password is refused, the right one opens the notes', async ({ page, context }) => {
  const title = unique('Own key')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, 'body')

  const tab = await context.newPage()
  await tab.goto('/')
  await tab.getByRole('button', { name: 'New Note' }).or(unlockPrompt(tab)).first().waitFor()
  if (!(await unlockPrompt(tab).isVisible())) {
    await tab.getByRole('button', { name: 'New Note' }).first().click()
  }
  await unlockPrompt(tab).fill('Not-The-Passw0rd!2026')
  await tab.getByRole('button', { name: /^unlock/i }).click()
  await expect(tab.getByText('Incorrect password').first()).toBeVisible({ timeout: 15_000 })
  expect(await hasKey(tab)).toBe(false)

  await unlock(tab)
  await openNote(tab, title)
  await expect(tab.locator('.ProseMirror').first()).toContainText('body')
})

test('every note is stored with a key of its own', async ({ page }) => {
  await openUnlocked(page)
  for (const label of ['Key A', 'Key B']) {
    await page.getByRole('button', { name: 'New Note' }).first().click()
    await writeNote(page, unique(label), 'body')
  }
  const { notes } = await api<{ notes: { key_encrypted: string | null }[] }>(page, '/notes')
  const keys = notes.map((n) => n.key_encrypted).filter((k) => k !== null)
  expect(keys.length).toBeGreaterThanOrEqual(2)
  expect(new Set(keys).size).toBe(keys.length)
})

test('creating a note while locked asks to unlock; cancel sends nothing', async ({ page }) => {
  await openUnlocked(page)
  await lock(page)
  // The open editor asks first; dismiss it
  if (
    await unlockPrompt(page)
      .isVisible()
      .catch(() => false)
  )
    await page.keyboard.press('Escape')

  const before = await noteCount(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await expect(unlockPrompt(page)).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(unlockPrompt(page)).toBeHidden()
  await expect.poll(() => noteCount(page), { timeout: 3_000 }).toBe(before)

  await page.getByRole('button', { name: 'New Note' }).first().click()
  await unlock(page)
  expect(await hasKey(page)).toBe(true)
})

// #887: a note whose "ciphertext" is only base64 of plain text (what a hostile
// server or a database edit could plant) must show as undecryptable, never as text
test('injected plaintext is shown as undecryptable, not as the note', async ({ page }) => {
  const injected = unique('Injected title the server made up')
  await openUnlocked(page)
  // A real note's key, so that only the ciphertext is wrong
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, unique('Key donor'), 'body')
  const { notes } = await api<{ notes: { key_encrypted: string | null }[] }>(page, '/notes')
  const key = notes.find((n) => n.key_encrypted)?.key_encrypted
  const b64 = (text: string) => Buffer.from(text, 'utf8').toString('base64')
  await apiPost(page, '/notes', {
    title_encrypted: b64(injected),
    content_encrypted: b64('<p>injected body that must never render</p>'),
    key_encrypted: key,
  })

  await page.reload()
  await openUnlocked(page)
  await expect(page.getByText("Can't decrypt").first()).toBeVisible()
  await expect(page.getByText(injected)).toHaveCount(0)
  await expect(page.getByText('injected body that must never render')).toHaveCount(0)
})
