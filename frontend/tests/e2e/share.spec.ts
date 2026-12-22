import { expect, test, type Page } from '@playwright/test'
import { openUnlocked, unique, writeNote } from './helpers'

// #837: a read-only link. The key is in the part after #, which never reaches
// the server; revoking a link gives the note a new key.

const newNote = async (page: Page, title: string, body: string) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, body)
}

const openDialog = async (page: Page) => {
  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Share by link' }).click()
  const dialog = page.getByRole('dialog', { name: 'Share by link' })
  await expect(dialog).toBeVisible()
  return dialog
}

const createLink = async (page: Page, fill: { password?: string; uses?: string } = {}) => {
  const dialog = page.getByRole('dialog', { name: 'Share by link' })
  const box = dialog.getByLabel('Link', { exact: true })
  const before = (await box.count()) ? await box.inputValue() : ''
  if (fill.password) await dialog.getByLabel('Password (optional)').fill(fill.password)
  if (fill.uses) await dialog.getByLabel('Times it can be opened').fill(fill.uses)
  await dialog.getByRole('button', { name: 'Create link' }).click()
  await expect(box).toHaveValue(/\/share\/[\w-]{43}#[\w-]{43}$/)
  await expect(box).not.toHaveValue(before)
  return box.inputValue()
}

test('a link opens the note without an account until it is revoked', async ({ page, browser }) => {
  const title = unique('Shared')
  const first = unique('first')
  const second = unique('second')
  const sent: string[] = []
  page.on('request', (req) => sent.push(`${req.url()} ${req.postData() ?? ''}`))
  await newNote(page, title, first)

  const dialog = await openDialog(page)
  const revoked = await createLink(page)
  const kept = await createLink(page)
  const links = dialog.getByRole('list', { name: 'Links to this note' }).getByRole('listitem')
  await expect(links).toHaveCount(2)

  // A browser without a session
  const visitor = await browser.newContext({ storageState: { cookies: [], origins: [] } })
  const guest = await visitor.newPage()
  guest.on('request', (req) => sent.push(`${req.url()} ${req.postData() ?? ''}`))
  for (const url of [revoked, kept]) {
    await guest.goto(url)
    await expect(guest.getByRole('heading', { name: title })).toBeVisible()
    await expect(guest.getByText(first)).toBeVisible()
    await expect(guest.locator('[contenteditable="true"]')).toHaveCount(0)
  }

  // Newest first, so the second row is the first link
  await links.nth(1).getByRole('button', { name: 'Copy link' }).click()
  await expect(dialog.getByLabel('Link', { exact: true })).toHaveValue(revoked)
  await links.nth(1).getByRole('button', { name: 'Revoke link' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Revoke link' }).click()
  await expect(links).toHaveCount(1)
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()

  await guest.goto(revoked)
  await expect(guest.getByText('This share link has been revoked.')).toBeVisible()

  // The open editor goes on saving, now with the new key, and the other link sees it
  const editor = page.locator('.ProseMirror').first()
  const saved = page.waitForResponse(
    (res) => res.request().method() === 'PUT' && /\/notes\/[\w-]+$/.test(res.url())
  )
  await editor.press('End')
  await page.keyboard.type(` ${second}`)
  expect((await saved).status()).toBe(200)
  await guest.goto(kept)
  await expect(guest.getByText(second)).toBeVisible()

  // Versions from before the new key can still be read and restored
  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Version history' }).click()
  const history = page.getByRole('dialog', { name: 'Version history' })
  await history.getByRole('tab', { name: 'Preview' }).click()
  await expect(history.getByText(first)).toBeVisible()
  await history.getByRole('button', { name: 'Restore' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Restore' }).click()
  await expect(history).toBeHidden()
  await expect(editor).not.toContainText(second)

  // Neither secret was in any request
  for (const url of [revoked, kept]) {
    const secret = url.split('#')[1]
    expect(sent.some((request) => request.includes(secret))).toBe(false)
  }
  await visitor.close()
})

test('a link can ask for a password and stop after a number of openings', async ({
  page,
  browser,
}) => {
  const title = unique('Protected')
  await newNote(page, title, 'behind a password')
  await openDialog(page)
  const url = await createLink(page, { password: 'blåbær', uses: '1' })

  const visitor = await browser.newContext({ storageState: { cookies: [], origins: [] } })
  const guest = await visitor.newPage()
  await guest.goto(url)
  await guest.getByLabel('Password').fill('wrong')
  await guest.getByRole('button', { name: 'Open note' }).click()
  await expect(guest.getByText('Incorrect password')).toBeVisible()
  await guest.getByLabel('Password').fill('blåbær')
  await guest.getByRole('button', { name: 'Open note' }).click()
  await expect(guest.getByRole('heading', { name: title })).toBeVisible()

  await guest.reload()
  await expect(guest.getByText('This share link has reached its usage limit.')).toBeVisible()

  // Without the part after # there is no key
  await guest.goto(url.split('#')[0])
  await expect(guest.getByText(/this link is incomplete/i)).toBeVisible()
  await visitor.close()
})
