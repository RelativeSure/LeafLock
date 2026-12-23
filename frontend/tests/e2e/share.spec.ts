import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'
import { api, openNote, openUnlocked, toast, unique, writeNote } from './helpers'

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

const checkAccessibility = async (page: Page) => {
  for (const theme of ['dark', 'light']) {
    await page.evaluate(
      (t) => document.documentElement.classList.toggle('dark', t === 'dark'),
      theme
    )
    await page.waitForTimeout(400)
    const { violations } = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze()
    expect.soft(violations.map((v) => `${theme}: ${v.id} ${v.nodes[0]?.target}`)).toEqual([])
  }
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

// #1005. The list of links is changed on its way to the browser, so the server
// itself still has the real one.
test('asks before a link it cannot confirm gets a new key', async ({ page, browser }) => {
  test.setTimeout(120_000)
  type Link = Record<string, unknown> & { id: string }
  const listPath = /\/notes\/[\w-]+\/share-links$/
  const nextList = async (action: () => Promise<unknown>): Promise<Link[]> => {
    const listed = page.waitForResponse(
      (res) => res.request().method() === 'GET' && listPath.test(res.url())
    )
    await action()
    return (await (await listed).json()).share_links
  }
  const answerWith = (change: (links: Link[]) => Link[]) =>
    page.route(listPath, async (route) => {
      if (route.request().method() !== 'GET') return route.continue()
      const response = await route.fetch()
      const json = await response.json()
      return route.fulfill({ response, json: { share_links: change(json.share_links) } })
    })
  const dialog = page.getByRole('dialog', { name: 'Share by link' })
  const links = dialog.getByRole('list', { name: 'Links to this note' }).getByRole('listitem')
  const prompt = page.getByRole('alertdialog', { name: 'Keep these links?' })
  const revoke = async (n: number) => {
    await links.nth(n).getByRole('button', { name: 'Revoke link' }).click()
    const sure = page.getByRole('alertdialog', { name: 'Revoke this link?' })
    await sure.getByRole('button', { name: 'Revoke link' }).click()
  }
  const start = (url: string) => url.split('#')[0].slice(0, -35)
  const noRecord = dialog.getByText('LeafLock has no record that you made this link')

  // A link to another note
  await newNote(page, unique('Elsewhere'), 'other')
  await openDialog(page)
  let elsewhere = ''
  const [foreign] = await nextList(async () => (elsewhere = await createLink(page)))
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()

  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, unique('Links'), 'secret')
  await openDialog(page)
  let old = ''
  const [revoked] = await nextList(async () => (old = await createLink(page)))
  await nextList(() => revoke(0))
  await expect(links).toHaveCount(0)
  const kept = await createLink(page)
  await createLink(page)
  await expect(links).toHaveCount(2)
  await expect(noRecord).toHaveCount(0)

  // The server lists the revoked link and the other note's link as active
  await answerWith((all) => [...all.filter((l) => l.id !== revoked.id), revoked, foreign])
  await revoke(0)
  const suspects = prompt.getByRole('list', { name: 'Links to confirm' })
  await expect(suspects.getByRole('listitem')).toHaveCount(2)
  await expect(suspects).toContainText(start(old))
  await expect(suspects).toContainText(start(elsewhere))
  await expect(suspects).not.toContainText(start(kept))
  await checkAccessibility(page)
  await prompt.getByRole('button', { name: 'Cancel' }).click()
  await expect(prompt).toBeHidden()

  // The dialog marks them too
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await openDialog(page)
  await expect(links).toHaveCount(4)
  await expect(noRecord).toHaveCount(2)
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await page.unroute(listPath)

  // Links from before there were proofs: the user keeps one, and gets a proof
  await answerWith((all) => all.map((link) => ({ ...link, access_proof: null })))
  await openDialog(page)
  await expect(links).toHaveCount(2)
  await revoke(0)
  await expect(suspects.getByRole('listitem')).toHaveCount(1)
  await expect(suspects).toContainText(start(kept))
  await page.unroute(listPath)
  await prompt.getByRole('button', { name: 'Keep links and go on' }).click()
  await expect(links).toHaveCount(1)
  await expect(noRecord).toHaveCount(0)

  const visitor = await browser.newContext({ storageState: { cookies: [], origins: [] } })
  const guest = await visitor.newPage()
  await guest.goto(kept)
  await expect(guest.getByText('secret')).toBeVisible()
  await visitor.close()
})

// #1005. After a link is revoked, the server answers with the note as it was
// before: the old key, which someone with the link still has.
test('asks before an old key of a note is used again', async ({ page }) => {
  test.setTimeout(90_000)
  type StoredNote = Record<string, unknown> & { id: string }
  const title = unique('Rolled back')
  await newNote(page, title, 'before')
  const dialog = await openDialog(page)
  const listed = page.waitForResponse((res) => /\/share-links$/.test(res.url()))
  await createLink(page)
  const id = /notes\/([\w-]+)\/share-links/.exec((await listed).url())?.[1] ?? ''
  const before = await api<StoredNote>(page, `/notes/${id}`)
  expect(before.key_epoch).toBe(1)
  await dialog.getByRole('button', { name: 'Revoke link' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Revoke link' }).click()
  await expect(toast(page, 'Link revoked')).toBeVisible()
  expect((await api<StoredNote>(page, `/notes/${id}`)).key_epoch).toBe(2)

  const notesPath = /\/api\/v1\/notes(\/[\w-]+)?$/
  await page.route(notesPath, async (route) => {
    if (route.request().method() !== 'GET') return route.continue()
    const response = await route.fetch()
    const json = await response.json()
    const old = (note: StoredNote) => (note.id === id ? { ...note, ...before } : note)
    return route.fulfill({
      response,
      json: json.notes ? { ...json, notes: json.notes.map(old) } : old(json),
    })
  })
  const saves: number[] = []
  page.on('request', (req) => {
    if (req.method() === 'PUT' && req.url().endsWith(id)) saves.push(req.postDataJSON().key_epoch)
  })
  await openUnlocked(page)
  await openNote(page, title)

  const editor = page.locator('.ProseMirror').first()
  const prompt = page.getByRole('alertdialog', { name: 'Use an older key for this note?' })
  await editor.press('End')
  await page.keyboard.type(' private')
  await expect(prompt).toContainText(title)
  await checkAccessibility(page)
  await prompt.getByRole('button', { name: 'Cancel' }).click()
  await expect(toast(page, 'Not saved: the server returned an older key')).toBeVisible()
  expect(saves).toEqual([])

  // The user can accept it, as after a restore from a backup. This server still
  // has the new key, so the save ends up with that one.
  await page.unroute(notesPath)
  await editor.press('End')
  await page.keyboard.type(' text')
  await prompt.getByRole('button', { name: 'Use older key' }).click()
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })
  expect(saves).toEqual([1, 2])
  await expect(prompt).toBeHidden()
})
