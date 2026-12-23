import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page, type WebSocketRoute } from '@playwright/test'
import { account, openNote, openUnlocked, toast, unique } from './helpers'
import {
  body,
  closeDialog,
  newNote,
  openDialog,
  openShared,
  saveOf,
  share,
  signInFriend,
  typeAtEnd,
} from './sharing'

// #893: two people edit a shared note together.

const question = (page: Page) => page.getByText('This note was changed somewhere else')
const paused = (page: Page) => page.getByText('Live updates paused')
const saved = (page: Page) => page.getByText('Saved', { exact: true })

/** Lets a test cut the live connection of a page and keep it from coming back. */
const controlConnection = async (page: Page) => {
  const open = new Set<WebSocketRoute>()
  let allowed = true
  await page.routeWebSocket(/\/ws\?/, (ws) => {
    if (!allowed) {
      void ws.close({ code: 1013 })
      return
    }
    ws.connectToServer()
    open.add(ws)
  })
  return {
    cut: async () => {
      allowed = false
      for (const ws of open) await ws.close({ code: 1013 })
      open.clear()
    },
    restore: () => (allowed = true),
  }
}

test('two people type in a note at the same time', async ({ page, browser }) => {
  test.setTimeout(90_000)
  const friend = await signInFriend(browser)
  const frames: string[] = []
  const urls: string[] = []
  for (const p of [page, friend.page]) {
    p.on('websocket', (ws) => {
      urls.push(ws.url())
      ws.on('framesent', ({ payload }) => frames.push(String(payload)))
      ws.on('framereceived', ({ payload }) => frames.push(String(payload)))
    })
  }
  const title = unique('Live')
  await newNote(page, title, 'middle')
  await share(page, friend.email, 'Can edit')
  await closeDialog(page)
  await openShared(friend.page, title)
  await expect(body(friend.page)).toHaveText('middle')
  await expect(friend.page.locator('[contenteditable="true"]')).toHaveCount(1)

  await body(page).press('End')
  await body(friend.page).press('Home')
  await Promise.all([
    page.keyboard.type(' owner-text', { delay: 40 }),
    friend.page.keyboard.type('friend-text ', { delay: 40 }),
  ])
  for (const p of [page, friend.page]) {
    await expect(body(p)).toHaveText('friend-text middle owner-text')
  }

  // Each sees who else is there, and their cursor
  const names = [account().email, friend.email]
  const seen = [
    [page, names[1]],
    [friend.page, names[0]],
  ] as const
  for (const [p, other] of seen) {
    await expect(p.locator('.live-caret')).toHaveAttribute('data-name', other.split('@')[0])
  }
  for (const theme of ['light', 'dark']) {
    await page.evaluate(
      (t) => document.documentElement.classList.toggle('dark', t === 'dark'),
      theme
    )
    await page.waitForTimeout(400)
    const { violations } = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze()
    expect.soft(violations.map((v) => `${theme}: ${v.id} ${v.nodes[0]?.target}`)).toEqual([])
    await page.screenshot({ path: test.info().outputPath(`people-${theme}.png`) })
  }
  for (const [p, other] of seen) {
    await p.getByRole('button', { name: `Also here: ${other}` }).click()
    await expect(p.getByRole('menuitem', { name: other })).toBeVisible()
    await p.keyboard.press('Escape')
    await expect(p.getByRole('menu')).toBeHidden()
  }
  // Outside the text, there is no cursor to show
  await expect(page.locator('.live-caret')).toHaveCount(0)
  await body(page).press('End')

  // Undo takes back only one's own text
  await page.keyboard.press('ControlOrMeta+z')
  await expect(body(friend.page)).toHaveText(/^friend-text middle(?! owner-text)/)
  await page.keyboard.press('ControlOrMeta+Shift+z')
  await expect(body(friend.page)).toHaveText('friend-text middle owner-text')

  // The title too
  await friend.page.getByPlaceholder('Add Title').fill(`${title} renamed`)
  await expect(page.getByPlaceholder('Add Title')).toHaveValue(`${title} renamed`)

  // Someone else's change to the title leaves the cursor where it was
  const ownerTitle = page.getByPlaceholder('Add Title')
  await ownerTitle.press('Home')
  await friend.page.getByPlaceholder('Add Title').press('End')
  await friend.page.keyboard.type('!')
  await expect(ownerTitle).toHaveValue(`${title} renamed!`)
  await page.keyboard.type('Our ')
  const renamed = `Our ${title} renamed!`
  for (const p of [page, friend.page]) {
    await expect(p.getByPlaceholder('Add Title')).toHaveValue(renamed)
    await expect(saved(p)).toBeVisible()
    await expect(question(p)).toBeHidden()
  }
  await openUnlocked(page)
  await openNote(page, renamed)
  await expect(body(page)).toHaveText('friend-text middle owner-text')

  expect(urls.length).toBeGreaterThan(1)
  expect(urls.every((url) => /\/ws\?ticket=[^&]+$/.test(url))).toBe(true)
  expect(frames.length).toBeGreaterThan(4)
  for (const text of ['owner-text', 'friend-text', 'middle', title, ...names]) {
    expect(frames.some((frame) => frame.includes(text))).toBe(false)
  }
  await friend.close()
})

test('a reader sees the text change, and may type once allowed', async ({ page, browser }) => {
  test.setTimeout(90_000)
  const friend = await signInFriend(browser)
  const title = unique('Reader')
  await newNote(page, title, 'one')
  const dialog = await share(page, friend.email, 'Can read')
  await openShared(friend.page, title)
  await expect(friend.page.getByText(/read only/)).toBeVisible()
  await closeDialog(page)
  await typeAtEnd(page, ' two')
  await expect(body(friend.page)).toHaveText('one two')
  await expect(friend.page.locator('[contenteditable="true"]')).toHaveCount(0)
  const friendIsHere = page.getByRole('button', { name: `Also here: ${friend.email}` })
  await expect(friendIsHere).toBeVisible()

  // No reload and no change of window: the connection says so
  await openDialog(page)
  const row = dialog.getByRole('listitem').filter({ hasText: friend.email })
  await row.getByRole('combobox').click()
  await page.getByRole('option', { name: 'Can edit' }).click()
  // Escape would close the list instead of the dialog while it is still open
  await expect(row.getByRole('combobox')).toHaveText('Can edit')
  await expect(friend.page.locator('[contenteditable="true"]')).toHaveCount(1)
  await closeDialog(page)
  await typeAtEnd(friend.page, ' three')
  await expect(body(page)).toHaveText('one two three')

  // Taken away during the session: gone at once, and the owner goes on
  await openDialog(page)
  await row.getByRole('button', { name: `Remove ${friend.email}` }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Remove' }).click()
  await expect(toast(friend.page, 'no longer shared with you')).toBeVisible()
  await expect(friend.page.getByText(title, { exact: true })).toHaveCount(0)
  await closeDialog(page)
  await expect(friendIsHere).toBeHidden()
  await typeAtEnd(page, ' four')
  await expect(saved(page)).toBeVisible()
  await openUnlocked(page)
  await openNote(page, title)
  await expect(body(page)).toHaveText('one two three four')
  await friend.close()
})

test('text typed without a connection is merged when it is back', async ({ page, browser }) => {
  test.setTimeout(90_000)
  const friend = await signInFriend(browser)
  const connection = await controlConnection(friend.page)
  const title = unique('Reconnect')
  await newNote(page, title, 'base')
  await share(page, friend.email, 'Can edit')
  await closeDialog(page)
  await openShared(friend.page, title)
  await typeAtEnd(page, ' live')
  await expect(body(friend.page)).toHaveText('base live')

  await connection.cut()
  await expect(paused(friend.page)).toBeVisible()
  await body(friend.page).press('Home')
  await friend.page.keyboard.type('offline ')
  await typeAtEnd(page, ' more')
  await expect(saved(page)).toBeVisible()
  await expect(body(page)).toHaveText('base live more')

  connection.restore()
  for (const p of [page, friend.page]) {
    await expect(body(p)).toHaveText('offline base live more', { timeout: 45_000 })
    await expect(question(p)).toBeHidden()
    await expect(paused(p)).toBeHidden()
    await expect(saved(p)).toBeVisible()
  }
  await friend.close()
})

test('a restored version reaches the other person', async ({ page, browser }) => {
  test.setTimeout(90_000)
  const friend = await signInFriend(browser)
  const title = unique('Restore')
  await newNote(page, title, 'first')
  await share(page, friend.email, 'Can edit')
  await closeDialog(page)
  await openShared(friend.page, title)
  const save = saveOf(friend.page)
  await typeAtEnd(friend.page, ' second')
  await expect(body(page)).toHaveText('first second')
  expect((await save).status()).toBe(200)

  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Version history' }).click()
  const history = page.getByRole('dialog', { name: 'Version history' })
  await history.getByRole('tab', { name: 'Preview' }).click()
  await history.getByRole('button', { name: 'Restore' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Restore' }).click()
  for (const p of [page, friend.page]) await expect(body(p)).toHaveText('first')
  await closeDialog(page)

  await typeAtEnd(friend.page, ' third')
  await expect(body(page)).toContainText('third')
  await expect(question(friend.page)).toBeHidden()
  await friend.close()
})
