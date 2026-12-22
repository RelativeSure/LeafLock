import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Browser, type Page } from '@playwright/test'
import { openNote, openUnlocked, registerAndSignIn, toast, unique, writeNote } from './helpers'

// #837: sharing a note with another account. The owner's browser encrypts the
// note's key for the other person's public key.

const FRIEND_PASSWORD = 'Friend-Password-9!'

/** Signs in a second person in their own browser context. */
const signInFriend = async (browser: Browser) => {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } })
  const page = await context.newPage()
  const email = `friend-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.com`
  await registerAndSignIn(page, email, FRIEND_PASSWORD)
  return { page, email, close: () => context.close() }
}

const newNote = async (page: Page, title: string, body: string) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, body)
}

const openDialog = async (page: Page) => {
  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Share with people' }).click()
  const dialog = page.getByRole('dialog', { name: 'Share with people' })
  await expect(dialog).toBeVisible()
  return dialog
}

const closeDialog = async (page: Page) => {
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
}

const share = async (page: Page, email: string, permission: 'Can read' | 'Can edit') => {
  const dialog = await openDialog(page)
  await dialog.getByLabel('Email address').fill(email)
  if (permission === 'Can edit') {
    await dialog.getByRole('combobox', { name: 'What they can do' }).click()
    await page.getByRole('option', { name: permission }).click()
  }
  await dialog.getByRole('button', { name: 'Share', exact: true }).click()
  await expect(dialog.getByRole('listitem').filter({ hasText: email })).toBeVisible()
  return dialog
}

const openShared = async (page: Page, title: string) => {
  await page.reload()
  await page.getByRole('button', { name: 'Shared with me' }).click()
  await openNote(page, title)
}

/** What happens when someone switches back to the window. */
const comeBack = (page: Page) => page.evaluate(() => window.dispatchEvent(new Event('focus')))

const body = (page: Page) => page.locator('.ProseMirror').first()

const saveOf = (page: Page) =>
  page.waitForResponse(
    (res) => res.request().method() === 'PUT' && /\/notes\/[\w-]+$/.test(res.url())
  )

const typeAtEnd = async (page: Page, text: string) => {
  await body(page).press('End')
  await page.keyboard.type(text)
}

test('a note is shared, edited by both and taken back', async ({ page, browser }) => {
  test.setTimeout(90_000)
  const friend = await signInFriend(browser)
  const title = unique('Together')
  const [first, second, third] = [unique('first'), unique('second'), unique('third')]
  const sent: string[] = []
  for (const p of [page, friend.page]) {
    p.on('request', (req) => sent.push(`${req.url()} ${req.postData() ?? ''}`))
  }

  await newNote(page, title, first)
  await expect(friend.page.getByRole('button', { name: 'Shared with me' })).toHaveCount(0)
  const dialog = await share(page, friend.email, 'Can read')

  // The code next to the friend is the one the friend sees in the settings
  const code = /(?:[0-9a-f]{4} ){4}[0-9a-f]{4}/
  const row = dialog.getByRole('listitem').filter({ hasText: friend.email })
  await expect(row).toContainText(code)
  const shown = code.exec(await row.innerText())?.[0]
  await friend.page.goto('/settings?tab=security')
  await expect(friend.page.getByText(shown ?? 'no code')).toBeVisible()
  await friend.page.goto('/')

  // Read only
  await openShared(friend.page, title)
  await expect(body(friend.page)).toContainText(first)
  await expect(friend.page.getByText(/Shared by .* · read only/)).toBeVisible()
  await expect(friend.page.locator('[contenteditable="true"]')).toHaveCount(0)

  // Now they may edit: their window finds out when they come back to it
  await row.getByRole('combobox').click()
  await page.getByRole('option', { name: 'Can edit' }).click()
  await expect(row.getByRole('combobox')).toHaveText('Can edit')
  await closeDialog(page)
  await comeBack(friend.page)
  await expect(friend.page.locator('[contenteditable="true"]')).toHaveCount(1)
  let saved = saveOf(friend.page)
  await typeAtEnd(friend.page, ` ${second}`)
  expect((await saved).status()).toBe(200)

  await comeBack(page)
  await expect(body(page)).toContainText(second)

  // Take it back. The owner goes on writing, with the new key.
  await openDialog(page)
  await row.getByRole('button', { name: `Remove ${friend.email}` }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Remove' }).click()
  await expect(row).toHaveCount(0)
  await closeDialog(page)
  saved = saveOf(page)
  await typeAtEnd(page, ` ${third}`)
  expect((await saved).status()).toBe(200)

  await comeBack(friend.page)
  await expect(toast(friend.page, 'no longer shared with you')).toBeVisible()
  await expect(friend.page.getByText(title, { exact: true })).toHaveCount(0)

  // Everything still opens after a reload, and no request had the text in it
  await openUnlocked(page)
  await openNote(page, title)
  for (const text of [first, second, third]) {
    await expect(body(page)).toContainText(text)
    expect(sent.some((request) => request.includes(text))).toBe(false)
  }
  await friend.close()
})

test('when both edit at once, the user chooses and no text is lost', async ({ page, browser }) => {
  test.setTimeout(90_000)
  const friend = await signInFriend(browser)
  const title = unique('Conflict')
  await newNote(page, title, 'start')
  await share(page, friend.email, 'Can edit')
  await closeDialog(page)
  await openShared(friend.page, title)
  await expect(body(friend.page)).toContainText('start')

  let saved = saveOf(friend.page)
  await typeAtEnd(friend.page, ' theirs')
  expect((await saved).status()).toBe(200)

  // The owner's window hasn't looked for changes yet
  await typeAtEnd(page, ' mine')
  await expect(page.getByText('This note was changed somewhere else')).toBeVisible()
  await expect(page.getByText('Not saved', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Keep mine' }).click()
  await expect(page.getByText('This note was changed somewhere else')).toBeHidden()
  await expect(page.getByText('Saved', { exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Version history' }).click()
  const history = page.getByRole('dialog', { name: 'Version history' })
  await history.getByRole('tab', { name: 'Preview' }).click()
  await expect(history.getByText('start theirs')).toBeVisible()
  await closeDialog(page)

  // The other way round, the friend takes the owner's text
  await typeAtEnd(friend.page, ' again')
  await friend.page.getByRole('button', { name: 'Discard mine and load the other' }).click()
  await expect(body(friend.page)).toHaveText('start mine')
  saved = saveOf(friend.page)
  await typeAtEnd(friend.page, ' both')
  expect((await saved).status()).toBe(200)
  await friend.close()
})

test('someone can leave a note, and the dialog explains what it refuses', async ({
  page,
  browser,
}) => {
  test.setTimeout(90_000)
  const friend = await signInFriend(browser)
  const title = unique('Leaving')
  await newNote(page, title, 'bye')
  const dialog = await share(page, friend.email, 'Can edit')
  for (const [email, message] of [
    [friend.email, 'You already share this note with them.'],
    ['nobody@example.com', 'Nobody on this server has that email address.'],
  ]) {
    await dialog.getByLabel('Email address').fill(email)
    await dialog.getByRole('button', { name: 'Share', exact: true }).click()
    await expect(dialog.getByRole('alert')).toHaveText(message)
  }

  for (const theme of ['light', 'dark']) {
    for (const p of [page, friend.page]) {
      await p.evaluate(
        (t) => document.documentElement.classList.toggle('dark', t === 'dark'),
        theme
      )
    }
    if (theme === 'light') await openShared(friend.page, title)
    for (const p of [page, friend.page]) {
      await p.waitForTimeout(400)
      const { violations } = await new AxeBuilder({ page: p })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze()
      expect.soft(violations.map((v) => `${theme}: ${v.id} ${v.nodes[0]?.target}`)).toEqual([])
    }
  }

  // Fits a phone
  await page.setViewportSize({ width: 360, height: 740 })
  const width = await dialog.evaluate((el) => [el.scrollWidth, el.clientWidth])
  expect(width[0]).toBeLessThanOrEqual(width[1])

  await friend.page.getByRole('button', { name: 'Leave note' }).click()
  await friend.page.getByRole('alertdialog').getByRole('button', { name: 'Leave note' }).click()
  await expect(toast(friend.page, 'You left the note')).toBeVisible()
  await expect(friend.page.getByText(title, { exact: true })).toHaveCount(0)
  await closeDialog(page)
  await openDialog(page)
  await expect(dialog.getByRole('list', { name: 'People with access' })).toHaveCount(0)
  await friend.close()
})

// #1001. The stored key is made unreadable on its way to the browser, so the
// server still accepts the real one afterwards.
test('asks before it encrypts for a key it does not remember', async ({ page, browser }) => {
  test.setTimeout(120_000)
  const [friend, other] = [await signInFriend(browser), await signInFriend(browser)]
  const title = unique('Remembered')
  await newNote(page, title, 'secret')
  await share(page, friend.email, 'Can read')
  const dialog = page.getByRole('dialog', { name: 'Share with people' })
  const people = dialog.getByRole('list', { name: 'People with access' })
  const row = (email: string) => people.getByRole('listitem').filter({ hasText: email })
  const removeFromNote = async (email: string) => {
    await row(email)
      .getByRole('button', { name: `Remove ${email}` })
      .click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Remove' }).click()
  }
  const damage = (path: string) =>
    page.route(path, async (route) => {
      const response = await route.fetch()
      const text = await response.text()
      await route.fulfill({
        response,
        body: text.replace(
          /("contact_key_encrypted":")(.)/g,
          (_match, before: string, first: string) => before + (first === 'A' ? 'B' : 'A')
        ),
      })
    })
  const prompt = page.getByRole('alertdialog', { name: 'Accept a different key?' })

  // The first share needed no answer, and the key matches when it is read back
  await expect(prompt).toHaveCount(0)
  await expect(row(friend.email)).not.toContainText(/different key|doesn't know/)
  await addPerson(other.email)
  await expect(row(other.email)).toBeVisible()

  await damage('**/collaborators')
  await removeFromNote(other.email)
  await expect(prompt).toContainText(friend.email)
  await expect(prompt).not.toContainText(other.email)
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
  }
  await prompt.getByRole('button', { name: 'Cancel' }).click()
  await expect(prompt).toBeHidden()
  await expect(row(other.email)).toBeVisible()

  await removeFromNote(other.email)
  await prompt.getByRole('button', { name: 'Accept and go on' }).click()
  await expect(row(other.email)).toHaveCount(0)
  await openShared(friend.page, title)
  await expect(body(friend.page)).toContainText('secret')

  // The accepted key is remembered: with an honest answer nothing is wrong
  await page.unroute('**/collaborators')
  await closeDialog(page)
  await openDialog(page)
  await expect(row(friend.email)).toBeVisible()
  await expect(row(friend.email)).not.toContainText(/different key|doesn't know/)

  // Sharing again after the person was removed compares too
  await damage('**/share/recipient')
  await addPerson(other.email)
  await prompt.getByRole('button', { name: 'Cancel' }).click()
  await expect(prompt).toBeHidden()
  await expect(dialog.getByRole('alert')).toHaveCount(0)
  await expect(row(other.email)).toHaveCount(0)
  await addPerson(other.email)
  await prompt.getByRole('button', { name: 'Accept and go on' }).click()
  await expect(row(other.email)).toBeVisible()
  await friend.close()
  await other.close()

  async function addPerson(email: string) {
    await dialog.getByLabel('Email address').fill(email)
    await dialog.getByRole('button', { name: 'Share', exact: true }).click()
  }
})
