import { expect, type Browser, type Page } from '@playwright/test'
import { openNote, openUnlocked, registerAndSignIn, writeNote } from './helpers'

/** Helpers for tests in which a second account opens a shared note. */

const FRIEND_PASSWORD = 'Friend-Password-9!'

/** Signs in a second person in their own browser context. */
export const signInFriend = async (browser: Browser) => {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } })
  const page = await context.newPage()
  const email = `friend-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.com`
  await registerAndSignIn(page, email, FRIEND_PASSWORD)
  return { page, email, close: () => context.close() }
}

export const newNote = async (page: Page, title: string, body: string) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, body)
}

export const openDialog = async (page: Page) => {
  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Share with people' }).click()
  const dialog = page.getByRole('dialog', { name: 'Share with people' })
  await expect(dialog).toBeVisible()
  return dialog
}

export const closeDialog = async (page: Page) => {
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
}

/** The first share with someone asks to compare their code. */
export const confirmNewPerson = async (page: Page, email: string) => {
  const prompt = page.getByRole('alertdialog', { name: 'Share with a new person?' })
  await expect(prompt).toContainText(email)
  await expect(prompt).toContainText(/(?:[0-9a-f]{4} ){4}[0-9a-f]{4}/)
  await prompt.getByRole('button', { name: 'Share', exact: true }).click()
  await expect(prompt).toBeHidden()
}

export const share = async (page: Page, email: string, permission: 'Can read' | 'Can edit') => {
  const dialog = await openDialog(page)
  await dialog.getByLabel('Email address').fill(email)
  if (permission === 'Can edit') {
    await dialog.getByRole('combobox', { name: 'What they can do' }).click()
    await page.getByRole('option', { name: permission }).click()
  }
  await dialog.getByRole('button', { name: 'Share', exact: true }).click()
  await confirmNewPerson(page, email)
  await expect(dialog.getByRole('listitem').filter({ hasText: email })).toBeVisible()
  return dialog
}

export const openShared = async (page: Page, title: string) => {
  await page.reload()
  await page.getByRole('button', { name: 'Shared with me' }).click()
  await openNote(page, title)
}

/** What happens when someone switches back to the window. */
export const comeBack = (page: Page) =>
  page.evaluate(() => window.dispatchEvent(new Event('focus')))

export const body = (page: Page) => page.locator('.ProseMirror').first()

export const saveOf = (page: Page) =>
  page.waitForResponse(
    (res) => res.request().method() === 'PUT' && /\/notes\/[\w-]+$/.test(res.url())
  )

export const typeAtEnd = async (page: Page, text: string) => {
  await body(page).press('End')
  await page.keyboard.type(text)
}
