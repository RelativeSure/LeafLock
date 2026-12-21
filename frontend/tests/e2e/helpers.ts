import fs from 'node:fs'
import path from 'node:path'
import { expect, type Page } from '@playwright/test'

// Playwright runs from frontend/ (where playwright.config.ts lives)
export const authDir = path.resolve('tests/e2e/.auth')
export const authFile = path.join(authDir, 'user.json')
export const accountFile = path.join(authDir, 'account.json')

export interface Account {
  email: string
  password: string
}

/** The account created by global.setup.ts. */
export function account(): Account {
  return JSON.parse(fs.readFileSync(accountFile, 'utf8')) as Account
}

export const unique = (label: string) => `${label} ${Date.now()}-${Math.floor(Math.random() * 1e4)}`

export const unlockPrompt = (page: Page) => page.getByLabel('Encryption Password')

/**
 * Open the app signed in. The saved session has no encryption key (it lives in
 * sessionStorage, which storageState doesn't keep), so unlock through the prompt.
 */
export async function openUnlocked(page: Page, url = '/') {
  await page.goto(url)
  const prompt = unlockPrompt(page)
  // A locked session may open straight into the unlock prompt
  await expect(
    page.getByRole('button', { name: 'New Note' }).first().or(prompt).first()
  ).toBeVisible({
    timeout: 10_000,
  })
  if (!(await hasKey(page))) {
    await unlockAfterLoad(page)
    // Unlocking through New Note opens the editor; go back to the page asked for.
    // The key stays in sessionStorage, so this load starts unlocked.
    if (url !== '/') await page.goto(url)
  }
  await expect.poll(() => hasKey(page)).toBe(true)
}

/** Unlock a freshly loaded, locked page, whether or not the prompt opened by itself. */
export async function unlockAfterLoad(page: Page) {
  // The prompt can open a moment after the sidebar renders, so give it time
  // before bringing it up with New Note (the overlay would block that click).
  const opened = await unlockPrompt(page)
    .waitFor({ state: 'visible', timeout: 3_000 })
    .then(
      () => true,
      () => false
    )
  if (!opened) await page.getByRole('button', { name: 'New Note' }).first().click()
  await unlock(page)
}

export async function unlock(page: Page) {
  await unlockPrompt(page).fill(account().password)
  await page.getByRole('button', { name: /^unlock/i }).click()
  await expect(unlockPrompt(page)).toBeHidden({ timeout: 15_000 })
}

export const hasKey = (page: Page) =>
  page.evaluate(() => sessionStorage.getItem('encryptionKey') !== null)

/** Drop the key from this tab, as closing it would. */
export const lock = (page: Page) =>
  page.evaluate(() => {
    sessionStorage.removeItem('encryptionKey')
    window.dispatchEvent(new Event('encryption-key-updated'))
  })

/** Write a note in the editor and wait for autosave. */
export async function writeNote(page: Page, title: string, body: string) {
  await page.getByPlaceholder('Add Title').fill(title)
  await page.locator('.ProseMirror').first().click()
  await page.keyboard.type(body)
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })
}

export const toast = (page: Page, text: string | RegExp) =>
  page.locator('[data-sonner-toast]', { hasText: text })

const authHeader = async (page: Page) => {
  const token = await page.evaluate(() => {
    const raw = localStorage.getItem('leaflock-auth')
    return raw ? (JSON.parse(raw).state?.token as string | undefined) : undefined
  })
  return { authorization: `Bearer ${token}` }
}

/** Call the API as the signed-in user (token from the persisted auth store). */
export async function api<T>(page: Page, path: string): Promise<T> {
  const res = await page.request.get(`/api/v1${path}`, { headers: await authHeader(page) })
  expect(res.ok(), `GET ${path} -> ${res.status()}`).toBe(true)
  return (await res.json()) as T
}

/** POST JSON to the API as the signed-in user. */
export async function apiPost<T>(page: Page, path: string, data: unknown): Promise<T> {
  const res = await page.request.post(`/api/v1${path}`, { headers: await authHeader(page), data })
  expect(res.ok(), `POST ${path} -> ${res.status()}`).toBe(true)
  return (await res.json()) as T
}

export const noteCount = async (page: Page) =>
  (await api<{ notes: unknown[] }>(page, '/notes')).notes.length

/** Open a note from the sidebar list by its title. */
export async function openNote(page: Page, title: string) {
  await page.getByText(title, { exact: true }).first().click()
  await expect(page.getByPlaceholder('Add Title')).toHaveValue(title)
}

/** Registers a new account and signs it in, for tests that need their own. */
export async function registerAndSignIn(page: Page, email: string, password: string) {
  await page.goto('/register')
  await page.fill('#register-email', email)
  await page.fill('#register-password', password)
  await page.fill('#register-confirm-password', password)
  await page.click('button[type=submit]')
  await page.waitForURL(/\/login|\/$/)
  if (page.url().includes('/login')) {
    await page.fill('#login-email', email)
    await page.fill('#login-password', password)
    await page.click('button[type=submit]')
  }
  await expect(page.getByPlaceholder('Add Title')).toBeVisible({ timeout: 10_000 })
}
