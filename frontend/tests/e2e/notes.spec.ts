import { expect, test } from '@playwright/test'
import { openNote, openUnlocked, unique } from './helpers'

// Editor behaviour from #807-#809 and the save indicator.
test('a draft is stored only once it has content, then round-trips with formatting', async ({
  page,
}) => {
  const title = unique('Formatted')
  const mark = unique('body')
  await openUnlocked(page)
  const creates: string[] = []
  page.on('request', (r) => {
    if (r.method() === 'POST' && /\/api\/v1\/notes$/.test(r.url())) creates.push(r.url())
  })
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await expect(page.getByPlaceholder('Add Title')).toHaveValue('')
  // An empty draft stores nothing
  await page.waitForTimeout(1_500)
  expect(creates).toHaveLength(0)

  await page.getByPlaceholder('Add Title').fill(title)
  const editor = page.locator('.ProseMirror').first()
  await editor.click()
  await page.keyboard.type(`${mark} `)
  await page.keyboard.press('ControlOrMeta+b')
  await page.keyboard.type('boldword')
  await page.keyboard.press('ControlOrMeta+b')
  await page.keyboard.press('Enter')
  await page.keyboard.type('- bullet one')
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })
  // Typing saves the draft once, then updates that note
  expect(creates).toHaveLength(1)

  await page.reload()
  await openUnlocked(page)
  await openNote(page, title)
  await expect(editor).toContainText(mark)
  await expect(editor.locator('strong', { hasText: 'boldword' })).toBeVisible()
  await expect(editor.locator('li', { hasText: 'bullet one' })).toBeVisible()
})

test('a title typed right after New Note is kept', async ({ page }) => {
  const title = unique('Quick')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await page.getByPlaceholder('Add Title').fill(title)
  await page.locator('.ProseMirror').first().click()
  await page.keyboard.type('quick body')
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })
  await expect(page.getByPlaceholder('Add Title')).toHaveValue(title)
})

test('renaming and duplicating persist', async ({ page }) => {
  const title = unique('Rename me')
  const renamed = unique('Renamed')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await page.getByPlaceholder('Add Title').fill(title)
  await page.locator('.ProseMirror').first().click()
  await page.keyboard.type('text')
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })

  await page.getByPlaceholder('Add Title').fill(renamed)
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })
  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Duplicate' }).click()
  await expect(page.getByPlaceholder('Add Title')).toHaveValue(`${renamed} (copy)`)

  await page.reload()
  await openUnlocked(page)
  await expect(page.getByText(renamed, { exact: true }).first()).toBeVisible()
  await expect(page.getByText(`${renamed} (copy)`, { exact: true }).first()).toBeVisible()
})
