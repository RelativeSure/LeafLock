import { expect, test } from '@playwright/test'
import { openUnlocked, unique } from './helpers'

// #371: the server keeps the state before an edit as a version (at most one
// per 5 minutes); the dialog decrypts it, diffs it and restores it.
test('version history shows, compares and restores an earlier version', async ({ page }) => {
  const title = unique('Versioned')
  const first = unique('alpha')
  const second = unique('beta')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()

  const editor = page.locator('.ProseMirror').first()
  await page.getByPlaceholder('Add Title').fill(title)
  await editor.click()
  await page.keyboard.type(first)
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })

  // This save keeps the note as it was (title + first) as a version
  await editor.press('End')
  await page.keyboard.type(` ${second}`)
  await expect(editor).toContainText(second)
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })

  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Version history' }).click()
  const dialog = page.getByRole('dialog', { name: 'Version history' })
  await expect(dialog).toBeVisible()
  await expect(
    dialog.getByRole('list', { name: 'Versions, newest first' }).getByRole('button')
  ).toHaveCount(1)

  // Decrypted in the browser: the second word was added since this version
  await expect(dialog.locator('ins', { hasText: second })).toBeVisible()
  await dialog.getByRole('tab', { name: 'Preview' }).click()
  await expect(dialog.getByText(first)).toBeVisible()
  await expect(dialog.getByText(second)).toHaveCount(0)

  await dialog.getByRole('button', { name: 'Restore' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Restore' }).click()
  await expect(dialog).toBeHidden()
  await expect(editor).toContainText(first)
  await expect(editor).not.toContainText(second)

  // The replaced text is kept, so the restore can be undone
  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Version history' }).click()
  await expect(
    page.getByRole('dialog', { name: 'Version history' }).getByRole('list').getByRole('button')
  ).toHaveCount(2)
})
