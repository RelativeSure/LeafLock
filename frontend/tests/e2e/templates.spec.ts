import { expect, test } from '@playwright/test'
import { openUnlocked } from './helpers'

// POST /templates/:id/use returns the content with variables filled in; the
// browser encrypts it into a new note (#944).
test('using a starter template opens a new note with its filled-in content', async ({ page }) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'More actions' }).click()
  await page.getByRole('menuitem', { name: 'Templates' }).click()

  const dialog = page.getByRole('dialog', { name: 'Templates' })
  // Opens on Starter even though the templates load after the dialog renders
  await expect(dialog.getByRole('tab', { name: /Starter/ })).toHaveAttribute(
    'aria-selected',
    'true'
  )
  await dialog.getByPlaceholder('Search templates...').fill('Daily Journal')
  await dialog.getByRole('button', { name: 'Use' }).first().click()
  await expect(dialog).toBeHidden()

  // ${date} is replaced on the server, so the raw variable must not appear
  const editor = page.locator('.ProseMirror').first()
  await expect(editor).toContainText(/Daily Journal - \d{4}-\d{2}-\d{2}/)
  await expect(editor).not.toContainText('${date}')
})
