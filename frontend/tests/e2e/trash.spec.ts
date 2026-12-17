import { expect, test, type Page } from '@playwright/test'
import { openUnlocked, toast, unique, writeNote } from './helpers'

async function trashCurrentNote(page: Page) {
  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Move to Trash' }).click()
}

async function openTrash(page: Page) {
  await page.getByRole('button', { name: 'More Actions' }).click()
  await page.getByRole('menuitem', { name: 'Trash' }).click()
  const dialog = page.getByRole('dialog', { name: 'Trash' })
  await expect(dialog).toBeVisible()
  return dialog
}

test('moving a note to trash offers Undo', async ({ page }) => {
  const title = unique('Undo me')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, 'body')

  await trashCurrentNote(page)
  const t = toast(page, 'Note moved to trash')
  await expect(t).toBeVisible()
  await t.getByRole('button', { name: 'Undo' }).click()
  await expect(page.getByPlaceholder('Add Title')).toHaveValue(title)
})

test('trash lists notes from earlier sessions and empties them with one request', async ({
  page,
}) => {
  const title = unique('Trash me')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, 'body')
  await trashCurrentNote(page)
  await expect(toast(page, 'Note moved to trash')).toBeVisible()

  // A reload drops the in-memory list; the trash must come from the server
  await page.reload()
  await openUnlocked(page)
  const dialog = await openTrash(page)
  await expect(dialog.getByText(title)).toBeVisible()

  // One bulk request, never a delete per note (#916)
  const deletes: string[] = []
  page.on('request', (req) => {
    const path = new URL(req.url()).pathname
    if (path.endsWith('/permanent') || path.endsWith('/permanent-delete')) deletes.push(path)
  })
  await dialog.getByRole('button', { name: /Empty Trash/ }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Empty Trash' }).click()
  await expect(dialog.getByText('Trash is empty')).toBeVisible()
  expect(deletes).toEqual(['/api/v1/notes/bulk/permanent-delete'])

  await page.keyboard.press('Escape')
  await page.reload()
  await openUnlocked(page)
  await expect((await openTrash(page)).getByText('Trash is empty')).toBeVisible()
})
