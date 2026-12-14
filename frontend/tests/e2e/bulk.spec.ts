import { expect, test, type Page } from '@playwright/test'
import { api, apiPost, openUnlocked, toast, unique, writeNote } from './helpers'

interface ListedNote {
  id: string
  folder_id: string | null
  tags: string[]
}

const listNotes = async (page: Page) => (await api<{ notes: ListedNote[] }>(page, '/notes')).notes

async function newNote(page: Page, title: string) {
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, 'bulk body')
}

async function selectNotes(page: Page, titles: string[]) {
  await page.getByRole('button', { name: 'Select', pressed: false }).click()
  for (const title of titles) await page.getByRole('checkbox', { name: `Select ${title}` }).click()
  await expect(page.getByText(`${titles.length} selected`)).toBeVisible()
}

const bar = (page: Page) => page.getByRole('toolbar', { name: 'Actions for selected notes' })

// #371: select notes in the sidebar list, then tag, move and trash them in one go
test('bulk tag, move and trash with undo', async ({ page }) => {
  const a = unique('Bulk A')
  const b = unique('Bulk B')
  const tag = unique('bulk-tag')
  await openUnlocked(page)
  await newNote(page, a)
  await newNote(page, b)
  const folderName = unique('Bulk folder')
  const folder = await apiPost<{ id: string }>(page, '/folders', { name: folderName })
  // Reload so the sidebar knows the new folder
  await page.reload()
  await openUnlocked(page)

  // Tags: one request for both notes
  await selectNotes(page, [a, b])
  const bulkRequests: string[] = []
  page.on('request', (r) => {
    if (r.method() === 'POST' && r.url().includes('/notes/bulk/')) bulkRequests.push(r.url())
  })
  await bar(page).getByRole('button', { name: 'Tags' }).click()
  const dialog = page.getByRole('dialog', { name: 'Tags for 2 notes' })
  await dialog.getByLabel('New tag name').fill(tag)
  await dialog.getByLabel('New tag name').press('Enter')
  await dialog.getByRole('button', { name: 'Apply' }).click()
  await expect(toast(page, 'Updated tags on 2 notes')).toBeVisible()
  expect(bulkRequests.filter((u) => u.endsWith('/notes/bulk/tags'))).toHaveLength(1)

  let tagged = (await listNotes(page)).filter((n) => n.tags.includes(tag))
  expect(tagged).toHaveLength(2)
  const ids = tagged.map((n) => n.id)

  // Move: also one request
  await selectNotes(page, [a, b])
  await bar(page).getByRole('button', { name: 'Move' }).click()
  await page.getByRole('menuitem', { name: folderName }).click()
  await expect(toast(page, `Moved 2 notes to ${folderName}`)).toBeVisible()
  expect(bulkRequests.filter((u) => u.endsWith('/notes/bulk/folder'))).toHaveLength(1)
  tagged = (await listNotes(page)).filter((n) => ids.includes(n.id))
  expect(tagged.map((n) => n.folder_id)).toEqual([folder.id, folder.id])

  // After a reload the list still knows the tags, so the dialog shows them checked
  await page.reload()
  await openUnlocked(page)
  await selectNotes(page, [a, b])
  await bar(page).getByRole('button', { name: 'Tags' }).click()
  await expect(
    page.getByRole('dialog', { name: 'Tags for 2 notes' }).getByRole('checkbox', { name: tag })
  ).toHaveAttribute('data-state', 'checked')
  // Escape closes the dialog but keeps the selection
  await page.keyboard.press('Escape')
  await expect(page.getByText('2 selected')).toBeVisible()

  // Trash asks first, then offers Undo
  await bar(page).getByRole('button', { name: 'Trash' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Move to trash' }).click()
  const t = toast(page, '2 notes moved to trash')
  await expect(t).toBeVisible()
  await expect(page.getByText(a, { exact: true })).toBeHidden()
  await t.getByRole('button', { name: 'Undo' }).click()
  await expect(page.getByText(a, { exact: true })).toBeVisible()
  await expect(page.getByText(b, { exact: true })).toBeVisible()
  expect((await listNotes(page)).filter((n) => ids.includes(n.id))).toHaveLength(2)
})
