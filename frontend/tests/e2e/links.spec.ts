import { expect, test } from '@playwright/test'
import { openNote, openUnlocked, unique, writeNote } from './helpers'

// #371: [[Note Title]] links, hover preview, backlinks and the graph
test('link notes with [[, follow the link, see backlinks and the graph', async ({ page }) => {
  const target = unique('Link target')
  const source = unique('Link source')
  const secret = unique('preview text')

  const bodies: string[] = []
  page.on('request', (r) => {
    if (r.url().includes('/api/v1/') && r.postData()) bodies.push(r.postData() ?? '')
  })

  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, target, secret)

  await page.getByRole('button', { name: 'New Note' }).first().click()
  await page.getByPlaceholder('Add Title').fill(source)
  const editor = page.locator('.ProseMirror').first()
  await editor.click()
  await page.keyboard.type('See [[')
  // The list offers notes; typing narrows it and Enter picks the highlighted one
  const list = page.getByRole('listbox', { name: 'Link to note' })
  await expect(list).toBeVisible()
  await page.keyboard.type(target.slice(0, 18))
  await expect(list.getByRole('option').first()).toContainText(target)
  await page.keyboard.press('Enter')
  await expect(list).toBeHidden()

  const link = editor.locator('a[data-note-link]', { hasText: target })
  await expect(link).toBeVisible()
  await expect(page.getByText('Saved', { exact: true })).toBeVisible({ timeout: 15_000 })

  // Hover shows the start of the target note
  await link.hover()
  await expect(page.getByText(secret)).toBeVisible()

  // Clicking opens the target, which lists the source as a backlink
  await link.click()
  await expect(page.getByPlaceholder('Add Title')).toHaveValue(target)
  const backlinks = page.getByRole('region', { name: /Linked from/ })
  await expect(backlinks.getByRole('button', { name: new RegExp(source) })).toBeVisible()

  // The link survives a reload (it's in the encrypted content)
  await page.reload()
  await openUnlocked(page)
  await openNote(page, source)
  await expect(editor.locator('a[data-note-link]', { hasText: target })).toBeVisible()

  // Graph: both notes, joined; clicking a node opens it
  await page.getByRole('button', { name: 'More Actions' }).click()
  await page.getByRole('menuitem', { name: 'Note graph' }).click()
  const graph = page.getByRole('dialog', { name: 'Note graph' })
  await expect(graph.getByRole('button', { name: `Open ${source}` })).toBeVisible()
  await graph.getByRole('button', { name: `Open ${target}` }).click()
  await expect(graph).toBeHidden()
  await expect(page.getByPlaceholder('Add Title')).toHaveValue(target)

  // Titles and text never left the browser in plaintext
  for (const body of bodies) {
    expect(body).not.toContain(target)
    expect(body).not.toContain(secret)
  }
})
