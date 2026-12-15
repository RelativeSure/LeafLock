import { expect, test, type Page } from '@playwright/test'
import { openUnlocked, unique, writeNote } from './helpers'

// #865: the desktop layout is the stock shadcn sidebar, with no resizable panels
test.use({ viewport: { width: 1280, height: 800 } })

// The outer sidebar element carries data-state="expanded" | "collapsed"
const sidebar = (page: Page) => page.locator('[data-side="left"][data-state]')
// The rail at the sidebar's edge has the same name, so take the header's button
const trigger = (page: Page) =>
  page.locator('header').getByRole('button', { name: 'Toggle Sidebar' })

test('the sidebar sits beside the editor and collapses to a clickable rail', async ({ page }) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, unique('Layout'), 'beside the sidebar')
  await expect(sidebar(page)).toHaveAttribute('data-state', 'expanded')

  // Expanded: the title starts right of the sidebar instead of under it
  const panel = await page.locator('[data-sidebar="sidebar"]').boundingBox()
  const title = await page.getByPlaceholder('Add Title').boundingBox()
  expect(panel && title).toBeTruthy()
  expect(title!.x).toBeGreaterThanOrEqual(panel!.x + panel!.width)

  // The trigger is not covered by the sidebar
  await trigger(page).click()
  await expect(sidebar(page)).toHaveAttribute('data-state', 'collapsed')

  // Collapsed: the editor takes the space back (no gutter beside the rail)
  await expect
    .poll(async () => (await page.getByPlaceholder('Add Title').boundingBox())?.x ?? 999)
    .toBeLessThan(120)

  // The icon rail stays clickable: New Note from the rail opens an empty editor
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await expect(page.getByPlaceholder('Add Title')).toHaveValue('')

  await trigger(page).click()
  await expect(sidebar(page)).toHaveAttribute('data-state', 'expanded')
})

test('a long note title is truncated, not widening the sidebar', async ({ page }) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, unique('A very long title '.repeat(6)), 'long')

  const content = page.locator('[data-sidebar="content"]')
  const overflow = await content.evaluate((el) => el.scrollWidth - el.clientWidth)
  expect(overflow).toBeLessThanOrEqual(0)

  const panel = await page.locator('[data-sidebar="sidebar"]').boundingBox()
  const select = await page.getByRole('button', { name: 'Select', exact: true }).boundingBox()
  expect(select!.x + select!.width).toBeLessThanOrEqual(panel!.x + panel!.width)
})

test('Cmd/Ctrl+B bolds in the editor and toggles the sidebar elsewhere', async ({ page }) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  const editor = page.locator('.ProseMirror').first()
  await editor.click()
  await page.keyboard.type('plain ')
  await page.keyboard.press('ControlOrMeta+b')
  await page.keyboard.type('bold')

  await expect(editor.locator('strong')).toHaveText('bold')
  await expect(sidebar(page)).toHaveAttribute('data-state', 'expanded')

  // Outside a text field the shortcut still toggles the sidebar
  await page.locator('header').click()
  await page.keyboard.press('ControlOrMeta+b')
  await expect(sidebar(page)).toHaveAttribute('data-state', 'collapsed')
  await page.keyboard.press('ControlOrMeta+b')
  await expect(sidebar(page)).toHaveAttribute('data-state', 'expanded')
})

test('Cmd/Ctrl+D and Cmd/Ctrl+P no longer trash or pin the note', async ({ page }) => {
  const name = unique('Shortcut')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, name, 'keep me')

  await page.locator('.ProseMirror').first().click()
  await page.keyboard.press('ControlOrMeta+d')
  await page.keyboard.press('ControlOrMeta+p').catch(() => {})
  await page.keyboard.press('Escape')

  await expect(page.getByPlaceholder('Add Title')).toHaveValue(name)
  await expect(page.getByRole('button', { name: 'Pin', exact: true })).toBeVisible()
})
