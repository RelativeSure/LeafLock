import { expect, test, type Page } from '@playwright/test'
import { apiPost, openUnlocked, toast, unique, writeNote } from './helpers'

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

// The sidebar's own groups (notes list, folders, tags)
const nav = (page: Page) => page.locator('[data-sidebar="sidebar"]')
const listed = (page: Page, title: string) =>
  nav(page).locator('[data-sidebar="menu-button"]', { hasText: title })

test('a tag in the sidebar filters the notes list; All Notes clears it', async ({ page }) => {
  const tagged = unique('Tagged')
  const other = unique('Untagged')
  const tag = unique('filter-tag')
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, tagged, 'has the tag')
  await page.getByRole('button', { name: 'Add Tag' }).click()
  await page.getByLabel('Create New Tag').fill(tag)
  await page.getByLabel('Create New Tag').press('Enter')
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, other, 'no tag')

  await nav(page).getByRole('button', { name: tag }).click()
  await expect(listed(page, tagged)).toBeVisible()
  await expect(listed(page, other)).toHaveCount(0)

  await nav(page).getByRole('button', { name: 'All Notes' }).click()
  await expect(listed(page, tagged)).toBeVisible()
  await expect(listed(page, other)).toBeVisible()
})

test('Move to folder from the note menu and from the editor', async ({ page }) => {
  const title = unique('Mover')
  const folderName = unique('Target folder')
  await openUnlocked(page)
  await apiPost(page, '/folders', { name: folderName })
  // Reload so the sidebar knows the new folder
  await page.reload()
  await openUnlocked(page)
  await page.getByRole('button', { name: 'New Note' }).first().click()
  await writeNote(page, title, 'moving')

  // Right-click menu in the notes list
  await listed(page, title).click({ button: 'right' })
  await page.getByRole('menuitem', { name: 'Move to folder' }).click()
  await page.getByRole('menuitemradio', { name: folderName }).click()
  await expect(toast(page, `Moved to ${folderName}`)).toBeVisible()

  await nav(page).getByRole('button', { name: folderName }).click()
  await expect(listed(page, title)).toBeVisible()

  // Editor's note actions: take it out again
  await page.getByRole('button', { name: 'Note actions' }).click()
  await page.getByRole('menuitem', { name: 'Move to folder' }).click()
  await page.getByRole('menuitemradio', { name: 'No folder' }).click()
  await expect(toast(page, 'Took the note out of its folder')).toBeVisible()
  await expect(listed(page, title)).toHaveCount(0)
})

test('/account redirects to Settings, which has no second sidebar', async ({ page }) => {
  await openUnlocked(page)
  await page.goto('/account?tab=security')
  await expect(page).toHaveURL(/\/settings\?tab=security/)
  await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible()
  await expect(page.getByRole('tab', { name: 'Security' })).toHaveAttribute('data-state', 'active')

  await expect(page.locator('[data-sidebar="sidebar"]')).toHaveCount(1)
  const panel = await nav(page).boundingBox()
  const heading = await page.getByRole('heading', { name: 'Settings', exact: true }).boundingBox()
  expect(heading!.x).toBeGreaterThanOrEqual(panel!.x + panel!.width)
})
