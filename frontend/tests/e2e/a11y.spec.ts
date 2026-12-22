import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'
import { openUnlocked, unique, writeNote } from './helpers'

// #815: axe (WCAG 2.1 A and AA) on the main screens, in both themes
const scan = async (page: Page, label: string) => {
  // Let open/close animations settle so colours are measured at rest
  await page.waitForTimeout(400)
  const { violations } = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze()
  const report = violations.map(
    (v) =>
      `${label}: ${v.id} (${v.impact}) ${v.help}\n` +
      v.nodes
        .slice(0, 5)
        .map(
          (n) => `    ${n.target.join(' ')}: ${n.failureSummary?.split('\n').slice(1).join(' ')}`
        )
        .join('\n')
  )
  expect.soft(report, report.join('\n')).toEqual([])
}

for (const theme of ['light', 'dark'] as const) {
  test.describe(`${theme} theme`, () => {
    test.beforeEach(async ({ page }) => {
      await page.addInitScript((t) => localStorage.setItem('vite-ui-theme', t), theme)
    })

    test('editor and sidebar', async ({ page }) => {
      await page.setViewportSize({ width: 1280, height: 800 })
      await openUnlocked(page)
      await page.getByRole('button', { name: 'New Note' }).first().click()
      await writeNote(page, unique('Axe'), 'Checked by axe')
      await scan(page, `${theme} editor`)

      await page.locator('header').getByRole('button', { name: 'Toggle Sidebar' }).click()
      await scan(page, `${theme} collapsed rail`)
    })

    test('settings, manage and a dialog', async ({ page }) => {
      await page.setViewportSize({ width: 1280, height: 800 })
      await openUnlocked(page)
      for (const tab of ['profile', 'backup', 'security', 'preferences', 'folders']) {
        await page.goto(`/settings?tab=${tab}`)
        await expect(page.getByRole('tab', { selected: true })).toBeVisible()
        await scan(page, `${theme} settings ${tab}`)
      }
      await page.goto('/manage')
      await expect(page.getByRole('heading', { name: 'Folders & Tags' })).toBeVisible()
      await scan(page, `${theme} manage`)

      await page.goto('/')
      await page.getByRole('button', { name: 'Add Folder' }).click()
      await expect(page.getByRole('dialog', { name: 'Create Folder' })).toBeVisible()
      await scan(page, `${theme} create folder dialog`)
    })

    test('share dialog and shared note', async ({ page }) => {
      await page.setViewportSize({ width: 1280, height: 800 })
      await openUnlocked(page)
      await page.getByRole('button', { name: 'New Note' }).first().click()
      const title = unique('Axe shared')
      await writeNote(page, title, 'Checked by axe')
      await page.getByRole('button', { name: 'Note actions' }).click()
      await page.getByRole('menuitem', { name: 'Share by link' }).click()
      const dialog = page.getByRole('dialog', { name: 'Share by link' })
      await dialog.getByLabel('Password (optional)').fill('secret')
      await dialog.getByRole('button', { name: 'Create link' }).click()
      await expect(dialog.getByRole('listitem')).toHaveCount(1)
      const url = await dialog.getByLabel('Link', { exact: true }).inputValue()
      await scan(page, `${theme} share dialog`)

      await page.goto(url)
      await page.getByLabel('Password').fill('secret')
      await scan(page, `${theme} shared note password`)
      await page.getByRole('button', { name: 'Open note' }).click()
      await expect(page.getByRole('heading', { name: title })).toBeVisible()
      await scan(page, `${theme} shared note`)
    })

    test('phone drawer', async ({ page }) => {
      await page.setViewportSize({ width: 390, height: 844 })
      await openUnlocked(page)
      await page.getByRole('button', { name: 'Toggle Sidebar' }).click()
      await expect(page.locator('[data-mobile="true"][role="dialog"]')).toBeVisible()
      await scan(page, `${theme} phone drawer`)
    })
  })
}
