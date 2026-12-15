import { expect, test, type Page } from '@playwright/test'
import { openUnlocked, unique, writeNote } from './helpers'

// #371: the app on a phone-sized touch screen
test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true })

const drawer = (page: Page) => page.locator('[data-mobile="true"][role="dialog"]')

// Playwright's touchscreen only taps; send the swipe as touch events
const swipe = (page: Page, fromX: number, toX: number) =>
  page.evaluate(
    ([a, b]) => {
      const t = (x: number) =>
        new Touch({ identifier: 1, target: document.body, clientX: x, clientY: 400 })
      window.dispatchEvent(
        new TouchEvent('touchstart', { touches: [t(a)], changedTouches: [t(a)] })
      )
      window.dispatchEvent(new TouchEvent('touchend', { touches: [], changedTouches: [t(b)] }))
    },
    [fromX, toX]
  )

test('the editor uses the full width and the sidebar is a drawer', async ({ page }) => {
  await openUnlocked(page)
  const title = page.getByPlaceholder('Add Title')
  await expect(title).toBeVisible()
  const box = await title.boundingBox()
  expect(box?.x).toBeLessThan(40) // no empty panel to the left
  expect(box?.width).toBeGreaterThan(300)
  await expect(drawer(page)).toHaveCount(0)

  // Open with the menu button; New Note works and closes the drawer
  await page.getByRole('button', { name: 'Toggle Sidebar' }).click()
  await expect(drawer(page)).toBeVisible()
  await drawer(page).getByRole('button', { name: 'New Note' }).click()
  await expect(drawer(page)).toHaveCount(0)

  const name = unique('Phone')
  await writeNote(page, name, 'typed on a phone')

  // Swipe from the left edge opens it; opening a note closes it
  await swipe(page, 5, 200)
  await expect(drawer(page)).toBeVisible()
  await drawer(page).getByText(name, { exact: true }).click()
  await expect(drawer(page)).toHaveCount(0)
  await expect(title).toHaveValue(name)

  // Swipe left closes it
  await swipe(page, 5, 200)
  await expect(drawer(page)).toBeVisible()
  await swipe(page, 250, 50)
  await expect(drawer(page)).toHaveCount(0)
})

test('dialogs and settings fit the screen', async ({ page }) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'Toggle Sidebar' }).click()
  await drawer(page).getByRole('button', { name: 'More Actions' }).click()
  await page.getByRole('menuitem', { name: 'Trash' }).click()
  const trash = page.getByRole('dialog', { name: 'Trash' })
  await expect(trash).toBeVisible()
  // Measure once the open animation has settled
  await expect.poll(async () => (await trash.boundingBox())?.x).toBeGreaterThanOrEqual(8)
  const box = await trash.boundingBox()
  expect((box?.x ?? 0) + (box?.width ?? 0)).toBeLessThanOrEqual(390 - 8)
  await page.keyboard.press('Escape')

  await page.goto('/settings')
  const tabs = page.getByRole('tab')
  await expect(tabs.first()).toBeVisible()
  // Every tab is fully on screen, keeps its whole label, and none overlap
  const boxes = []
  for (const tab of await tabs.all()) boxes.push(await tab.boundingBox())
  for (const tab of await tabs.all()) {
    expect(await tab.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true)
  }
  for (const [i, b] of boxes.entries()) {
    expect(b && b.x >= 0 && b.x + b.width <= 390).toBe(true)
    for (const other of boxes.slice(i + 1)) {
      const apart =
        !b ||
        !other ||
        b.x + b.width <= other.x + 1 ||
        other.x + other.width <= b.x + 1 ||
        b.y + b.height <= other.y + 1 ||
        other.y + other.height <= b.y + 1
      expect(apart).toBe(true)
    }
  }
})

// #815: every control on a touch screen is at least 44px; small checkboxes,
// switches and the sidebar's + buttons count their invisible tap area
const smallTargets = (page: Page) =>
  page.evaluate(() => {
    const out: string[] = []
    const controls = document.querySelectorAll<HTMLElement>(
      'button, a[href], input, [role="tab"], [role="checkbox"], [role="switch"], [role="combobox"]'
    )
    controls.forEach((el) => {
      const r = el.getBoundingClientRect()
      if (!r.width || !r.height) return
      const after = getComputedStyle(el, '::after')
      const grow =
        after.content !== 'none' && after.position === 'absolute'
          ? -2 * parseFloat(after.top || '0')
          : 0
      if (r.width + grow < 43.5 || r.height + grow < 43.5) {
        const name = el.getAttribute('aria-label') ?? el.textContent?.trim().slice(0, 30)
        out.push(`${Math.round(r.width + grow)}x${Math.round(r.height + grow)} ${name}`)
      }
    })
    return out
  })

test('touch targets are at least 44px', async ({ page }) => {
  await openUnlocked(page)
  await page.getByRole('button', { name: 'Toggle Sidebar' }).click()
  await expect(drawer(page)).toBeVisible()
  expect(await smallTargets(page)).toEqual([])

  await drawer(page).getByRole('button', { name: 'New Note' }).click()
  await writeNote(page, unique('Targets'), 'tap')
  expect(await smallTargets(page)).toEqual([])

  await page.goto('/settings?tab=preferences')
  await expect(page.getByRole('tab', { selected: true })).toBeVisible()
  expect(await smallTargets(page)).toEqual([])
})
