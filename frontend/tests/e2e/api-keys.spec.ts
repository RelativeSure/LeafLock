import { expect, test } from '@playwright/test'
import { account, openUnlocked, toast, unique } from './helpers'

test('an API key works until it is revoked, and only where it may', async ({ page, request }) => {
  const name = unique('Script')
  await openUnlocked(page, '/settings?tab=security')
  await page.getByRole('button', { name: 'Create API key' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Name').fill(name)
  const password = dialog.getByLabel('Your password')
  const create = dialog.getByRole('button', { name: 'Create key' })

  // A wrong password is refused without signing out
  await password.fill('not-the-password')
  await create.click()
  await expect(dialog.getByText('That password is wrong.')).toBeVisible()
  await password.fill(account().password)
  await create.click()

  const key = await dialog.getByLabel('API key').inputValue()
  expect(key).toMatch(/^llk_/)
  await dialog.getByRole('button', { name: 'Done' }).click()

  const call = async (method: string, path: string) =>
    (
      await request.fetch(`/api/v1${path}`, {
        method,
        headers: { authorization: `Bearer ${key}` },
      })
    ).status()
  expect(await call('GET', '/folders')).toBe(200)
  expect(await call('POST', '/folders')).toBe(403) // read only
  expect(await call('GET', '/account/export')).toBe(403) // no keys here

  await page.getByRole('button', { name: `Revoke ${name}` }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Revoke' }).click()
  await expect(toast(page, 'API key revoked')).toBeVisible()
  await expect(page.getByRole('button', { name: `Revoke ${name}` })).toHaveCount(0)
  expect(await call('GET', '/folders')).toBe(401)
})
