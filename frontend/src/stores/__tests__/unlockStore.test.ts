import { afterEach, describe, expect, it, vi } from 'vitest'

import { EncryptionLockedError } from '@/lib/encryption-utils'
import * as encryptionUtils from '@/lib/encryption-utils'
import { ensureUnlocked, lockNow, onBeforeLock, useUnlockStore } from '../unlockStore'

vi.mock('@/lib/encryption-utils', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/encryption-utils')>()
  return { ...actual, getStoredKey: vi.fn(() => null) }
})

describe('unlockStore', () => {
  afterEach(() => {
    useUnlockStore.getState().cancelUnlock()
    useUnlockStore.setState({ promptCount: 0 })
    vi.mocked(encryptionUtils.getStoredKey).mockReturnValue(null)
  })

  it('resolves at once when a key is loaded', async () => {
    vi.mocked(encryptionUtils.getStoredKey).mockReturnValue('key')

    await expect(ensureUnlocked()).resolves.toBeUndefined()
    expect(useUnlockStore.getState().isOpen).toBe(false)
  })

  it('rejects when no prompt is mounted to ask the user', async () => {
    await expect(ensureUnlocked()).rejects.toBeInstanceOf(EncryptionLockedError)
  })

  it('opens one prompt for concurrent callers and resolves them all on unlock', async () => {
    useUnlockStore.getState().registerPrompt()

    const first = ensureUnlocked()
    const second = ensureUnlocked()
    expect(useUnlockStore.getState().isOpen).toBe(true)
    expect(useUnlockStore.getState().waiters).toHaveLength(2)

    useUnlockStore.getState().resolveUnlock()

    await expect(Promise.all([first, second])).resolves.toEqual([undefined, undefined])
    expect(useUnlockStore.getState().isOpen).toBe(false)
  })

  it('rejects waiting callers when the prompt is cancelled', async () => {
    useUnlockStore.getState().registerPrompt()

    const pending = ensureUnlocked()
    useUnlockStore.getState().cancelUnlock()

    await expect(pending).rejects.toBeInstanceOf(EncryptionLockedError)
    expect(useUnlockStore.getState().isOpen).toBe(false)
  })

  it('rejects waiting callers when the last prompt unmounts', async () => {
    const unregister = useUnlockStore.getState().registerPrompt()

    const pending = ensureUnlocked()
    unregister()

    await expect(pending).rejects.toBeInstanceOf(EncryptionLockedError)
  })
})

describe('lockNow', () => {
  it('waits for pending work before dropping the key, and keeps going if it fails', async () => {
    const order: string[] = []
    const offSave = onBeforeLock(async () => {
      await new Promise((r) => setTimeout(r, 10))
      order.push('saved')
    })
    const offBroken = onBeforeLock(() => Promise.reject(new Error('offline')))
    await lockNow(() => order.push('key cleared'))
    expect(order).toEqual(['saved', 'key cleared'])

    offSave()
    offBroken()
    order.length = 0
    await lockNow(() => order.push('key cleared'))
    expect(order).toEqual(['key cleared'])
  })
})
