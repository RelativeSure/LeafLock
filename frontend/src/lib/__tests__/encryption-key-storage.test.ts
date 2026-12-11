import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const KEY = 'encryptionKey'

// Fresh module per test, so the one-time legacy cleanup runs again
const load = async () => {
  vi.resetModules()
  return import('@/lib/encryption-utils')
}

describe('encryption key storage', () => {
  beforeEach(() => {
    localStorage.clear()
    sessionStorage.clear()
  })

  afterEach(() => {
    localStorage.clear()
    sessionStorage.clear()
  })

  it('keeps the key in sessionStorage and never in localStorage', async () => {
    const { setStoredKey, getStoredKey } = await load()

    setStoredKey('derived-key')

    expect(sessionStorage.getItem(KEY)).toBe('derived-key')
    expect(localStorage.getItem(KEY)).toBeNull()
    expect(getStoredKey()).toBe('derived-key')
  })

  it('removes a key left in localStorage by older builds', async () => {
    localStorage.setItem(KEY, 'legacy-key')
    const { getStoredKey } = await load()

    expect(getStoredKey()).toBeNull()
    expect(localStorage.getItem(KEY)).toBeNull()
  })

  it('clears the key on lock', async () => {
    const { setStoredKey, getStoredKey } = await load()
    setStoredKey('derived-key')

    setStoredKey(null)

    expect(getStoredKey()).toBeNull()
    expect(sessionStorage.getItem(KEY)).toBeNull()
  })
})
