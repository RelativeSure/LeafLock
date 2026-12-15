/**
 * One unlock prompt for the whole app.
 *
 * Anything that has to encrypt (creating a note from the sidebar, the command
 * palette, a shortcut, a template, an import) calls `ensureUnlocked()`. When no
 * key is loaded it opens the single `UnlockPrompt` mounted in the protected
 * layout and waits: it resolves once the user unlocks, and rejects with
 * `EncryptionLockedError` if they cancel. Concurrent callers share one prompt.
 */
import { create } from 'zustand'

import { EncryptionLockedError, getStoredKey } from '@/lib/encryption-utils'

interface Waiter {
  resolve: () => void
  reject: (error: Error) => void
}

interface UnlockState {
  isOpen: boolean
  /** Number of mounted prompts; without one, nobody could answer. */
  promptCount: number
  waiters: Waiter[]
  registerPrompt: () => () => void
  requestUnlock: () => Promise<void>
  resolveUnlock: () => void
  cancelUnlock: () => void
}

export const useUnlockStore = create<UnlockState>((set, get) => ({
  isOpen: false,
  promptCount: 0,
  waiters: [],

  registerPrompt: () => {
    set((state) => ({ promptCount: state.promptCount + 1 }))
    return () => {
      set((state) => ({ promptCount: Math.max(0, state.promptCount - 1) }))
      if (get().promptCount === 0) get().cancelUnlock()
    }
  },

  requestUnlock: () => {
    if (get().promptCount === 0) {
      return Promise.reject(new EncryptionLockedError())
    }
    return new Promise<void>((resolve, reject) => {
      set((state) => ({ isOpen: true, waiters: [...state.waiters, { resolve, reject }] }))
    })
  },

  resolveUnlock: () => {
    const { waiters } = get()
    set({ isOpen: false, waiters: [] })
    waiters.forEach((waiter) => waiter.resolve())
  },

  cancelUnlock: () => {
    const { waiters } = get()
    set({ isOpen: false, waiters: [] })
    waiters.forEach((waiter) => waiter.reject(new EncryptionLockedError()))
  },
}))

/** Resolves when a key is loaded, asking the user to unlock if needed. */
export async function ensureUnlocked(): Promise<void> {
  if (getStoredKey() !== null) return
  await useUnlockStore.getState().requestUnlock()
}

// Work that must finish while the key is still loaded, e.g. the editor saving
// an edit typed a moment before the user locks.
const beforeLock = new Set<() => Promise<void>>()

/** Run `fn` (and wait for it) before the key is dropped. Returns an unregister function. */
export function onBeforeLock(fn: () => Promise<void>): () => void {
  beforeLock.add(fn)
  return () => {
    beforeLock.delete(fn)
  }
}

/** Lock now: let pending saves land, then drop the key from this tab. */
export async function lockNow(clearKey: () => void): Promise<void> {
  await Promise.allSettled([...beforeLock].map((fn) => fn()))
  clearKey()
}
