/**
 * Auth Store
 *
 * Holds the LeafLock session issued by `POST /auth/login` (or `/auth/mfa/verify`).
 * The token, user and expiry are persisted to localStorage under `leaflock-auth`
 * so a page reload keeps the session. The account key (it opens the notes) lives in
 * sessionStorage and the salt in localStorage (`lib/encryption-utils`); both are
 * cleared together with the session.
 *
 * `user` and `user_id` are also mirrored to localStorage because several stores
 * (notes, settings, templates) and helpers read them directly.
 */

import { create } from 'zustand'
import { persist, createJSONStorage } from 'zustand/middleware'
import { setStoredKey, ENCRYPTION_SALT_STORAGE_KEY } from '@/lib/encryption-utils'

export const AUTH_STORAGE_KEY = 'leaflock-auth'

export interface User {
  id: string
  email: string
  name?: string
  isAdmin: boolean
  workspaceId?: string
}

export interface Session {
  token: string
  user: User
  expiresAt: string | null
}

/** Login step 1 succeeded but the account requires a TOTP/backup code. */
export interface PendingMfa {
  sessionToken: string
  userId: string
  email: string
  /** Derived from the password in step 1. It opens the account key once MFA succeeds; never stored. */
  passwordKey: string | null
  encryptionSalt: string | null
}

export interface AuthState {
  token: string | null
  user: User | null
  expiresAt: string | null
  isAuthenticated: boolean
  isAdmin: boolean
  pendingMfa: PendingMfa | null

  setSession: (session: Session) => void
  setUser: (updates: Partial<User>) => void
  setPendingMfa: (pending: PendingMfa | null) => void
  clearSession: () => void
}

function syncUserKeys(user: User | null) {
  if (typeof window === 'undefined') return
  if (user) {
    window.localStorage.setItem('user', JSON.stringify(user))
    window.localStorage.setItem('user_id', user.id)
  } else {
    window.localStorage.removeItem('user')
    window.localStorage.removeItem('user_id')
  }
}

export function isSessionExpired(expiresAt: string | null, now: number = Date.now()): boolean {
  if (!expiresAt) return false
  const expiry = Date.parse(expiresAt)
  return Number.isFinite(expiry) && expiry <= now
}

const signedOutState = {
  token: null,
  user: null,
  expiresAt: null,
  isAuthenticated: false,
  isAdmin: false,
  pendingMfa: null,
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      ...signedOutState,

      setSession: ({ token, user, expiresAt }) => {
        syncUserKeys(user)
        set({
          token,
          user,
          expiresAt,
          isAuthenticated: true,
          isAdmin: user.isAdmin,
          pendingMfa: null,
        })
      },

      setUser: (updates) => {
        const current = get().user
        if (!current) return
        const user = { ...current, ...updates }
        syncUserKeys(user)
        set({ user, isAdmin: user.isAdmin })
      },

      setPendingMfa: (pendingMfa) => set({ pendingMfa }),

      clearSession: () => {
        syncUserKeys(null)
        setStoredKey(null)
        if (typeof window !== 'undefined') {
          window.localStorage.removeItem(ENCRYPTION_SALT_STORAGE_KEY)
        }
        set({ ...signedOutState })
      },
    }),
    {
      name: AUTH_STORAGE_KEY,
      storage: createJSONStorage(() => localStorage),
      partialize: (state) => ({
        token: state.token,
        user: state.user,
        expiresAt: state.expiresAt,
        isAuthenticated: state.isAuthenticated,
        isAdmin: state.isAdmin,
      }),
    }
  )
)

/** Bearer token for API calls, or null when signed out or expired. */
export function getAuthToken(): string | null {
  const { token, expiresAt } = useAuthStore.getState()
  if (!token || isSessionExpired(expiresAt)) return null
  return token
}

/** True when a non-expired session exists. Clears an expired session as a side effect. */
export function hasValidSession(): boolean {
  const { token, expiresAt, clearSession } = useAuthStore.getState()
  if (!token) return false
  if (isSessionExpired(expiresAt)) {
    clearSession()
    return false
  }
  return true
}
