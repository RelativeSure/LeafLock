import { describe, it, expect, beforeEach } from 'vitest'
import {
  AUTH_STORAGE_KEY,
  getAuthToken,
  hasValidSession,
  isSessionExpired,
  useAuthStore,
} from '../authStore'
import { ENCRYPTION_KEY_STORAGE_KEY, ENCRYPTION_SALT_STORAGE_KEY } from '@/lib/encryption-utils'

const user = { id: 'user-1', email: 'me@x.io', isAdmin: false }
const future = () => new Date(Date.now() + 60_000).toISOString()

describe('authStore', () => {
  beforeEach(() => {
    localStorage.clear()
    useAuthStore.getState().clearSession()
  })

  it('starts signed out', () => {
    const state = useAuthStore.getState()
    expect(state.isAuthenticated).toBe(false)
    expect(state.token).toBeNull()
    expect(getAuthToken()).toBeNull()
    expect(hasValidSession()).toBe(false)
  })

  it('stores and persists a session', () => {
    useAuthStore.getState().setSession({ token: 'tok', user, expiresAt: future() })

    expect(getAuthToken()).toBe('tok')
    expect(hasValidSession()).toBe(true)
    expect(localStorage.getItem('user_id')).toBe('user-1')
    const persisted = JSON.parse(localStorage.getItem(AUTH_STORAGE_KEY) ?? '{}')
    expect(persisted.state).toMatchObject({ token: 'tok', isAuthenticated: true })
    expect(persisted.state.pendingMfa).toBeUndefined()
  })

  it('clearSession removes the token, user and encryption key', () => {
    useAuthStore.getState().setSession({ token: 'tok', user, expiresAt: future() })
    sessionStorage.setItem(ENCRYPTION_KEY_STORAGE_KEY, 'key')
    localStorage.setItem(ENCRYPTION_SALT_STORAGE_KEY, 'salt')

    useAuthStore.getState().clearSession()

    expect(useAuthStore.getState().user).toBeNull()
    expect(getAuthToken()).toBeNull()
    expect(sessionStorage.getItem(ENCRYPTION_KEY_STORAGE_KEY)).toBeNull()
    expect(localStorage.getItem(ENCRYPTION_SALT_STORAGE_KEY)).toBeNull()
    expect(localStorage.getItem('user')).toBeNull()
  })

  it('treats an expired session as signed out and clears it', () => {
    useAuthStore.getState().setSession({
      token: 'tok',
      user,
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    })

    expect(getAuthToken()).toBeNull()
    expect(hasValidSession()).toBe(false)
    expect(useAuthStore.getState().token).toBeNull()
  })

  it('merges user updates', () => {
    useAuthStore.getState().setSession({ token: 'tok', user, expiresAt: null })
    useAuthStore.getState().setUser({ name: 'Me' })

    expect(useAuthStore.getState().user).toEqual({ ...user, name: 'Me' })
  })

  it('isSessionExpired handles missing and invalid dates', () => {
    expect(isSessionExpired(null)).toBe(false)
    expect(isSessionExpired('not-a-date')).toBe(false)
    expect(isSessionExpired('2000-01-01T00:00:00Z')).toBe(true)
  })
})
