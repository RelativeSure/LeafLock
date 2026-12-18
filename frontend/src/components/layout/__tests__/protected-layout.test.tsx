import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, act } from '@testing-library/react'
import { ProtectedLayout } from '../protected-layout'
import { useAuthStore } from '@/stores/authStore'
import { useSettingsStore } from '@/stores/settingsStore'

const { navigationMock, notesStoreMock, calls } = vi.hoisted(() => {
  const calls: string[] = []
  return {
    calls,
    navigationMock: { isOnAuthRoute: vi.fn(() => false), safeRedirectToLogin: vi.fn() },
    notesStoreMock: {
      loadData: vi.fn(async () => {
        calls.push('notes')
      }),
      initializeDefaultNote: vi.fn(() => {
        calls.push('default note')
      }),
    },
  }
})

vi.mock('@/lib/navigation', () => navigationMock)
vi.mock('@/stores/notesStore', () => ({
  useNotesStore: { getState: () => notesStoreMock },
}))
vi.mock('../app-layout', () => ({ default: () => <p>app</p> }))
vi.mock('../unlock-prompt', () => ({ UnlockPrompt: () => null }))

const signIn = (id = 'u1') =>
  useAuthStore.getState().setSession({
    token: 'session-token',
    user: { id, email: `${id}@example.com`, isAdmin: false },
    expiresAt: null,
  })

describe('ProtectedLayout', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    navigationMock.isOnAuthRoute.mockReturnValue(false)
    calls.length = 0
    useAuthStore.getState().clearSession()
    useSettingsStore.setState({
      loadSettings: vi.fn(async () => {
        calls.push('settings')
      }),
    })
  })

  it('loads settings and notes, then picks the default note, then shows the app', async () => {
    signIn()
    render(<ProtectedLayout />)
    expect(await screen.findByText('app')).toBeInTheDocument()
    // The default note depends on defaultNoteBehavior, so it comes after both loads (#914)
    expect(calls.indexOf('default note')).toBe(2)
    expect(calls.slice(0, 2).sort()).toEqual(['notes', 'settings'])
  })

  it('still shows the app when loading fails', async () => {
    notesStoreMock.loadData.mockRejectedValueOnce(new Error('offline'))
    signIn()
    render(<ProtectedLayout />)
    expect(await screen.findByText('app')).toBeInTheDocument()
    expect(notesStoreMock.initializeDefaultNote).not.toHaveBeenCalled()
  })

  it('loads once per user, and again for a different user', async () => {
    signIn('u1')
    render(<ProtectedLayout />)
    await screen.findByText('app')
    act(() => useAuthStore.getState().setUser({ name: 'Renamed' }))
    act(() => signIn('u2'))
    await waitFor(() => expect(notesStoreMock.loadData).toHaveBeenCalledTimes(2))
  })

  it('sends the user to /login when the session ends while the app is open', async () => {
    signIn()
    render(<ProtectedLayout />)
    await screen.findByText('app')
    expect(navigationMock.safeRedirectToLogin).not.toHaveBeenCalled()

    act(() => useAuthStore.getState().clearSession())
    expect(navigationMock.safeRedirectToLogin).toHaveBeenCalledTimes(1)
    expect(screen.queryByText('app')).not.toBeInTheDocument()
  })

  it('does not redirect from an auth page', () => {
    navigationMock.isOnAuthRoute.mockReturnValue(true)
    render(<ProtectedLayout />)
    expect(navigationMock.safeRedirectToLogin).not.toHaveBeenCalled()
  })
})
