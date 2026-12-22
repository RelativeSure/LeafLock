import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { RouterProvider, createMemoryHistory } from '@tanstack/react-router'
import { createAppRouter } from './router'
import { useAuthStore } from './stores/authStore'

// The guards and redirects in router.tsx run for real against the real auth
// store. Only the pages behind them are replaced, and the reset-password API.

vi.mock('./components/layout/protected-layout', async () => {
  const { Outlet } = await import('@tanstack/react-router')
  return { ProtectedLayout: () => <Outlet /> }
})
vi.mock('./components/dashboard/dashboard-view', () => ({ DashboardView: () => <p>dashboard</p> }))
vi.mock('./components/settings/settings-page-new', () => ({ SettingsPage: () => <p>settings</p> }))
vi.mock('./components/management/folders-tags-page', () => ({
  FoldersTagsPage: () => <p>manage</p>,
}))

const { authServiceMock } = vi.hoisted(() => ({
  authServiceMock: { verifyResetToken: vi.fn(), confirmPasswordReset: vi.fn() },
}))
vi.mock('./services/api/authService', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./services/api/authService')>()),
  authService: authServiceMock,
}))

const signIn = (expiresAt: string | null = new Date(Date.now() + 3_600_000).toISOString()) =>
  useAuthStore.getState().setSession({
    token: 'session-token',
    user: { id: 'u1', email: 'me@example.com', isAdmin: false },
    expiresAt,
  })

/** Loads `path` the way a first visit does and returns where the router ended up. */
const landOn = async (path: string) => {
  const router = createAppRouter(createMemoryHistory({ initialEntries: [path] }))
  await router.load()
  return { path: router.state.location.pathname, search: router.state.location.search }
}

describe('router guards', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession()
    vi.clearAllMocks()
  })

  it.each(['/', '/settings', '/account', '/manage'])(
    'sends a signed-out visit to %s to /login',
    async (path) => {
      expect((await landOn(path)).path).toBe('/login')
    }
  )

  it.each(['/', '/settings', '/manage'])('lets a signed-in user open %s', async (path) => {
    signIn()
    expect((await landOn(path)).path).toBe(path)
  })

  it.each(['/login', '/register'])('sends a signed-in user from %s to /', async (path) => {
    signIn()
    expect((await landOn(path)).path).toBe('/')
  })

  it.each(['/login', '/register', '/forgot'])('lets a signed-out visitor open %s', async (path) => {
    expect((await landOn(path)).path).toBe(path)
  })

  it.each([true, false])('opens a share link, signed in: %s', async (signedIn) => {
    if (signedIn) signIn()
    expect((await landOn('/share/some-token')).path).toBe('/share/some-token')
  })

  it('treats an expired session as signed out and clears it', async () => {
    signIn(new Date(Date.now() - 1000).toISOString())
    expect((await landOn('/settings')).path).toBe('/login')
    expect(useAuthStore.getState().token).toBeNull()
  })

  it('sends the user to /login once the session is cleared, as after a 401', async () => {
    signIn()
    const router = createAppRouter(createMemoryHistory({ initialEntries: ['/settings'] }))
    await router.load()
    expect(router.state.location.pathname).toBe('/settings')

    useAuthStore.getState().clearSession()
    await router.navigate({ to: '/' })
    expect(router.state.location.pathname).toBe('/login')
  })

  it('redirects /account to /settings and keeps the tab', async () => {
    signIn()
    expect(await landOn('/account?tab=security')).toEqual({
      path: '/settings',
      search: { tab: 'security' },
    })
  })
})

describe('/reset-password', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession()
    vi.clearAllMocks()
  })

  it('resets the password with the token from the link, then returns to /login', async () => {
    authServiceMock.verifyResetToken.mockResolvedValue(true)
    authServiceMock.confirmPasswordReset.mockResolvedValue(undefined)
    const router = createAppRouter(
      createMemoryHistory({ initialEntries: ['/reset-password?token=abc123'] })
    )
    render(<RouterProvider router={router} />)

    const password = 'New-Passw0rd-123!'
    fireEvent.change(await screen.findByLabelText('New password'), { target: { value: password } })
    fireEvent.change(screen.getByLabelText('Confirm new password'), { target: { value: password } })
    fireEvent.click(screen.getByRole('button', { name: 'Update password' }))

    await waitFor(() =>
      expect(authServiceMock.confirmPasswordReset).toHaveBeenCalledWith('abc123', password)
    )
    expect(authServiceMock.verifyResetToken).toHaveBeenCalledWith('abc123')
    fireEvent.click(await screen.findByRole('button', { name: /sign in/i }))
    await waitFor(() => expect(router.state.location.pathname).toBe('/login'))
  })

  it('says the link expired when there is no token', async () => {
    const router = createAppRouter(createMemoryHistory({ initialEntries: ['/reset-password'] }))
    render(<RouterProvider router={router} />)
    expect(await screen.findByText('Link expired')).toBeInTheDocument()
    expect(authServiceMock.verifyResetToken).not.toHaveBeenCalled()
  })
})
