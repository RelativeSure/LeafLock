import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { SettingsPage } from '../settings-page-new'
import { useAuthStore } from '@/stores/authStore'
import { useSettingsStore } from '@/stores/settingsStore'

// Saving runs through the real settings and auth stores; only the API is mocked.

const { apiMock, toastMock, route } = vi.hoisted(() => ({
  apiMock: {
    organizationService: { getSettings: vi.fn(), updateSettings: vi.fn() },
    authService: { exportAccountData: vi.fn() },
  },
  toastMock: { success: vi.fn(), error: vi.fn() },
  route: { tab: 'preferences' },
}))

vi.mock('@/services/api', () => apiMock)
vi.mock('@tanstack/react-router', () => ({ useNavigate: () => vi.fn(), useSearch: () => route }))
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: toastMock }) }))
vi.mock('@/stores/notesStore', () => ({
  useNotesStore: () => ({ notes: [], folders: [], tags: [] }),
}))
vi.mock('@/stores/templatesStore', () => ({ useTemplatesStore: () => ({ templates: [] }) }))
vi.mock('@/lib/encryption-context', () => ({ useEncryption: () => ({ isUnlocked: true }) }))
vi.mock('@/components/ui/user-avatar', () => ({ UserAvatar: () => null }))
vi.mock('../account-activity', () => ({ AccountActivity: () => null }))
vi.mock('../api-keys', () => ({ ApiKeys: () => null }))
vi.mock('../delete-account', () => ({ DeleteAccount: () => null }))
vi.mock('../two-factor-auth', () => ({ TwoFactorAuth: () => null }))

const emailSwitch = () => screen.getByRole('switch', { name: 'Email Notifications' })

describe('SettingsPage saving', () => {
  beforeEach(async () => {
    vi.clearAllMocks()
    useAuthStore.getState().setSession({
      token: 't',
      user: { id: 'u1', email: 'me@example.com', isAdmin: false },
      expiresAt: null,
    })
    apiMock.organizationService.getSettings.mockResolvedValue({ emailNotifications: false })
    await useSettingsStore.getState().loadSettings()
  })

  it('saves a preference and shows what the server stored', async () => {
    apiMock.organizationService.updateSettings.mockResolvedValue({ emailNotifications: true })
    route.tab = 'preferences'
    render(<SettingsPage />)
    expect(emailSwitch()).toHaveAttribute('aria-checked', 'false')

    fireEvent.click(emailSwitch())
    await waitFor(() => expect(emailSwitch()).toHaveAttribute('aria-checked', 'true'))
    expect(apiMock.organizationService.updateSettings).toHaveBeenCalledWith({
      emailNotifications: true,
    })
    expect(toastMock.error).not.toHaveBeenCalled()
  })

  it('says so when a preference fails to save, and keeps the old value', async () => {
    apiMock.organizationService.updateSettings.mockRejectedValue(new Error('offline'))
    route.tab = 'preferences'
    render(<SettingsPage />)

    fireEvent.click(emailSwitch())
    await waitFor(() =>
      expect(toastMock.error).toHaveBeenCalledWith("Couldn't save your settings. Try again.")
    )
    expect(emailSwitch()).toHaveAttribute('aria-checked', 'false')
  })

  it('confirms a profile picture change only after it saved', async () => {
    apiMock.organizationService.updateSettings.mockRejectedValueOnce(new Error('offline'))
    route.tab = 'profile'
    render(<SettingsPage />)

    fireEvent.click(screen.getByRole('button', { name: 'Initials' }))
    await waitFor(() => expect(toastMock.error).toHaveBeenCalled())
    expect(toastMock.success).not.toHaveBeenCalled()

    apiMock.organizationService.updateSettings.mockResolvedValueOnce({
      profilePicture: { type: 'initials' },
    })
    await waitFor(() => expect(screen.getByRole('button', { name: 'Initials' })).toBeEnabled())
    fireEvent.click(screen.getByRole('button', { name: 'Initials' }))
    await waitFor(() => expect(toastMock.success).toHaveBeenCalledWith('Profile picture updated'))
  })
})
