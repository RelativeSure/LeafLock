import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { SettingsPage } from '../settings-page-new'

const toastMock = { success: vi.fn(), error: vi.fn() }
const updateSettingsMock = vi.fn()
const notesStore = {
  notes: [],
  folders: [],
  tags: [],
  createNote: vi.fn(),
  createFolder: vi.fn(),
  createTag: vi.fn(),
}
const templatesStore = { templates: [], createTemplate: vi.fn() }
const route = { tab: 'profile' }

vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => vi.fn(),
  useSearch: () => route,
}))
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: toastMock }) }))
vi.mock('@/stores/authStore', () => ({
  useAuthStore: () => ({ user: { id: 'u1', email: 'me@example.com', name: 'Me' } }),
}))
vi.mock('@/stores/settingsStore', () => ({
  useSettingsStore: () => ({
    settings: {
      profilePicture: { type: 'gravatar' },
      emailNotifications: false,
      defaultNoteBehavior: 'last-seen',
    },
    updateSettings: updateSettingsMock,
  }),
}))
vi.mock('@/stores/notesStore', () => ({ useNotesStore: () => notesStore }))
vi.mock('@/stores/templatesStore', () => ({ useTemplatesStore: () => templatesStore }))
vi.mock('@/lib/encryption-context', () => ({ useEncryption: () => ({ isUnlocked: true }) }))
vi.mock('../two-factor-auth', () => ({ TwoFactorAuth: () => null }))
vi.mock('@/components/ui/user-avatar', () => ({ UserAvatar: () => <span>avatar</span> }))
const { authServiceMock } = vi.hoisted(() => ({ authServiceMock: { exportAccountData: vi.fn() } }))
vi.mock('@/services/api', () => ({ authService: authServiceMock }))

// The toasts say what happened (#873)
describe('SettingsPage toasts', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('confirms a profile picture change', async () => {
    route.tab = 'profile'
    render(<SettingsPage />)
    fireEvent.click(screen.getByRole('button', { name: 'Initials' }))
    expect(updateSettingsMock).toHaveBeenCalledWith({ profilePicture: { type: 'initials' } })
    await waitFor(() => expect(toastMock.success).toHaveBeenCalledWith('Profile picture updated'))
  })

  it('confirms the backup download', () => {
    route.tab = 'backup'
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL: vi.fn(() => 'blob:x'),
      revokeObjectURL: vi.fn(),
    })
    render(<SettingsPage />)
    fireEvent.click(screen.getByRole('button', { name: /Export Backup/ }))
    expect(toastMock.success).toHaveBeenCalledWith('Backup downloaded')
  })

  it('downloads the account data from GET /account/export', async () => {
    route.tab = 'backup'
    authServiceMock.exportAccountData.mockResolvedValue({ export_version: '1.0', notes: [] })
    const createObjectURL = vi.fn((_blob: Blob) => 'blob:x')
    vi.stubGlobal('URL', { ...URL, createObjectURL, revokeObjectURL: vi.fn() })
    render(<SettingsPage />)
    fireEvent.click(screen.getByRole('button', { name: 'Download account data' }))
    await waitFor(() => expect(toastMock.success).toHaveBeenCalledWith('Account data downloaded'))
    expect(authServiceMock.exportAccountData).toHaveBeenCalledTimes(1)
    // jsdom's Blob has no text()
    const json = await new Promise<string>((resolve) => {
      const reader = new FileReader()
      reader.onload = () => resolve(reader.result as string)
      reader.readAsText(createObjectURL.mock.calls[0][0])
    })
    expect(json).toContain('"export_version": "1.0"')
  })

  it('says so when the account data download fails', async () => {
    route.tab = 'backup'
    authServiceMock.exportAccountData.mockRejectedValue(new Error('500'))
    render(<SettingsPage />)
    fireEvent.click(screen.getByRole('button', { name: 'Download account data' }))
    await waitFor(() =>
      expect(toastMock.error).toHaveBeenCalledWith(
        "Couldn't download your account data. Try again."
      )
    )
  })

  it('confirms an imported backup', async () => {
    route.tab = 'backup'
    render(<SettingsPage />)
    const backup = new File([JSON.stringify({ version: '1.0', notes: [] })], 'backup.json', {
      type: 'application/json',
    })
    fireEvent.change(screen.getByLabelText('Import Data'), { target: { files: [backup] } })
    await waitFor(() => expect(toastMock.success).toHaveBeenCalledWith('Backup imported'))
  })
})
