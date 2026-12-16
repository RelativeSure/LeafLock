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
vi.mock('@/components/ui/user-avatar', () => ({ UserAvatar: () => <span>avatar</span> }))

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
