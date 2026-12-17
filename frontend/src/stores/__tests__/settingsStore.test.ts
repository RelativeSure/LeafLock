import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest'
import { useSettingsStore } from '../settingsStore'
import { organizationService } from '@/services/api'
import type { UserSettings } from '../../types'

// Mock dependencies
vi.mock('@/services/api', () => ({
  organizationService: {
    getSettings: vi.fn(),
    updateSettings: vi.fn(),
  },
}))

describe('settingsStore', () => {
  const mockUser = {
    id: '123',
    email: 'test@example.com',
    name: 'Test User',
    role: 'user' as const,
  }

  const defaultSettings: UserSettings = {
    theme: 'system',
    autoSave: true,
    autoSaveInterval: 30,
    defaultView: 'list',
    notificationsEnabled: true,
    emailNotifications: false,
    encryptionEnabled: true,
    language: 'en',
    defaultNoteBehavior: 'last-seen',
    profilePicture: {
      type: 'gravatar',
    },
  }

  beforeEach(() => {
    // Clear store state
    useSettingsStore.setState({
      settings: defaultSettings,
      isLoading: false,
    })

    // Clear localStorage
    localStorage.clear()

    // Reset all mocks
    vi.clearAllMocks()

    // Mock console methods to reduce noise
    vi.spyOn(console, 'log').mockImplementation(vi.fn())
    vi.spyOn(console, 'error').mockImplementation(vi.fn())
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  describe('Initial state', () => {
    it('should have correct initial state with default settings', () => {
      const state = useSettingsStore.getState()
      expect(state.settings).toEqual(defaultSettings)
      expect(state.isLoading).toBe(false)
    })

    it('should have all required methods', () => {
      const state = useSettingsStore.getState()
      expect(typeof state.updateSettings).toBe('function')
    })

    it('should have correct default settings structure', () => {
      const state = useSettingsStore.getState()
      expect(state.settings.theme).toBe('system')
      expect(state.settings.autoSave).toBe(true)
      expect(state.settings.autoSaveInterval).toBe(30)
      expect(state.settings.defaultView).toBe('list')
      expect(state.settings.encryptionEnabled).toBe(true)
      expect(state.settings.language).toBe('en')
    })
  })

  describe('updateSettings', () => {
    beforeEach(() => {
      localStorage.setItem('user', JSON.stringify(mockUser))
    })

    it('stores the settings the server returns', async () => {
      const updates: Partial<UserSettings> = {
        theme: 'dark',
        autoSave: false,
      }

      const updatedSettings = { ...defaultSettings, ...updates }
      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      const state = useSettingsStore.getState()
      expect(state.settings.theme).toBe('dark')
      expect(state.settings.autoSave).toBe(false)
      expect(organizationService.updateSettings).toHaveBeenCalledWith(updates)
    })

    it('should update theme setting', async () => {
      const updates: Partial<UserSettings> = { theme: 'light' }
      const updatedSettings: UserSettings = { ...defaultSettings, theme: 'light' }

      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      expect(useSettingsStore.getState().settings.theme).toBe('light')
    })

    it('should update autoSave and autoSaveInterval', async () => {
      const updates: Partial<UserSettings> = {
        autoSave: true,
        autoSaveInterval: 60,
      }

      const updatedSettings = { ...defaultSettings, ...updates }
      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      const state = useSettingsStore.getState()
      expect(state.settings.autoSave).toBe(true)
      expect(state.settings.autoSaveInterval).toBe(60)
    })

    it('should update notification settings', async () => {
      const updates: Partial<UserSettings> = {
        notificationsEnabled: false,
        emailNotifications: true,
      }

      const updatedSettings = { ...defaultSettings, ...updates }
      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      const state = useSettingsStore.getState()
      expect(state.settings.notificationsEnabled).toBe(false)
      expect(state.settings.emailNotifications).toBe(true)
    })

    it('should update language setting', async () => {
      const updates: Partial<UserSettings> = { language: 'fr' }
      const updatedSettings = { ...defaultSettings, language: 'fr' }

      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      expect(useSettingsStore.getState().settings.language).toBe('fr')
    })

    it('should update defaultView setting', async () => {
      const updates: Partial<UserSettings> = { defaultView: 'grid' }
      const updatedSettings: UserSettings = { ...defaultSettings, defaultView: 'grid' }

      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      expect(useSettingsStore.getState().settings.defaultView).toBe('grid')
    })

    it('should update defaultNoteBehavior setting', async () => {
      const updates: Partial<UserSettings> = { defaultNoteBehavior: 'new-note' }
      const updatedSettings: UserSettings = { ...defaultSettings, defaultNoteBehavior: 'new-note' }

      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      expect(useSettingsStore.getState().settings.defaultNoteBehavior).toBe('new-note')
    })

    it('should update profilePicture setting', async () => {
      const updates: Partial<UserSettings> = {
        profilePicture: { type: 'initials' },
      }

      const updatedSettings = { ...defaultSettings, ...updates }
      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      expect(useSettingsStore.getState().settings.profilePicture.type).toBe('initials')
    })

    it('should update multiple settings at once', async () => {
      const updates: Partial<UserSettings> = {
        theme: 'dark',
        language: 'es',
        autoSave: false,
        defaultView: 'grid',
      }

      const updatedSettings = { ...defaultSettings, ...updates }
      vi.mocked(organizationService.updateSettings).mockResolvedValue(updatedSettings)

      await useSettingsStore.getState().updateSettings(updates)

      const state = useSettingsStore.getState()
      expect(state.settings.theme).toBe('dark')
      expect(state.settings.language).toBe('es')
      expect(state.settings.autoSave).toBe(false)
      expect(state.settings.defaultView).toBe('grid')
    })

    it('should not update settings if no user is logged in', async () => {
      localStorage.removeItem('user')

      await useSettingsStore.getState().updateSettings({ theme: 'dark' })

      expect(organizationService.updateSettings).not.toHaveBeenCalled()
      expect(useSettingsStore.getState().settings.theme).toBe('system')
    })

    it('should throw error on API failure', async () => {
      vi.mocked(organizationService.updateSettings).mockRejectedValue(new Error('Update failed'))

      await expect(useSettingsStore.getState().updateSettings({ theme: 'dark' })).rejects.toThrow(
        'Update failed'
      )

      expect(console.error).toHaveBeenCalledWith('Failed to update settings:', expect.any(Error))
    })

    it('should not update state if API call fails', async () => {
      const originalSettings = useSettingsStore.getState().settings

      vi.mocked(organizationService.updateSettings).mockRejectedValue(new Error('Update failed'))

      try {
        await useSettingsStore.getState().updateSettings({ theme: 'dark' })
      } catch {
        // Expected to throw
      }

      expect(useSettingsStore.getState().settings).toEqual(originalSettings)
    })

    it('should handle empty updates', async () => {
      vi.mocked(organizationService.updateSettings).mockResolvedValue(defaultSettings)

      await useSettingsStore.getState().updateSettings({})

      expect(organizationService.updateSettings).toHaveBeenCalledWith({})
      expect(useSettingsStore.getState().settings).toEqual(defaultSettings)
    })
  })

  describe('Settings persistence', () => {
    it('should handle all theme options', async () => {
      localStorage.setItem('user', JSON.stringify(mockUser))

      const themes: Array<'light' | 'dark' | 'system'> = ['light', 'dark', 'system']

      for (const theme of themes) {
        const settingsWithTheme = { ...defaultSettings, theme }
        vi.mocked(organizationService.updateSettings).mockResolvedValue(settingsWithTheme)

        await useSettingsStore.getState().updateSettings({ theme })

        expect(useSettingsStore.getState().settings.theme).toBe(theme)
      }
    })

    it('should handle all defaultView options', async () => {
      localStorage.setItem('user', JSON.stringify(mockUser))

      const views: Array<'list' | 'grid'> = ['list', 'grid']

      for (const view of views) {
        const settingsWithView = { ...defaultSettings, defaultView: view }
        vi.mocked(organizationService.updateSettings).mockResolvedValue(settingsWithView)

        await useSettingsStore.getState().updateSettings({ defaultView: view })

        expect(useSettingsStore.getState().settings.defaultView).toBe(view)
      }
    })

    it('should handle all defaultNoteBehavior options', async () => {
      localStorage.setItem('user', JSON.stringify(mockUser))

      const behaviors: Array<'last-seen' | 'new-note'> = ['last-seen', 'new-note']

      for (const behavior of behaviors) {
        const settingsWithBehavior = { ...defaultSettings, defaultNoteBehavior: behavior }
        vi.mocked(organizationService.updateSettings).mockResolvedValue(settingsWithBehavior)

        await useSettingsStore.getState().updateSettings({ defaultNoteBehavior: behavior })

        expect(useSettingsStore.getState().settings.defaultNoteBehavior).toBe(behavior)
      }
    })
  })

  // #914: nothing loaded saved settings, so every reload showed the defaults
  describe('loadSettings', () => {
    it('replaces the defaults with what the server saved', async () => {
      vi.mocked(organizationService.getSettings).mockResolvedValue({
        ...defaultSettings,
        defaultNoteBehavior: 'new-note',
        emailNotifications: true,
        profilePicture: { type: 'initials' },
      })

      await useSettingsStore.getState().loadSettings()

      const { settings, isLoading } = useSettingsStore.getState()
      expect(settings.defaultNoteBehavior).toBe('new-note')
      expect(settings.emailNotifications).toBe(true)
      expect(settings.profilePicture.type).toBe('initials')
      expect(isLoading).toBe(false)
    })

    it('fills fields a partial response leaves out', async () => {
      vi.mocked(organizationService.getSettings).mockResolvedValue({
        defaultNoteBehavior: 'new-note',
      } as unknown as UserSettings)

      await useSettingsStore.getState().loadSettings()

      const { settings } = useSettingsStore.getState()
      expect(settings.defaultNoteBehavior).toBe('new-note')
      expect(settings.theme).toBe('system')
      expect(settings.profilePicture.type).toBe('gravatar')
    })

    it("falls back to the defaults on failure, dropping another user's settings", async () => {
      useSettingsStore.setState({
        settings: { ...defaultSettings, defaultNoteBehavior: 'new-note' },
      })
      vi.mocked(organizationService.getSettings).mockRejectedValue(new Error('offline'))

      await expect(useSettingsStore.getState().loadSettings()).resolves.toBeUndefined()

      const { settings, isLoading } = useSettingsStore.getState()
      expect(settings.defaultNoteBehavior).toBe('last-seen')
      expect(isLoading).toBe(false)
    })
  })
})
