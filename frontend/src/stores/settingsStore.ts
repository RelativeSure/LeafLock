/**
 * User settings. `loadSettings` reads `GET /settings` when a session starts
 * (protected-layout.tsx); `updateSettings` saves through `PUT /settings`. Both
 * store what the server returns, laid over `defaultSettings`.
 */
import { create } from 'zustand'
import { organizationService, type UserSettings } from '@/services/api'
import { logger } from '@/lib/logger'

interface SettingsState {
  settings: UserSettings
  isLoading: boolean
  /** Loads the saved settings. On failure it logs and falls back to the
   * defaults, so a previous user's settings never stay in the tab. */
  loadSettings: () => Promise<void>
  /** Saves the changed fields; on failure logs, rethrows and leaves `settings` as it was. */
  updateSettings: (settings: Partial<UserSettings>) => Promise<void>
}

const defaultSettings: UserSettings = {
  theme: 'system',
  autoSave: true,
  autoSaveInterval: 30,
  defaultView: 'list',
  notificationsEnabled: true,
  emailNotifications: true, // the server's default (users.email_on_note_shared)
  encryptionEnabled: true,
  language: 'en',
  defaultNoteBehavior: 'last-seen',
  profilePicture: {
    type: 'gravatar',
  },
}

// The server sends every field, but an older backend or a partial response
// must not leave fields undefined
const withDefaults = (saved: Partial<UserSettings>): UserSettings => ({
  ...defaultSettings,
  ...saved,
  profilePicture: { ...defaultSettings.profilePicture, ...saved.profilePicture },
})

export const useSettingsStore = create<SettingsState>((set) => ({
  settings: defaultSettings,
  isLoading: false,

  loadSettings: async () => {
    set({ isLoading: true })
    try {
      set({ settings: withDefaults(await organizationService.getSettings()) })
    } catch (error) {
      logger.warn('Failed to load settings, using defaults:', error)
      set({ settings: defaultSettings })
    } finally {
      set({ isLoading: false })
    }
  },

  updateSettings: async (newSettings: Partial<UserSettings>) => {
    const storedUser = localStorage.getItem('user')
    if (!storedUser) return

    try {
      const updatedSettings = await organizationService.updateSettings(newSettings)
      set({ settings: withDefaults(updatedSettings) })
    } catch (error) {
      logger.error('Failed to update settings:', error)
      throw error
    }
  },
}))
