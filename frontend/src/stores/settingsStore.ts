/**
 * User settings. The store starts from `defaultSettings`; `updateSettings`
 * saves through `PUT /settings` and stores what the server returns. Nothing
 * loads saved settings on start yet (#914).
 */
import { create } from 'zustand'
import { organizationService, type UserSettings } from '@/services/api'
import { logger } from '@/lib/logger'

interface SettingsState {
  settings: UserSettings
  isLoading: boolean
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

export const useSettingsStore = create<SettingsState>((set) => ({
  settings: defaultSettings,
  isLoading: false,

  updateSettings: async (newSettings: Partial<UserSettings>) => {
    const storedUser = localStorage.getItem('user')
    if (!storedUser) return

    try {
      const updatedSettings = await organizationService.updateSettings(newSettings)
      set({ settings: updatedSettings })
    } catch (error) {
      logger.error('Failed to update settings:', error)
      throw error
    }
  },
}))
