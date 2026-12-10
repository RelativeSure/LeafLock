// Export stores in dependency order to prevent circular dependencies.
// The auth store is loaded first because other stores read the session from it.
export { useAuthStore, getAuthToken, hasValidSession } from './authStore'

// Notes store should be loaded second as it's used by most components
export { useNotesStore } from './notesStore'

// Settings and templates stores can be loaded after the core stores
export { useSettingsStore } from './settingsStore'
export { useTemplatesStore } from './templatesStore'
