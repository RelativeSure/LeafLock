// Export all services
export { authService } from './authService'
export { apiClient, ApiClient, ApiError } from './apiClient'
export { contentService } from './contentService'
export { socialService } from './socialService'
export { organizationService } from './organizationService'

// Export types
export type {
  RegisterResponse,
  MFAStatusResponse,
  MFASetupResponse,
  Note,
  Folder,
  Template,
  Tag,
  NoteVersion,
  NoteLink,
  ShareLink,
  UserSettings,
} from './types'

// Export utilities
export { normalizeNoteResponse, API_BASE_URL, DEFAULT_NOTE_FIELDS } from './types'
