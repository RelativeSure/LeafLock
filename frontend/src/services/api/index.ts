// Export all services
export { authService } from './authService'
export { apiClient, ApiClient, ApiError, isPageUnloadAbort } from './apiClient'
export { contentService } from './contentService'
export { socialService } from './socialService'
export { organizationService } from './organizationService'

export type { Collaborator, LostAccess, SharePermission } from './socialService'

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
  ShareLink,
  UserSettings,
} from './types'

// Export utilities
export { normalizeNoteResponse, API_BASE_URL, DEFAULT_NOTE_FIELDS } from './types'
