import { config } from '@/lib/config'

export const API_BASE_URL = config.apiUrl

export const DEFAULT_NOTE_FIELDS = {
  folderId: null,
  tags: [] as string[],
  sharedWith: [] as string[],
  isTemplate: false,
  isTrashed: false,
  pinned: false,
}

export interface RegisterResponse {
  message: string
}

export interface MFAStatusResponse {
  enabled: boolean
  backupCodesRemaining: number
}

export interface MFASetupResponse {
  secret: string
  /** otpauth:// URI for authenticator apps */
  otpauthUrl: string
}

export interface Note {
  id: string
  title: string
  content: string
  /** The note's own key, encrypted with the account key. */
  keyEncrypted?: string | null
  folderId: string | null
  tags: string[]
  encrypted: boolean
  createdAt: string
  updatedAt: string
  userId: string
  sharedWith: string[]
  isTemplate: boolean
  isTrashed: boolean
  trashedAt?: string
  pinned?: boolean
  pinnedOrder?: number
  locked?: boolean
  encryptionVersion?: number
}

export interface Folder {
  id: string
  name: string
  color: string
  userId?: string
  parentId: string | null
  position: number
  depth: number
  path: string
  children?: Folder[]
  createdAt: string
  updatedAt: string
}

export interface Template {
  id: string
  name: string
  content?: string
  description?: string
  tags: string[]
  icon?: string | null
  isPublic: boolean
  userId?: string | null
  createdAt: string
  updatedAt?: string
  usageCount: number
}

export interface Tag {
  id: string
  name: string
  color: string
  userId: string
  createdAt?: string
}

export interface NoteVersion {
  id: string
  noteId: string
  title: string
  content: string
  /** The key that encrypted this version, encrypted with the account key. */
  keyEncrypted?: string | null
  createdAt: string
  createdBy: string
  changeDescription?: string
  versionNumber: number
}

export interface UserSettings {
  theme: 'light' | 'dark' | 'system'
  autoSave: boolean
  autoSaveInterval: number
  defaultView: 'list' | 'grid'
  notificationsEnabled: boolean
  emailNotifications: boolean
  encryptionEnabled: boolean
  language: string
  defaultNoteBehavior: 'last-seen' | 'new-note'
  profilePicture: {
    type: 'gravatar' | 'initials' | 'custom'
    customUrl?: string
  }
}

/** A note as the API sends it. Some older payloads used camelCase names. */
export interface ApiNote {
  id: string
  title_encrypted?: string
  title?: string
  content_encrypted?: string
  content?: string
  key_encrypted?: string | null
  folder_id?: string | null
  folderId?: string | null
  tags?: string[]
  created_at?: string
  createdAt?: string
  updated_at?: string
  updatedAt?: string
  deleted_at?: string | null
  trashed_at?: string | null
  shared_with?: string[]
  sharedWith?: string[]
  is_pinned?: boolean
  pinned?: boolean
  pinned_order?: number
  pinnedOrder?: number
  is_locked?: boolean
  locked?: boolean
  encryption_version?: number
  encryptionVersion?: number
  user_id?: string
  userId?: string
  is_template?: boolean
  isTemplate?: boolean
}

export interface CreateShareLinkOptions {
  permission: 'read' | 'write'
  /** "1h", "24h", "7d", "30d"; omit for no expiry */
  expires_in?: string
  max_uses?: number
  password?: string
}

export interface UpdateShareLinkOptions {
  permission?: 'read' | 'write'
  expires_in?: string
}

export interface ShareLink {
  id: string
  /** Only in the create response: the server keeps a hash and can't show it again (#874) */
  token?: string
  note_id: string
  /** Only in GET /share-links: the note title as stored, encrypted with the user's key (#878) */
  title_encrypted?: string
  permission: string
  expires_at?: string
  max_uses?: number
  use_count: number
  is_active: boolean
  has_password: boolean
  created_at: string
  last_accessed_at?: string
  /** Only in the create response, like token */
  share_url?: string
}

export function normalizeNoteResponse(raw: unknown): Note {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Invalid note payload received from API')
  }
  const note = raw as ApiNote

  const createdAt = note.created_at || note.createdAt || new Date().toISOString()
  const updatedAt = note.updated_at || note.updatedAt || createdAt
  const deletedAt = note.deleted_at || note.trashed_at || null
  const tags = Array.isArray(note.tags) ? [...note.tags] : [...DEFAULT_NOTE_FIELDS.tags]
  const sharedWith = Array.isArray(note.shared_with)
    ? [...note.shared_with]
    : Array.isArray(note.sharedWith)
      ? [...note.sharedWith]
      : [...DEFAULT_NOTE_FIELDS.sharedWith]
  const pinned =
    typeof note.is_pinned === 'boolean'
      ? note.is_pinned
      : typeof note.pinned === 'boolean'
        ? note.pinned
        : DEFAULT_NOTE_FIELDS.pinned
  const userId = note.user_id || note.userId || ''

  return {
    id: note.id,
    title: note.title_encrypted ?? note.title ?? '',
    content: note.content_encrypted ?? note.content ?? '',
    keyEncrypted: note.key_encrypted ?? null,
    folderId: note.folder_id ?? note.folderId ?? DEFAULT_NOTE_FIELDS.folderId,
    tags,
    encrypted: true,
    createdAt,
    updatedAt,
    userId,
    sharedWith,
    isTemplate: note.is_template ?? note.isTemplate ?? DEFAULT_NOTE_FIELDS.isTemplate,
    isTrashed: deletedAt != null,
    trashedAt: deletedAt ?? undefined,
    pinned,
    pinnedOrder: note.pinned_order ?? note.pinnedOrder,
    locked: note.is_locked ?? note.locked,
    encryptionVersion: note.encryption_version ?? note.encryptionVersion,
  }
}

/**
 * `GET /notes/:id/versions` returns `{id, version_number, created_at, created_by}`;
 * `GET /notes/:id/versions/:version` adds `title_encrypted`, `content_encrypted` and `key_encrypted`.
 */
export function normalizeNoteVersion(raw: unknown, noteId: string): NoteVersion {
  const v = (raw ?? {}) as Record<string, unknown>
  const str = (value: unknown): string => (typeof value === 'string' ? value : '')
  const versionNumber = v.version_number ?? v.versionNumber
  return {
    id: str(v.id) || `${noteId}-v${String(versionNumber ?? '')}`,
    noteId: str(v.note_id) || str(v.noteId) || noteId,
    title: str(v.title_encrypted) || str(v.title),
    content: str(v.content_encrypted) || str(v.content),
    keyEncrypted: str(v.key_encrypted) || null,
    createdAt: str(v.created_at) || str(v.createdAt) || new Date().toISOString(),
    createdBy: str(v.created_by) || str(v.createdBy),
    changeDescription: str(v.change_description) || undefined,
    versionNumber: typeof versionNumber === 'number' ? versionNumber : Number(versionNumber) || 0,
  }
}
