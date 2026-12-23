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
  /** Counts the note's keys. The server refuses a save made with an older one (409 KEY_CHANGED). */
  keyEpoch?: number
  /** Goes up with every save. The server refuses a save made from an older version (409 NOTE_CHANGED). */
  version?: number
  /** Set on a note someone else shares with this user: the key that encrypted `keyEncrypted` for them. */
  senderPublicKey?: string | null
  /** What this user may do. Missing on their own notes in a list. */
  permission?: 'owner' | 'read' | 'write'
  /** Who shares this note with the user. */
  ownerEmail?: string
  /** Someone besides the owner has access to the note. */
  isShared?: boolean
  /** Someone lost access to it by resetting their password. Only on the user's own notes. */
  hasLostAccess?: boolean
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
  /** Which of the note's keys that is. */
  keyEpoch?: number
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
  key_epoch?: number
  version?: number
  sender_public_key?: string | null
  permission?: 'owner' | 'read' | 'write'
  owner_email?: string
  is_shared?: boolean
  has_lost_access?: boolean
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

export interface ShareLinkOptions {
  /** "1h", "24h", "7d", "30d"; omit for no expiry */
  expires_in?: string
  max_uses?: number
  password?: string
}

/** Body of `POST /notes/:id/share-links`; the keys come from `createShareLinkKeys()`. */
export interface CreateShareLinkRequest extends ShareLinkOptions {
  token: string
  key_encrypted: string
  owner_link_encrypted: string
  access_proof: string
  key_epoch: number
}

/** Optional part of `POST /share-links/:id/revoke`: the note with a new key. */
export interface KeyRotationRequest {
  version: number
  title_encrypted: string
  content_encrypted: string
  key_encrypted: string
  share_links: { id: string; key_encrypted: string; access_proof: string }[]
  /** With `contact_key_encrypted` for a public key the user has just accepted. */
  collaborators: {
    user_id: string
    key_encrypted: string
    access_proof: string
    contact_key_encrypted?: string
  }[]
  /** The owner's public key; needed when there are collaborators. */
  sender_public_key?: string
}

export interface ShareLink {
  id: string
  note_id: string
  /** Token and secret, encrypted with the account key. Null once revoked. */
  owner_link_encrypted?: string | null
  /** Shows that the user made the link for this note (`createLinkProof`). */
  access_proof?: string | null
  /** Only in GET /share-links, with note_key_encrypted: the note title as stored (#878) */
  title_encrypted?: string
  note_key_encrypted?: string | null
  note_key_epoch?: number
  expires_at?: string
  max_uses?: number
  use_count: number
  is_active: boolean
  has_password: boolean
  created_at: string
  last_accessed_at?: string
}

/** `GET` or `POST /share/:token`: a note opened through a link, still encrypted. */
export interface SharedNoteResponse {
  title_encrypted: string
  content_encrypted: string
  key_encrypted: string | null
  created_at: string
  updated_at: string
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
    keyEpoch: note.key_epoch,
    version: note.version,
    senderPublicKey: note.sender_public_key ?? null,
    permission: note.permission,
    ownerEmail: note.owner_email,
    isShared: note.is_shared,
    hasLostAccess: note.has_lost_access,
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
 * `GET /notes/:id/versions/:version` adds `title_encrypted`, `content_encrypted`, `key_encrypted` and `key_epoch`.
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
    keyEpoch: typeof v.key_epoch === 'number' ? v.key_epoch : undefined,
    createdAt: str(v.created_at) || str(v.createdAt) || new Date().toISOString(),
    createdBy: str(v.created_by) || str(v.createdBy),
    changeDescription: str(v.change_description) || undefined,
    versionNumber: typeof versionNumber === 'number' ? versionNumber : Number(versionNumber) || 0,
  }
}

export type ApiKeyAccess = 'read' | 'write'

/** `GET /api-keys`. The key itself is only in the answer to `POST /api-keys`. */
export interface ApiKey {
  id: string
  name: string
  access: ApiKeyAccess
  created_at: string
  expires_at: string
  last_used_at: string | null
}

export interface CreateApiKeyRequest {
  name: string
  access: ApiKeyAccess
  expires_in_days: number
  password: string
}
