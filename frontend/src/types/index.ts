export interface User {
  id: string
  email: string
  name?: string
  role?: 'admin' | 'user'
  isAdmin: boolean
  mfaEnabled?: boolean
  mfaSecret?: string
  createdAt?: Date | string
  updatedAt?: Date | string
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
  encryptionVersion?: number
}

export interface Folder {
  id: string
  name: string
  color: string
  userId: string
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

export interface CollaborationSession {
  noteId: string
  users: {
    id: string
    name: string
    color: string
    cursor?: { line: number; ch: number }
  }[]
}

export interface UserActivityLog {
  id: string
  userId: string
  userName: string
  userEmail: string
  action: 'login' | 'logout' | 'mfa_enabled' | 'mfa_disabled' | 'mfa_verified'
  timestamp: string
  ipAddress?: string
  userAgent?: string
  mfaUsed: boolean
}
