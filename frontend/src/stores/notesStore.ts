/**
 * Notes, folders and tags for the signed-in user (read from localStorage `user`).
 * Title and content are encrypted in the browser before every API call; the
 * store keeps them as the server returns them. Changes to many notes go
 * through one `/notes/bulk/*` request.
 */
import { create } from 'zustand'
import {
  contentService,
  isPageUnloadAbort,
  organizationService,
  socialService,
  type Note,
  type Folder,
  type Tag,
  type NoteVersion,
} from '@/services/api'
import {
  ENCRYPTION_VERSION,
  decryptNoteWithStoredKey,
  encryptNewNote,
  encryptNoteChanges,
} from '@/lib/encryption-utils'
import { ensureUnlocked } from '@/stores/unlockStore'
import { logger } from '@/lib/logger'

interface NotesState {
  /** All notes, trashed ones included. */
  notes: Note[]

  /** The user's folders. */
  folders: Folder[]

  /** The user's tags. Notes refer to them by name (`note.tags`). */
  tags: Tag[]

  /** The note open in the editor, or null. */
  selectedNote: Note | null

  /** Folder ID the note list is filtered by, or null. A folder and a tag never filter together. */
  selectedFolder: string | null

  /** Tag name the note list is filtered by, or null. A folder and a tag never filter together. */
  selectedTag: string | null

  /** True while loadData runs. */
  isLoading: boolean

  /**
   * True while createNote is waiting for the API. The editor still shows the
   * previous note during that time, so it disables input to keep typing from
   * landing on (and being lost with) the wrong note.
   */
  isCreatingNote: boolean
  /**
   * Bumped when the selected note's content changes outside the editor (a
   * version restore), so the editor decrypts it again. Its own saves don't.
   */
  noteReloadToken: number

  /** Asks to unlock if needed, encrypts title and content, creates the note in the given or selected folder, and selects it. */
  createNote: (note: Partial<Note>, options?: CreateNoteOptions) => Promise<Note>

  /**
   * Select a new, unsaved note. It lives only in memory (id starts with
   * DRAFT_ID_PREFIX) until the editor saves it with saveDraftNote, so opening
   * the dashboard never stores empty notes (#807).
   */
  openDraftNote: () => Note

  /**
   * Persist a draft. The first call creates the note on the server (and
   * selects it if the draft is still selected); later or overlapping calls for
   * the same draft wait for that and update the created note instead.
   * Takes plaintext; createNote/updateNote encrypt it.
   */
  saveDraftNote: (
    draftId: string,
    data: { title: string; content: string; tags: string[]; folderId: string | null }
  ) => Promise<Note>

  /** Takes plaintext. Encrypts a new title or content with the note's key, saves it and updates the note in the store. */
  updateNote: (id: string, updates: Partial<Note>) => Promise<Note>

  /** Fetches a note's ciphertext and key again. The open editor keeps what it shows. */
  reloadNote: (noteId: string) => Promise<void>

  /** Permanently deletes one note. */
  deleteNote: (id: string) => Promise<void>

  /** Selects a note (null clears it) and remembers it as `lastSeenNoteId` unless it is trashed. */
  selectNote: (id: string | null) => void

  /** Creates a folder and adds it to the store. */
  createFolder: (folder: Partial<Folder>) => Promise<Folder>

  /** Deletes a folder. Its notes become folderless, and the filter clears if that folder was selected. */
  deleteFolder: (id: string) => Promise<void>

  /** Filters the note list by a folder (clears the tag filter); null clears it. */
  selectFolder: (id: string | null) => void

  /** Filter the note list by a tag name (clears the folder filter); null clears it. */
  selectTag: (tagName: string | null) => void

  /** Creates a tag and adds it to the store. */
  createTag: (tag: Partial<Tag>) => Promise<Tag>

  /** Deletes a tag and removes its name from every note in the store. */
  deleteTag: (id: string) => Promise<void>

  /** Moves a note to the trash. UI code calls moveToTrashWithUndo (stores/trashWithUndo.ts), which uses this. */
  moveToTrash: (id: string) => Promise<void>

  /** Restores a note from the trash. */
  restoreFromTrash: (id: string) => Promise<void>

  /** Permanently deletes everything in the trash, one request per note (#916). Callers confirm first. */
  emptyTrash: () => Promise<void>

  /** Fetches the trashed notes from the server. */
  getTrashedNotes: () => Promise<Note[]>

  /** Fetches a note's saved versions. */
  getNoteVersions: (noteId: string) => Promise<NoteVersion[]>

  /** Version list plus the note's retention policy (10, 20 or 50). */
  getNoteVersionHistory: (
    noteId: string
  ) => Promise<{ versions: NoteVersion[]; retentionPolicy: number }>

  /** One version with its encrypted title and content. */
  getNoteVersion: (noteId: string, versionNumber: number) => Promise<NoteVersion>

  /** Restores a saved version and, if that note is open, bumps noteReloadToken so the editor decrypts it again. */
  restoreNoteVersion: (noteId: string, versionNumber: number) => Promise<void>

  /** Deletes one saved version; the note itself is unchanged. */
  deleteNoteVersion: (noteId: string, versionId: string) => Promise<void>

  /** Sets how many versions a note keeps (10, 20 or 50). */
  updateRetentionPolicy: (noteId: string, policy: number) => Promise<void>

  /** Moves many notes to the trash with one `POST /notes/bulk/delete`, reloads, and closes the editor if its note was among them. */
  bulkDeleteNotes: (
    noteIds: string[]
  ) => Promise<{ successful: number; failed: number; errors: string[] }>

  /** Restores many trashed notes with one `POST /notes/bulk/restore`, then reloads. */
  bulkRestoreNotes: (
    noteIds: string[]
  ) => Promise<{ successful: number; failed: number; errors: string[] }>

  /** Permanently deletes many notes with one `POST /notes/bulk/permanent-delete`, then reloads. */
  bulkPermanentlyDeleteNotes: (
    noteIds: string[]
  ) => Promise<{ successful: number; failed: number; errors: string[] }>

  /**
   * Move notes into a folder, or out of any folder with null or ''.
   * One `POST /notes/bulk/folder` request.
   */
  moveNotesToFolder: (noteIds: string[], folderId: string | null) => Promise<void>

  /**
   * Add and remove tags (by name) on many notes with one `POST /notes/bulk/tags`.
   * Missing tags in `add` are created first.
   */
  updateNotesTags: (noteIds: string[], add: string[], remove: string[]) => Promise<void>

  /** Fetches notes, folders and tags together. If any request fails it logs, and the store keeps what it had. */
  loadData: () => Promise<void>

  /** Picks the note to open after sign-in when none is selected: for 'last-seen' the last viewed note, else the newest; for 'new-note' a draft. */
  initializeDefaultNote: () => Promise<void>

  /** Pins or unpins a note. */
  togglePin: (noteId: string, isPinned: boolean, pinnedOrder?: number) => Promise<void>
}

/**
 * Map tag names (or IDs) to tag IDs using the loaded tags. With `createMissing`,
 * unknown names are created first; otherwise they are skipped.
 */
export const DRAFT_ID_PREFIX = 'draft-'

export function isDraftNoteId(id: string | null | undefined): boolean {
  return Boolean(id && id.startsWith(DRAFT_ID_PREFIX))
}

export interface CreateNoteOptions {
  /** Set when saving a draft: don't lock the editor, keep the user's selection. */
  replacesDraftId?: string
}

// Draft id -> the server note it became (or is becoming).
const draftPromotions = new Map<string, Promise<Note>>()

async function resolveTagIds(
  get: () => NotesState,
  names: string[],
  createMissing: boolean
): Promise<string[]> {
  const ids: string[] = []
  for (const name of names) {
    const existing = get().tags.find((tag) => tag.name === name || tag.id === name)
    if (existing) {
      ids.push(existing.id)
    } else if (createMissing) {
      const created = await get().createTag({ name })
      ids.push(created.id)
    }
  }
  return ids
}

/** The save was encrypted with a key the note no longer uses (#837). */
const isKeyChanged = (error: unknown) => (error as { code?: string })?.code === 'KEY_CHANGED'

export const useNotesStore = create<NotesState>((set, get) => ({
  notes: [],
  folders: [],
  tags: [],
  selectedNote: null,
  selectedFolder: null,
  selectedTag: null,
  isLoading: false,
  isCreatingNote: false,
  noteReloadToken: 0,

  loadData: async () => {
    // Get user from localStorage to avoid circular dependency
    const storedUser = localStorage.getItem('user')
    if (!storedUser) return

    set({ isLoading: true })
    try {
      // GET /notes includes each note's folder_id and tag names
      const [notes, folders, tags] = await Promise.all([
        contentService.getNotes(),
        contentService.getFolders(),
        organizationService.getTags(),
      ])

      set({ notes, folders, tags })
    } catch (error) {
      // A reload or navigation cancelled the requests; nothing went wrong
      if (!isPageUnloadAbort(error)) logger.error('Failed to load data:', error)
    } finally {
      set({ isLoading: false })
    }
  },

  createNote: async (note: Partial<Note>, options: CreateNoteOptions = {}): Promise<Note> => {
    const storedUser = localStorage.getItem('user')
    if (!storedUser) throw new Error('No user logged in')

    const user = JSON.parse(storedUser)
    const { selectedFolder } = get()
    const folderId = note.folderId ?? selectedFolder ?? null

    // Notes are end-to-end encrypted: never send plaintext. Without a key this
    // opens the shared unlock prompt and waits; if the user cancels it throws
    // EncryptionLockedError before any request is made.
    await ensureUnlocked()
    const { replacesDraftId } = options
    // Saving a draft must not lock the editor the user is typing in.
    if (!replacesDraftId) set({ isCreatingNote: true })
    try {
      const encrypted = await encryptNewNote({
        title: note.title ?? '',
        content: note.content ?? '',
      })

      const created = await contentService.createNote({
        ...encrypted,
        pinned: note.pinned ?? false,
        encrypted: true,
        encryptionVersion: ENCRYPTION_VERSION,
        userId: user.id,
      })

      // Folder and tag membership are set through their own endpoints.
      const tags = note.tags ?? []
      if (folderId) {
        await contentService.moveNoteToFolder(created.id, folderId)
      }
      if (tags.length > 0) {
        const tagIds = await resolveTagIds(get, tags, true)
        await Promise.all(
          tagIds.map((tagId) => organizationService.assignTagToNote(created.id, tagId))
        )
      }
      const createdNote: Note = { ...created, folderId, tags }

      set((state) => {
        const notes = [
          createdNote,
          ...state.notes.filter((existing) => existing.id !== createdNote.id),
        ]
        if (replacesDraftId && state.selectedNote?.id !== replacesDraftId) {
          // The user moved on while the draft was saving; keep their selection.
          return { notes }
        }
        return { notes, selectedNote: createdNote }
      })
      if (replacesDraftId && get().selectedNote?.id === createdNote.id) {
        localStorage.setItem('lastSeenNoteId', createdNote.id)
      }

      return createdNote
    } finally {
      if (!replacesDraftId) set({ isCreatingNote: false })
    }
  },

  openDraftNote: (): Note => {
    const now = new Date().toISOString()
    const storedUser = localStorage.getItem('user')
    const userId: string = storedUser ? (JSON.parse(storedUser).id ?? '') : ''
    const draft: Note = {
      // Local-only id; crypto.randomUUID needs a secure context, this doesn't.
      id: `${DRAFT_ID_PREFIX}${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`,
      title: '',
      content: '',
      folderId: get().selectedFolder ?? null,
      tags: [],
      encrypted: true,
      createdAt: now,
      updatedAt: now,
      userId,
      sharedWith: [],
      isTemplate: false,
      isTrashed: false,
      pinned: false,
    }
    set({ selectedNote: draft })
    return draft
  },

  saveDraftNote: async (draftId, data): Promise<Note> => {
    const pending = draftPromotions.get(draftId)
    if (pending) {
      const saved = await pending
      // updateNote encrypts the plaintext title and content
      return get().updateNote(saved.id, {
        title: data.title,
        content: data.content,
        tags: data.tags,
      })
    }
    const promotion = get().createNote(
      { title: data.title, content: data.content, tags: data.tags, folderId: data.folderId },
      { replacesDraftId: draftId }
    )
    draftPromotions.set(draftId, promotion)
    // A failed create can be retried by the next save.
    promotion.catch(() => draftPromotions.delete(draftId))
    return promotion
  },

  updateNote: async (id: string, updates: Partial<Note>): Promise<Note> => {
    if (!id) {
      throw new Error('Note ID is required')
    }

    const currentNote = get().notes.find((note) => note.id === id)
    if (!currentNote) {
      throw new Error('Note not found')
    }

    let updatedNote: Note = { ...currentNote }

    // PUT /notes/:id takes only the encrypted title/content; it also records a version.
    if (updates.title !== undefined || updates.content !== undefined) {
      const save = async (base: Note) => {
        const encrypted = await encryptNoteChanges(base.keyEncrypted, {
          title: updates.title,
          content: updates.content,
        })
        return contentService.updateNote(id, {
          title: encrypted.title ?? base.title,
          content: encrypted.content ?? base.content,
          keyEpoch: base.keyEpoch,
          encryptionVersion: ENCRYPTION_VERSION,
        })
      }
      let base = currentNote
      let saved: Note
      try {
        saved = await save(base)
      } catch (error) {
        if (!isKeyChanged(error)) throw error
        // Another tab or device gave the note a new key: save with that one
        base = await contentService.getNote(id)
        saved = await save(base)
      }
      updatedNote = {
        ...updatedNote,
        title: saved.title,
        content: saved.content,
        keyEncrypted: base.keyEncrypted,
        keyEpoch: base.keyEpoch,
        updatedAt: saved.updatedAt || currentNote.updatedAt,
        encryptionVersion: ENCRYPTION_VERSION,
      }
    }

    if (updates.pinned !== undefined && updates.pinned !== currentNote.pinned) {
      await socialService.togglePin(id, updates.pinned)
      updatedNote.pinned = updates.pinned
    }

    if (updates.folderId !== undefined && updates.folderId !== currentNote.folderId) {
      await contentService.moveNoteToFolder(id, updates.folderId)
      updatedNote.folderId = updates.folderId
    }

    if (updates.tags !== undefined) {
      const added = updates.tags.filter((tag) => !currentNote.tags.includes(tag))
      const removed = currentNote.tags.filter((tag) => !updates.tags?.includes(tag))
      const [addIds, removeIds] = await Promise.all([
        resolveTagIds(get, added, true),
        resolveTagIds(get, removed, false),
      ])
      await Promise.all([
        ...addIds.map((tagId) => organizationService.assignTagToNote(id, tagId)),
        ...removeIds.map((tagId) => organizationService.removeTagFromNote(id, tagId)),
      ])
      updatedNote.tags = updates.tags
    }

    // Avoid redundant state updates when nothing meaningfully changed
    const shallowEqual = (a?: string[] | null, b?: string[] | null) => {
      if (a === b) return true
      if (!a || !b) return false
      if (a.length !== b.length) return false
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
      return true
    }

    const hasMeaningfulChange =
      updatedNote.title !== currentNote.title ||
      updatedNote.content !== currentNote.content ||
      updatedNote.folderId !== currentNote.folderId ||
      updatedNote.pinned !== currentNote.pinned ||
      !shallowEqual(updatedNote.tags, currentNote.tags)

    if (!hasMeaningfulChange) {
      return currentNote
    }
    set((state) => {
      const nextNotes = state.notes.map((note) => (note.id === id ? updatedNote : note))
      // Avoid replacing selectedNote reference on encrypted content saves to prevent editor decrypt loop
      const shouldReplaceSelected =
        state.selectedNote?.id === id &&
        // Replace only if structural props changed that UI outside editor depends on
        (updates.folderId !== undefined || updates.pinned !== undefined)

      return {
        notes: nextNotes,
        selectedNote: shouldReplaceSelected ? updatedNote : state.selectedNote,
      }
    })

    return updatedNote
  },

  deleteNote: async (id: string) => {
    try {
      await contentService.permanentlyDeleteNote(id)
      set((state) => ({
        notes: state.notes.filter((note) => note.id !== id),
        selectedNote: state.selectedNote?.id === id ? null : state.selectedNote,
      }))
    } catch (error) {
      logger.error('Failed to delete note:', error)
      throw error
    }
  },

  selectNote: (id: string | null) => {
    const { notes, selectedNote } = get()

    if (id === null) {
      if (selectedNote !== null) set({ selectedNote: null })
      return
    }

    if (selectedNote?.id === id) {
      return
    }

    const note = notes.find((n) => n.id === id) || null
    if (note !== selectedNote) {
      set({ selectedNote: note })
      if (note && !note.isTrashed) {
        localStorage.setItem('lastSeenNoteId', note.id)
      }
    }
  },

  createFolder: async (folder: Partial<Folder>) => {
    const storedUser = localStorage.getItem('user')
    if (!storedUser) throw new Error('No user logged in')

    const user = JSON.parse(storedUser)

    try {
      const newFolder = await contentService.createFolder({
        ...folder,
        userId: user.id,
      })

      set((state) => ({ folders: [...state.folders, newFolder] }))
      return newFolder
    } catch (error) {
      logger.error('Failed to create folder:', error)
      throw error
    }
  },

  deleteFolder: async (id: string) => {
    try {
      await contentService.deleteFolder(id)

      // Move notes in this folder to root
      const toRoot = (note: Note) => (note.folderId === id ? { ...note, folderId: null } : note)
      set((state) => ({
        notes: state.notes.map(toRoot),
        selectedNote: state.selectedNote && toRoot(state.selectedNote),
        folders: state.folders.filter((folder) => folder.id !== id),
        selectedFolder: state.selectedFolder === id ? null : state.selectedFolder,
      }))
    } catch (error) {
      logger.error('Failed to delete folder:', error)
      throw error
    }
  },

  selectFolder: (id: string | null) => {
    set({ selectedFolder: id, selectedTag: null })
  },

  selectTag: (tagName: string | null) => {
    set({ selectedTag: tagName, selectedFolder: null })
  },

  createTag: async (tag: Partial<Tag>) => {
    const storedUser = localStorage.getItem('user')
    if (!storedUser) throw new Error('No user logged in')

    const user = JSON.parse(storedUser)

    try {
      const newTag = await organizationService.createTag({
        ...tag,
        userId: user.id,
      })

      set((state) => ({ tags: [...state.tags, newTag] }))
      return newTag
    } catch (error) {
      logger.error('Failed to create tag:', error)
      throw error
    }
  },

  deleteTag: async (id: string) => {
    try {
      await organizationService.deleteTag(id)

      const { tags } = get()
      const tag = tags.find((t) => t.id === id)
      if (tag) {
        // Remove tag from all notes
        const untag = (note: Note) =>
          note.tags.includes(tag.name)
            ? { ...note, tags: note.tags.filter((t) => t !== tag.name) }
            : note
        set((state) => ({
          notes: state.notes.map(untag),
          selectedNote: state.selectedNote && untag(state.selectedNote),
          tags: state.tags.filter((t) => t.id !== id),
          selectedTag: state.selectedTag === tag.name ? null : state.selectedTag,
        }))
      }
    } catch (error) {
      logger.error('Failed to delete tag:', error)
      throw error
    }
  },

  moveToTrash: async (id: string) => {
    try {
      await contentService.deleteNote(id) // Backend handles soft delete

      set((state) => ({
        notes: state.notes.map((note) =>
          note.id === id
            ? {
                ...note,
                isTrashed: true,
                trashedAt: new Date().toISOString(),
              }
            : note
        ),
        selectedNote: state.selectedNote?.id === id ? null : state.selectedNote,
      }))
    } catch (error) {
      logger.error('Failed to move note to trash:', error)
      throw error
    }
  },

  restoreFromTrash: async (id: string) => {
    try {
      await contentService.restoreNote(id)

      set((state) => ({
        notes: state.notes.map((note) =>
          note.id === id
            ? {
                ...note,
                isTrashed: false,
                trashedAt: undefined,
              }
            : note
        ),
      }))
    } catch (error) {
      logger.error('Failed to restore note:', error)
      throw error
    }
  },

  emptyTrash: async () => {
    try {
      // The store only holds notes loaded this session; ask the server what is in the trash.
      const trashedNotes = await contentService.getTrash()
      if (trashedNotes.length > 0) {
        // One request: a delete per note runs into the CRUD limit of 100 a minute (#916)
        const result = await contentService.bulkPermanentlyDeleteNotes(
          trashedNotes.map((note) => note.id)
        )
        if (result.failed > 0) {
          throw new Error(`${result.failed} of ${trashedNotes.length} notes were not deleted`)
        }
      }

      set((state) => ({ notes: state.notes.filter((note) => !note.isTrashed) }))
    } catch (error) {
      logger.error('Failed to empty trash:', error)
      throw error
    }
  },

  getTrashedNotes: async () => {
    try {
      return await contentService.getTrash()
    } catch (error) {
      logger.error('Failed to get trashed notes:', error)
      return []
    }
  },

  getNoteVersions: async (noteId: string) => {
    try {
      return await contentService.getNoteVersions(noteId)
    } catch (error) {
      logger.error('Failed to get note versions:', error)
      return []
    }
  },

  getNoteVersionHistory: (noteId: string) => contentService.getNoteVersionHistory(noteId),

  getNoteVersion: (noteId: string, versionNumber: number) =>
    contentService.getNoteVersion(noteId, versionNumber),

  reloadNote: async (noteId: string) => {
    const { title, content, keyEncrypted, keyEpoch, updatedAt } =
      await contentService.getNote(noteId)
    const stored = { title, content, keyEncrypted, keyEpoch, updatedAt }
    set((state) => ({
      notes: state.notes.map((note) => (note.id === noteId ? { ...note, ...stored } : note)),
      selectedNote:
        state.selectedNote?.id === noteId
          ? { ...state.selectedNote, ...stored }
          : state.selectedNote,
    }))
  },

  restoreNoteVersion: async (noteId: string, versionNumber: number) => {
    try {
      await ensureUnlocked()
      // The version may have an older key than the note, so it is decrypted
      // here and encrypted again with the note's current key (#837)
      const [version, current] = await Promise.all([
        contentService.getNoteVersion(noteId, versionNumber),
        contentService.getNote(noteId),
      ])
      const plain = await decryptNoteWithStoredKey(version)
      const { title = '', content = '' } = await encryptNoteChanges(current.keyEncrypted, plain)
      await contentService.restoreNoteVersion(noteId, versionNumber, {
        title,
        content,
        keyEpoch: current.keyEpoch,
      })
      // The server answers { message }; reload the note to pick up the restored content.
      await get().reloadNote(noteId)
      // The open editor has to decrypt again
      if (get().selectedNote?.id === noteId) {
        set((state) => ({ noteReloadToken: state.noteReloadToken + 1 }))
      }
    } catch (error) {
      logger.error('Failed to restore note version:', error)
      throw error
    }
  },

  deleteNoteVersion: async (noteId: string, versionId: string) => {
    try {
      await contentService.deleteNoteVersion(noteId, versionId)
    } catch (error) {
      logger.error('Failed to delete note version:', error)
      throw error
    }
  },

  updateRetentionPolicy: async (noteId: string, policy: number) => {
    try {
      await contentService.updateRetentionPolicy(noteId, policy)
      set((state) => ({
        notes: state.notes.map((note) =>
          note.id === noteId ? { ...note, retentionPolicy: policy } : note
        ),
      }))
    } catch (error) {
      logger.error('Failed to update retention policy:', error)
      throw error
    }
  },

  bulkDeleteNotes: async (noteIds: string[]) => {
    try {
      const result = await contentService.bulkDeleteNotes(noteIds)
      // Refresh notes after bulk operation
      await get().loadData()
      const open = get().selectedNote
      if (open && noteIds.includes(open.id)) set({ selectedNote: null })
      return result
    } catch (error) {
      logger.error('Failed to bulk delete notes:', error)
      throw error
    }
  },

  bulkRestoreNotes: async (noteIds: string[]) => {
    try {
      const result = await contentService.bulkRestoreNotes(noteIds)
      // Refresh notes after bulk operation
      await get().loadData()
      return result
    } catch (error) {
      logger.error('Failed to bulk restore notes:', error)
      throw error
    }
  },

  bulkPermanentlyDeleteNotes: async (noteIds: string[]) => {
    try {
      const result = await contentService.bulkPermanentlyDeleteNotes(noteIds)
      // Refresh notes after bulk operation
      await get().loadData()
      return result
    } catch (error) {
      logger.error('Failed to bulk permanently delete notes:', error)
      throw error
    }
  },

  moveNotesToFolder: async (noteIds: string[], folderId: string | null) => {
    const target = folderId || null
    try {
      await contentService.bulkMoveNotesToFolder(noteIds, target)
    } catch (error) {
      logger.error('Failed to move notes to folder:', error)
      throw error
    }
    const ids = new Set(noteIds)
    set((state) => ({
      notes: state.notes.map((note) => (ids.has(note.id) ? { ...note, folderId: target } : note)),
      selectedNote:
        state.selectedNote && ids.has(state.selectedNote.id)
          ? { ...state.selectedNote, folderId: target }
          : state.selectedNote,
    }))
  },

  updateNotesTags: async (noteIds: string[], add: string[], remove: string[]) => {
    try {
      const [addIds, removeIds] = await Promise.all([
        resolveTagIds(get, add, true),
        resolveTagIds(get, remove, false),
      ])
      if (addIds.length + removeIds.length === 0) return
      await organizationService.bulkUpdateNoteTags(noteIds, addIds, removeIds)
    } catch (error) {
      logger.error('Failed to update tags on notes:', error)
      throw error
    }
    const ids = new Set(noteIds)
    const retag = (tags: string[]) => [
      ...new Set([...tags.filter((tag) => !remove.includes(tag)), ...add]),
    ]
    set((state) => ({
      notes: state.notes.map((note) =>
        ids.has(note.id) ? { ...note, tags: retag(note.tags) } : note
      ),
      selectedNote:
        state.selectedNote && ids.has(state.selectedNote.id)
          ? { ...state.selectedNote, tags: retag(state.selectedNote.tags) }
          : state.selectedNote,
    }))
  },

  initializeDefaultNote: async () => {
    const { notes, selectedNote } = get()

    // If a note is already selected, don't change it
    if (selectedNote) return

    // Get user settings to determine default behavior
    const storedUser = localStorage.getItem('user')
    if (!storedUser) return

    try {
      // Dynamically import settings store to avoid circular dependency
      const { useSettingsStore } = await import('./settingsStore')
      const settingsStore = useSettingsStore.getState()
      const { settings } = settingsStore

      if (settings.defaultNoteBehavior === 'last-seen') {
        // Get last seen note from localStorage
        const lastSeenNoteId = localStorage.getItem('lastSeenNoteId')
        if (lastSeenNoteId) {
          const lastSeenNote = notes.find((note) => note.id === lastSeenNoteId && !note.isTrashed)
          if (lastSeenNote) {
            set({ selectedNote: lastSeenNote })
            return
          }
        }

        // If no last seen note or it doesn't exist, select the most recent note
        const activeNotes = notes.filter((note) => !note.isTrashed)
        if (activeNotes.length > 0) {
          const mostRecentNote = activeNotes.sort(
            (a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime()
          )[0]
          set({ selectedNote: mostRecentNote })
          localStorage.setItem('lastSeenNoteId', mostRecentNote.id)
        }
      } else if (settings.defaultNoteBehavior === 'new-note') {
        // Open an unsaved draft; it is stored once the user types (#807)
        get().openDraftNote()
      }
    } catch (error) {
      logger.error('Failed to initialize default note:', error)
      // Fallback: select the most recent note
      const activeNotes = notes.filter((note) => !note.isTrashed)
      if (activeNotes.length > 0) {
        const mostRecentNote = activeNotes.sort(
          (a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime()
        )[0]
        set({ selectedNote: mostRecentNote })
        localStorage.setItem('lastSeenNoteId', mostRecentNote.id)
      }
    }
  },

  togglePin: async (noteId: string, isPinned: boolean, pinnedOrder?: number) => {
    try {
      await socialService.togglePin(noteId, isPinned, pinnedOrder)

      set((state) => ({
        notes: state.notes.map((note) =>
          note.id === noteId ? { ...note, pinned: isPinned, pinnedOrder: pinnedOrder ?? 0 } : note
        ),
      }))
    } catch (error) {
      logger.error('Failed to toggle pin:', error)
      throw error
    }
  },
}))
