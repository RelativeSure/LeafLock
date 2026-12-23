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
  DecryptionError,
  ENCRYPTION_VERSION,
  decryptNoteWithStoredKey,
  encryptNewNote,
  encryptNoteChanges,
} from '@/lib/encryption-utils'
import { isSharedWithMe } from '@/lib/note-access'
import { checkNoteKey } from '@/stores/knownNoteKeys'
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

  /** The note list shows the notes others share with the user, instead of their own. */
  sharedOnly: boolean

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

  /**
   * Takes plaintext. Encrypts a new title or content with the note's key, saves
   * it and updates the note in the store. Throws NoteConflictError when the
   * server has newer text; `overwrite` replaces that text and keeps it as a version.
   */
  updateNote: (
    id: string,
    updates: Partial<Note>,
    options?: { overwrite?: boolean }
  ) => Promise<Note>

  /** Fetches a note's ciphertext and key again. The open editor keeps what it shows. */
  reloadNote: (noteId: string) => Promise<void>

  /** Fetches a note and shows it in the editor, whatever the editor holds. */
  loadLatest: (noteId: string) => Promise<void>

  /** Takes a note's new key after a rotation. Newer text stays on the server, so the next save meets the conflict. */
  adoptNewKey: (noteId: string) => Promise<void>

  /**
   * Shows newer text from the server unless `hasEdits` says the editor has
   * unsaved changes. 'gone': the note is no longer shared with the user, and
   * left the store.
   */
  refreshNote: (noteId: string, hasEdits: () => boolean) => Promise<'current' | 'updated' | 'gone'>

  /** Fetches a note for live editing and checks its key. The store keeps the text it has. */
  fetchForLive: (noteId: string) => Promise<Note>

  /** Takes a saved state of a note that is edited live. The open document already has its text. */
  takeLiveState: (note: Note) => void

  /** Takes a note out of the store without deleting it. */
  dropNote: (noteId: string) => void

  /** Looks up which notes someone lost access to, without loading the notes. */
  refreshLostAccess: () => Promise<void>

  /** Records whether the user shares this note, and whether someone lost access to it. */
  setNoteSharing: (noteId: string, sharing: { isShared: boolean; hasLostAccess: boolean }) => void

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

  /** Lists the notes others share with the user (clears the folder and tag filters). */
  selectShared: () => void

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

const errorCode = (error: unknown) => (error as { code?: string })?.code

/** The note has text from someone else, or another tab, that this save would replace (#837). */
export class NoteConflictError extends Error {
  constructor() {
    super('The note was changed somewhere else')
    this.name = 'NoteConflictError'
  }
}

/** The parts of a note that belong together: ciphertext, its key and its version. */
const storedState = (note: Note) => ({
  title: note.title,
  content: note.content,
  keyEncrypted: note.keyEncrypted,
  senderPublicKey: note.senderPublicKey,
  keyEpoch: note.keyEpoch,
  version: note.version,
  updatedAt: note.updatedAt,
})

/** Between these two states the note only got new keys. Each new key counts as a version as well. */
const onlyKeyChanged = (from: Note, to: Note) =>
  (to.version ?? 0) - (from.version ?? 0) === (to.keyEpoch ?? 0) - (from.keyEpoch ?? 0)

/**
 * The same person must have encrypted the key as before. Otherwise the server
 * could answer with a key it made itself, and read what is saved next.
 */
function checkSameSender(known: Note, fresh: Note) {
  if ((known.senderPublicKey ?? null) !== (fresh.senderPublicKey ?? null)) {
    throw new DecryptionError('The key of this note comes from someone else than before')
  }
}

// Saves of one note run one after another: each needs the version the previous
// one produced.
const saveQueues = new Map<string, Promise<unknown>>()

function inOrder<T>(noteId: string, run: () => Promise<T>): Promise<T> {
  const result = (saveQueues.get(noteId) ?? Promise.resolve()).then(run)
  const settled = result.catch(() => undefined)
  saveQueues.set(noteId, settled)
  void settled.then(() => {
    if (saveQueues.get(noteId) === settled) saveQueues.delete(noteId)
  })
  return result
}

type SetNotes = (update: (state: NotesState) => Partial<NotesState>) => void

/** Changes a note in the list and, if it is the open one, there too. */
function applyToNote(set: SetNotes, id: string, changes: Partial<Note>) {
  const apply = (note: Note) => (note.id === id ? { ...note, ...changes } : note)
  set((state) => ({
    notes: state.notes.map(apply),
    selectedNote: state.selectedNote && apply(state.selectedNote),
  }))
}

export const useNotesStore = create<NotesState>((set, get) => ({
  notes: [],
  folders: [],
  tags: [],
  selectedNote: null,
  selectedFolder: null,
  selectedTag: null,
  sharedOnly: false,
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
      const [own, shared, folders, tags] = await Promise.all([
        contentService.getNotes(),
        socialService.getSharedNotes(),
        contentService.getFolders(),
        organizationService.getTags(),
      ])

      set((state) => {
        // The editor still shows the open note's text from before. Keep that
        // state, so a save based on it can't pass for one based on newer text.
        const open = state.notes.find((note) => note.id === state.selectedNote?.id)
        const notes = [...own, ...shared].map((note) =>
          open && note.id === open.id && note.version !== open.version
            ? { ...note, ...storedState(open) }
            : note
        )
        return { notes, folders, tags }
      })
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
      // The key made here, whatever the server answered
      await checkNoteKey({ ...created, ...encrypted, keyEpoch: 1, senderPublicKey: null })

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
    // A new note is the user's own: leave the "Shared with me" list
    set({ selectedNote: draft, sharedOnly: false })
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

  updateNote: async (id, updates, { overwrite = false } = {}): Promise<Note> => {
    if (!id) {
      throw new Error('Note ID is required')
    }

    const find = () => get().notes.find((note) => note.id === id)
    const currentNote = find()
    if (!currentNote) {
      throw new Error('Note not found')
    }

    // PUT /notes/:id takes only the encrypted title/content; it also records a version.
    const { title, content } = updates
    if (title !== undefined || content !== undefined) {
      await inOrder(id, async () => {
        let base = find()
        if (!base) throw new Error('Note not found')
        for (let left = 2; ; left--) {
          try {
            await checkNoteKey(base)
            const encrypted = await encryptNoteChanges(base, { title, content })
            const saved = await contentService.updateNote(
              id,
              {
                title: encrypted.title ?? base.title,
                content: encrypted.content ?? base.content,
                keyEpoch: base.keyEpoch,
                version: base.version,
                encryptionVersion: ENCRYPTION_VERSION,
              },
              { keepReplaced: overwrite }
            )
            applyToNote(set, id, {
              ...storedState(base),
              title: saved.title,
              content: saved.content,
              version: saved.version,
              updatedAt: saved.updatedAt || base.updatedAt,
              encryptionVersion: ENCRYPTION_VERSION,
            })
            return
          } catch (error) {
            const code = errorCode(error)
            if (left === 0 || (code !== 'KEY_CHANGED' && code !== 'NOTE_CHANGED')) throw error
            // A new key alone is no conflict: save again with that one. New
            // text is, unless the user chose to replace it.
            const fresh = await contentService.getNote(id)
            checkSameSender(base, fresh)
            if (!overwrite && !onlyKeyChanged(base, fresh)) throw new NoteConflictError()
            base = { ...base, ...storedState(fresh) }
          }
        }
      })
    }

    if (updates.pinned !== undefined && updates.pinned !== currentNote.pinned) {
      await socialService.togglePin(id, updates.pinned)
      applyToNote(set, id, { pinned: updates.pinned })
    }

    if (updates.folderId !== undefined && updates.folderId !== currentNote.folderId) {
      await contentService.moveNoteToFolder(id, updates.folderId)
      applyToNote(set, id, { folderId: updates.folderId })
    }

    if (updates.tags !== undefined) {
      const { tags } = updates
      const added = tags.filter((tag) => !currentNote.tags.includes(tag))
      const removed = currentNote.tags.filter((tag) => !tags.includes(tag))
      if (added.length + removed.length > 0) {
        const [addIds, removeIds] = await Promise.all([
          resolveTagIds(get, added, true),
          resolveTagIds(get, removed, false),
        ])
        await Promise.all([
          ...addIds.map((tagId) => organizationService.assignTagToNote(id, tagId)),
          ...removeIds.map((tagId) => organizationService.removeTagFromNote(id, tagId)),
        ])
        // Not on selectedNote: the editor takes tag changes from there, and
        // would drop a tag the user added while this ran
        set((state) => ({
          notes: state.notes.map((note) => (note.id === id ? { ...note, tags } : note)),
        }))
      }
    }

    return find() ?? currentNote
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
    set({ selectedFolder: id, selectedTag: null, sharedOnly: false })
  },

  selectTag: (tagName: string | null) => {
    set({ selectedTag: tagName, selectedFolder: null, sharedOnly: false })
  },

  selectShared: () => {
    set({ sharedOnly: true, selectedFolder: null, selectedTag: null })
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
    const fresh = await contentService.getNote(noteId)
    applyToNote(set, noteId, { ...storedState(fresh), permission: fresh.permission })
  },

  loadLatest: (noteId: string) =>
    inOrder(noteId, async () => {
      await get().reloadNote(noteId)
      set((state) => ({ noteReloadToken: state.noteReloadToken + 1 }))
    }),

  adoptNewKey: (noteId: string) =>
    inOrder(noteId, async () => {
      const known = get().notes.find((note) => note.id === noteId)
      if (!known) return
      const fresh = await contentService.getNote(noteId)
      checkSameSender(known, fresh)
      if (onlyKeyChanged(known, fresh)) applyToNote(set, noteId, storedState(fresh))
    }),

  refreshNote: (noteId, hasEdits) =>
    inOrder(noteId, async () => {
      const known = get().notes.find((note) => note.id === noteId)
      if (!known || hasEdits()) return 'current'
      let fresh: Note
      try {
        fresh = await contentService.getNote(noteId)
      } catch (error) {
        const gone = (error as { status?: number })?.status === 404 && isSharedWithMe(known)
        if (!gone || hasEdits()) throw error
        get().dropNote(noteId)
        return 'gone'
      }
      // The user may have started typing while the request ran
      if (hasEdits()) return 'current'
      const access = { permission: fresh.permission }
      if ((fresh.version ?? 0) <= (known.version ?? 0)) {
        if (fresh.permission !== known.permission && isSharedWithMe(known)) {
          applyToNote(set, noteId, access)
        }
        return 'current'
      }
      checkSameSender(known, fresh)
      applyToNote(set, noteId, { ...storedState(fresh), ...access })
      if (get().selectedNote?.id === noteId) {
        set((state) => ({ noteReloadToken: state.noteReloadToken + 1 }))
      }
      return 'updated'
    }),

  fetchForLive: async (noteId) => {
    const fresh = await contentService.getNote(noteId)
    const known = get().notes.find((note) => note.id === noteId)
    if (known) checkSameSender(known, fresh)
    await checkNoteKey(fresh)
    return fresh
  },

  takeLiveState: (note) => {
    applyToNote(set, note.id, { ...storedState(note), permission: note.permission })
  },

  dropNote: (noteId: string) => {
    set((state) => ({
      notes: state.notes.filter((note) => note.id !== noteId),
      selectedNote: state.selectedNote?.id === noteId ? null : state.selectedNote,
    }))
  },

  refreshLostAccess: async () => {
    const lost = new Set(await socialService.getLostAccessNoteIds())
    const changed = get().notes.filter(
      (note) => !isSharedWithMe(note) && Boolean(note.hasLostAccess) !== lost.has(note.id)
    )
    changed.forEach(({ id }) => applyToNote(set, id, { hasLostAccess: lost.has(id) }))
  },

  setNoteSharing: (noteId, sharing) => {
    applyToNote(set, noteId, sharing)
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
      await checkNoteKey(current)
      const plain = await decryptNoteWithStoredKey(version)
      const { title = '', content = '' } = await encryptNoteChanges(current, plain)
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
        const activeNotes = notes.filter((note) => !note.isTrashed && !isSharedWithMe(note))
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
      const activeNotes = notes.filter((note) => !note.isTrashed && !isSharedWithMe(note))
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
