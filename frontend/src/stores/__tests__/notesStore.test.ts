import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest'
import { useNotesStore, isDraftNoteId } from '../notesStore'
import { useUnlockStore } from '../unlockStore'
import { useSettingsStore } from '../settingsStore'
import { contentService, organizationService, socialService } from '@/services/api'
import * as encryptionUtils from '@/lib/encryption-utils'
import type { Note, Folder, Tag } from '../../types'

// Mock dependencies
vi.mock('@/services/api', () => ({
  contentService: {
    getNotes: vi.fn(),
    getFolders: vi.fn(),
    createNote: vi.fn(),
    updateNote: vi.fn(),
    deleteNote: vi.fn(),
    restoreNote: vi.fn(),
    permanentlyDeleteNote: vi.fn(),
    getTrash: vi.fn(),
    getNote: vi.fn(),
    createFolder: vi.fn(),
    deleteFolder: vi.fn(),
    moveNoteToFolder: vi.fn(),
    getNoteVersions: vi.fn(),
    getNoteVersion: vi.fn(),
    restoreNoteVersion: vi.fn(),
    deleteNoteVersion: vi.fn(),
    updateRetentionPolicy: vi.fn(),
    bulkDeleteNotes: vi.fn(),
    bulkRestoreNotes: vi.fn(),
    bulkPermanentlyDeleteNotes: vi.fn(),
    bulkMoveNotesToFolder: vi.fn(),
  },
  organizationService: {
    getTags: vi.fn(),
    createTag: vi.fn(),
    deleteTag: vi.fn(),
    assignTagToNote: vi.fn(),
    removeTagFromNote: vi.fn(),
    bulkUpdateNoteTags: vi.fn(),
  },
  socialService: {
    togglePin: vi.fn(),
    getSharedNotes: vi.fn(async () => []),
  },
  isPageUnloadAbort: (error: unknown) => (error as { code?: string })?.code === 'PAGE_UNLOAD',
}))

// Stands in for the cipher: what each field encrypts to
const { encryptText } = vi.hoisted(() => ({
  encryptText: vi.fn<(text: string) => Promise<string>>(),
}))

vi.mock('@/stores/knownNoteKeys', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/stores/knownNoteKeys')>()),
  checkNoteKey: vi.fn(async (note: { keyEpoch?: number }) => `key${note.keyEpoch}`),
  rememberOwnKey: vi.fn(),
}))
vi.mock('@/lib/encryption-utils', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/encryption-utils')>()
  return {
    ENCRYPTION_VERSION: 1,
    EncryptionLockedError: actual.EncryptionLockedError,
    DecryptionError: actual.DecryptionError,
    encryptNewNote: async (note: { title: string; content: string }) => ({
      title: await encryptText(note.title),
      content: await encryptText(note.content),
      keyEncrypted: 'note-key',
    }),
    encryptNoteChanges: vi.fn(
      async (_key: unknown, changes: { title?: string; content?: string }) => ({
        title: changes.title === undefined ? undefined : await encryptText(changes.title),
        content: changes.content === undefined ? undefined : await encryptText(changes.content),
      })
    ),
    decryptNoteWithStoredKey: vi.fn(async (note: { title: string; content: string }) => ({
      title: `dec(${note.title})`,
      content: `dec(${note.content})`,
    })),
    getStoredKey: vi.fn(() => 'mock-encryption-key'),
  }
})

describe('notesStore', () => {
  const mockUser = {
    id: '123',
    email: 'test@example.com',
    name: 'Test User',
    role: 'user' as const,
    isAdmin: false,
    mfaEnabled: false,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  }

  const mockNote: Note = {
    id: 'note-1',
    title: 'encrypted-title',
    content: 'encrypted-content',
    keyEncrypted: 'note-key',
    userId: '123',
    encrypted: true,
    encryptionVersion: 1,
    folderId: null,
    tags: [],
    pinned: false,
    isTrashed: false,
    sharedWith: [],
    isTemplate: false,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  }

  const mockFolder: Folder = {
    id: 'folder-1',
    name: 'Test Folder',
    color: '#3b82f6',
    userId: '123',
    parentId: null,
    position: 0,
    depth: 0,
    path: '/Test Folder',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  }

  const mockTag: Tag = {
    id: 'tag-1',
    name: 'test-tag',
    userId: '123',
    color: '#ff0000',
  }

  beforeEach(() => {
    // Clear store state
    useNotesStore.setState({
      notes: [],
      folders: [],
      tags: [],
      selectedNote: null,
      selectedFolder: null,
      isLoading: false,
    })

    // Clear localStorage
    localStorage.clear()

    // Reset all mocks
    vi.clearAllMocks()

    // Mock console methods to reduce noise
    vi.spyOn(console, 'log').mockImplementation(vi.fn())
    vi.spyOn(console, 'error').mockImplementation(vi.fn())
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  describe('Initial state', () => {
    it('should have correct initial state', () => {
      const state = useNotesStore.getState()
      expect(state.notes).toEqual([])
      expect(state.folders).toEqual([])
      expect(state.tags).toEqual([])
      expect(state.selectedNote).toBeNull()
      expect(state.selectedFolder).toBeNull()
      expect(state.isLoading).toBe(false)
    })

    it('should have all required methods', () => {
      const state = useNotesStore.getState()
      expect(typeof state.loadData).toBe('function')
      expect(typeof state.createNote).toBe('function')
      expect(typeof state.updateNote).toBe('function')
      expect(typeof state.deleteNote).toBe('function')
      expect(typeof state.selectNote).toBe('function')
      expect(typeof state.createFolder).toBe('function')
      expect(typeof state.deleteFolder).toBe('function')
    })
  })

  describe('loadData', () => {
    it('stores notes, folders and tags and clears isLoading', async () => {
      localStorage.setItem('user', JSON.stringify(mockUser))

      vi.mocked(contentService.getNotes).mockResolvedValue([mockNote])
      vi.mocked(contentService.getFolders).mockResolvedValue([mockFolder])
      vi.mocked(organizationService.getTags).mockResolvedValue([mockTag])

      await useNotesStore.getState().loadData()

      const state = useNotesStore.getState()
      expect(state.notes).toEqual([mockNote])
      expect(state.folders).toEqual([mockFolder])
      expect(state.tags).toEqual([mockTag])
      expect(state.isLoading).toBe(false)
    })

    it('should not load data if no user is logged in', async () => {
      await useNotesStore.getState().loadData()

      expect(contentService.getNotes).not.toHaveBeenCalled()
      expect(contentService.getFolders).not.toHaveBeenCalled()
      expect(organizationService.getTags).not.toHaveBeenCalled()
    })

    it('clears isLoading and logs when loading fails', async () => {
      localStorage.setItem('user', JSON.stringify(mockUser))

      vi.mocked(contentService.getNotes).mockRejectedValue(new Error('API error'))
      vi.mocked(contentService.getFolders).mockResolvedValue([])
      vi.mocked(organizationService.getTags).mockResolvedValue([])

      await useNotesStore.getState().loadData()

      const state = useNotesStore.getState()
      expect(state.isLoading).toBe(false)
      expect(console.error).toHaveBeenCalled()
    })

    it('is loading while the request runs and not after', async () => {
      localStorage.setItem('user', JSON.stringify(mockUser))

      let loadingDuringCall = false

      vi.mocked(contentService.getNotes).mockImplementation(async () => {
        loadingDuringCall = useNotesStore.getState().isLoading
        return [mockNote]
      })
      vi.mocked(contentService.getFolders).mockResolvedValue([])
      vi.mocked(organizationService.getTags).mockResolvedValue([])

      await useNotesStore.getState().loadData()

      expect(loadingDuringCall).toBe(true)
      expect(useNotesStore.getState().isLoading).toBe(false)
    })
  })

  describe('createNote', () => {
    beforeEach(() => {
      localStorage.setItem('user', JSON.stringify(mockUser))
    })

    it('should create a note with encryption', async () => {
      const noteInput = {
        title: 'My Note',
        content: 'Note content',
        tags: ['tag1'],
        pinned: false,
      }

      encryptText
        .mockResolvedValueOnce('encrypted-title')
        .mockResolvedValueOnce('encrypted-content')

      vi.mocked(contentService.createNote).mockResolvedValue(mockNote)
      vi.mocked(organizationService.createTag).mockResolvedValue({
        id: 'tag-id-1',
        name: 'tag1',
        color: '#3b82f6',
        userId: '123',
      })

      const createdNote = await useNotesStore.getState().createNote(noteInput)

      expect(encryptText).toHaveBeenCalledWith('My Note')
      expect(encryptText).toHaveBeenCalledWith('Note content')
      expect(contentService.createNote).toHaveBeenCalledWith({
        title: 'encrypted-title',
        content: 'encrypted-content',
        keyEncrypted: 'note-key',
        pinned: false,
        encrypted: true,
        encryptionVersion: 1,
        userId: '123',
      })
      expect(organizationService.assignTagToNote).toHaveBeenCalledWith(mockNote.id, 'tag-id-1')
      expect(contentService.moveNoteToFolder).not.toHaveBeenCalled()
      const expected = { ...mockNote, folderId: null, tags: ['tag1'] }
      expect(createdNote).toEqual(expected)
      expect(useNotesStore.getState().notes).toContainEqual(expected)
      expect(useNotesStore.getState().selectedNote).toEqual(expected)
    })

    // Regression (#806): without a key the store used to send the note in
    // plaintext. It must refuse before making any request.
    it('refuses to create a note without an encryption key', async () => {
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValueOnce(null)

      await expect(
        useNotesStore.getState().createNote({ title: 'Secret', content: 'Body' })
      ).rejects.toBeInstanceOf(encryptionUtils.EncryptionLockedError)
      expect(contentService.createNote).not.toHaveBeenCalled()
    })

    // #830: every caller gets the same unlock prompt instead of a bare error.
    it('waits for the unlock prompt, then saves the note encrypted', async () => {
      const unregister = useUnlockStore.getState().registerPrompt()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValueOnce(null)
      encryptText.mockResolvedValue('ciphertext')
      vi.mocked(contentService.createNote).mockResolvedValueOnce(mockNote)

      const pending = useNotesStore.getState().createNote({ title: 'Secret', content: 'Body' })
      await Promise.resolve()
      expect(useUnlockStore.getState().isOpen).toBe(true)
      expect(contentService.createNote).not.toHaveBeenCalled()

      useUnlockStore.getState().resolveUnlock()
      await pending

      expect(useUnlockStore.getState().isOpen).toBe(false)
      expect(contentService.createNote).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'ciphertext', content: 'ciphertext', encrypted: true })
      )
      unregister()
    })

    it('sends nothing when the unlock prompt is cancelled', async () => {
      const unregister = useUnlockStore.getState().registerPrompt()
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValueOnce(null)

      const pending = useNotesStore.getState().createNote({ title: 'Secret', content: 'Body' })
      await Promise.resolve()
      useUnlockStore.getState().cancelUnlock()

      await expect(pending).rejects.toBeInstanceOf(encryptionUtils.EncryptionLockedError)
      expect(contentService.createNote).not.toHaveBeenCalled()
      unregister()
    })

    it('does not fall back to plaintext when encryption fails', async () => {
      encryptText.mockRejectedValueOnce(new Error('sodium failure'))

      await expect(
        useNotesStore.getState().createNote({ title: 'Secret', content: 'Body' })
      ).rejects.toThrow('sodium failure')
      expect(contentService.createNote).not.toHaveBeenCalled()
    })

    // Issue #808: the editor locks input while this flag is set.
    it('sets isCreatingNote while the request runs and clears it afterwards', async () => {
      encryptText.mockResolvedValue('encrypted')
      let flagDuringRequest: boolean | undefined
      vi.mocked(contentService.createNote).mockImplementation(async () => {
        flagDuringRequest = useNotesStore.getState().isCreatingNote
        return mockNote
      })

      await useNotesStore.getState().createNote({})

      expect(flagDuringRequest).toBe(true)
      expect(useNotesStore.getState().isCreatingNote).toBe(false)
    })

    it('clears isCreatingNote when the request fails', async () => {
      encryptText.mockResolvedValue('encrypted')
      vi.mocked(contentService.createNote).mockRejectedValueOnce(new Error('network down'))

      await expect(useNotesStore.getState().createNote({})).rejects.toThrow('network down')
      expect(useNotesStore.getState().isCreatingNote).toBe(false)
    })

    // Issue #807: drafts are only stored once the user types something.
    describe('drafts', () => {
      it('openDraftNote selects an in-memory note without calling the API', () => {
        const draft = useNotesStore.getState().openDraftNote()

        expect(isDraftNoteId(draft.id)).toBe(true)
        expect(useNotesStore.getState().selectedNote).toEqual(draft)
        expect(useNotesStore.getState().notes).toEqual([])
        expect(contentService.createNote).not.toHaveBeenCalled()
        expect(encryptText).not.toHaveBeenCalled()
      })

      it('saveDraftNote creates the note once and updates it on later saves', async () => {
        encryptText.mockImplementation(async (text: string) => `enc(${text})`)
        let finishCreate: ((note: Note) => void) | undefined
        vi.mocked(contentService.createNote).mockImplementation(
          () => new Promise<Note>((resolve) => (finishCreate = resolve))
        )
        vi.mocked(contentService.updateNote).mockResolvedValue({
          ...mockNote,
          title: 'enc(Second)',
          content: 'enc(more)',
        })
        const draft = useNotesStore.getState().openDraftNote()
        const data = { tags: [], folderId: null }

        // Two autosaves overlap: the second must not create another note
        const first = useNotesStore
          .getState()
          .saveDraftNote(draft.id, { ...data, title: 'First', content: 'body' })
        const second = useNotesStore
          .getState()
          .saveDraftNote(draft.id, { ...data, title: 'Second', content: 'more' })
        await vi.waitFor(() => expect(contentService.createNote).toHaveBeenCalled())
        expect(useNotesStore.getState().isCreatingNote).toBe(false) // editor stays usable
        finishCreate?.(mockNote)
        await Promise.all([first, second])

        expect(contentService.createNote).toHaveBeenCalledTimes(1)
        expect(contentService.createNote).toHaveBeenCalledWith(
          expect.objectContaining({ title: 'enc(First)', content: 'enc(body)' })
        )
        expect(contentService.updateNote).toHaveBeenCalledWith(
          mockNote.id,
          expect.objectContaining({ title: 'enc(Second)', content: 'enc(more)' }),
          { keepReplaced: false }
        )
        expect(useNotesStore.getState().selectedNote?.id).toBe(mockNote.id)
        expect(useNotesStore.getState().notes.map((n) => n.id)).toEqual([mockNote.id])
      })

      it('keeps the current selection if the user left the draft while it saved', async () => {
        encryptText.mockResolvedValue('encrypted')
        vi.mocked(contentService.createNote).mockResolvedValue(mockNote)
        const other = { ...mockNote, id: 'note-2' }
        const draft = useNotesStore.getState().openDraftNote()
        const saving = useNotesStore
          .getState()
          .saveDraftNote(draft.id, { title: 'T', content: 'C', tags: [], folderId: null })
        useNotesStore.setState({ selectedNote: other })

        await saving

        expect(useNotesStore.getState().selectedNote).toBe(other)
        expect(useNotesStore.getState().notes.map((n) => n.id)).toContain(mockNote.id)
      })
    })

    it('should use selected folder when creating note', async () => {
      useNotesStore.setState({ selectedFolder: 'folder-1' })

      encryptText
        .mockResolvedValueOnce('encrypted-title')
        .mockResolvedValueOnce('encrypted-content')

      vi.mocked(contentService.createNote).mockResolvedValue(mockNote)

      await useNotesStore.getState().createNote({ title: 'Test', content: 'Content' })

      expect(contentService.moveNoteToFolder).toHaveBeenCalledWith(mockNote.id, 'folder-1')
    })

    it('should override folder if provided in note input', async () => {
      useNotesStore.setState({ selectedFolder: 'folder-1' })

      encryptText
        .mockResolvedValueOnce('encrypted-title')
        .mockResolvedValueOnce('encrypted-content')

      vi.mocked(contentService.createNote).mockResolvedValue(mockNote)

      await useNotesStore.getState().createNote({
        title: 'Test',
        content: 'Content',
        folderId: 'folder-2',
      })

      expect(contentService.moveNoteToFolder).toHaveBeenCalledWith(mockNote.id, 'folder-2')
    })

    it('should throw error if no user is logged in', async () => {
      localStorage.removeItem('user')

      await expect(useNotesStore.getState().createNote({ title: 'Test' })).rejects.toThrow(
        'No user logged in'
      )
    })

    it('should handle empty title and content', async () => {
      encryptText.mockResolvedValueOnce('encrypted-empty').mockResolvedValueOnce('encrypted-empty')

      vi.mocked(contentService.createNote).mockResolvedValue(mockNote)

      await useNotesStore.getState().createNote({})

      expect(encryptText).toHaveBeenCalledWith('')
      expect(encryptText).toHaveBeenCalledTimes(2)
    })
  })

  describe('updateNote', () => {
    beforeEach(() => {
      localStorage.setItem('user', JSON.stringify(mockUser))
      useNotesStore.setState({
        notes: [mockNote],
        folders: [],
        tags: [],
        selectedNote: mockNote,
        selectedFolder: null,
        isLoading: false,
      })
    })

    it('encrypts updates and refreshes local state', async () => {
      encryptText
        .mockResolvedValueOnce('encrypted-new-title')
        .mockResolvedValueOnce('encrypted-new-content')

      const updatedNote = {
        ...mockNote,
        title: 'encrypted-new-title',
        content: 'encrypted-new-content',
        pinned: true,
      }

      vi.mocked(contentService.updateNote).mockResolvedValue(updatedNote)

      const result = await useNotesStore.getState().updateNote(mockNote.id, {
        title: 'Decrypted Title',
        content: 'Decrypted Content',
        pinned: true,
      })

      expect(encryptText).toHaveBeenCalledWith('Decrypted Title')
      expect(encryptText).toHaveBeenCalledWith('Decrypted Content')
      expect(contentService.updateNote).toHaveBeenCalledWith(
        mockNote.id,
        {
          title: 'encrypted-new-title',
          content: 'encrypted-new-content',
          encryptionVersion: 1,
        },
        { keepReplaced: false }
      )
      // Pinning goes through POST /notes/:id/pin, not the note update
      expect(socialService.togglePin).toHaveBeenCalledWith(mockNote.id, true)
      expect(result).toEqual(updatedNote)
      expect(useNotesStore.getState().notes[0]).toEqual(updatedNote)
    })

    it('returns current note when no meaningful change detected', async () => {
      const payload = { ...mockNote }
      vi.mocked(contentService.updateNote).mockResolvedValue(payload)

      const result = await useNotesStore.getState().updateNote(mockNote.id, {
        encrypted: true,
      })

      expect(result).toBe(mockNote)
      // Nothing to save: no title/content change means no PUT
      expect(contentService.updateNote).not.toHaveBeenCalled()
    })
  })

  describe('note lifecycle operations', () => {
    beforeEach(() => {
      useNotesStore.setState({
        notes: [
          { ...mockNote },
          { ...mockNote, id: 'note-2', isTrashed: true, trashedAt: '2024-01-01' },
        ],
        folders: [],
        tags: [],
        selectedNote: mockNote,
        selectedFolder: null,
        isLoading: false,
      })
    })

    it('moves a note to trash', async () => {
      vi.mocked(contentService.deleteNote).mockResolvedValue(undefined as never)

      await useNotesStore.getState().moveToTrash(mockNote.id)

      const trashedNote = useNotesStore.getState().notes.find((note) => note.id === mockNote.id)
      expect(trashedNote?.isTrashed).toBe(true)
      expect(useNotesStore.getState().selectedNote).toBeNull()
    })

    it('restores a note from trash', async () => {
      vi.mocked(contentService.restoreNote).mockResolvedValue(undefined as never)

      await useNotesStore.getState().restoreFromTrash('note-2')

      const restored = useNotesStore.getState().notes.find((note) => note.id === 'note-2')
      expect(restored?.isTrashed).toBe(false)
    })
  })

  describe('note versions', () => {
    beforeEach(() => {
      useNotesStore.setState({
        notes: [mockNote],
        folders: [],
        tags: [],
        selectedNote: mockNote,
        selectedFolder: null,
        isLoading: false,
      })
    })

    it('restores a note version and updates selected note', async () => {
      const restored = { ...mockNote, title: 'restored title' }
      vi.mocked(contentService.getNoteVersion).mockResolvedValue({
        id: 'v-3',
        noteId: mockNote.id,
        title: 'old-title',
        content: 'old-content',
        keyEncrypted: 'old-key',
        createdAt: '2026-01-01',
        createdBy: '123',
        versionNumber: 3,
      })
      encryptText.mockImplementation(async (text) => `enc(${text})`)
      vi.mocked(contentService.restoreNoteVersion).mockResolvedValue('Note restored')
      vi.mocked(contentService.getNote).mockResolvedValue(restored)

      await useNotesStore.getState().restoreNoteVersion(mockNote.id, 3)

      expect(contentService.restoreNoteVersion).toHaveBeenCalledWith(mockNote.id, 3, {
        title: 'enc(dec(old-title))',
        content: 'enc(dec(old-content))',
      })
      // Encrypted again with the key the note has now, not the version's
      expect(encryptionUtils.encryptNoteChanges).toHaveBeenCalledWith(
        expect.objectContaining({ keyEncrypted: 'note-key' }),
        {
          title: 'dec(old-title)',
          content: 'dec(old-content)',
        }
      )

      expect(useNotesStore.getState().notes[0].title).toBe('restored title')
      expect(useNotesStore.getState().selectedNote?.title).toBe('restored title')
    })

    it('saves again with the new key when the note key has changed (#837)', async () => {
      const opened = { ...mockNote, keyEncrypted: 'old-key', keyEpoch: 1, version: 1 }
      const fresh = {
        ...opened,
        title: 'new-cipher',
        keyEncrypted: 'new-key',
        keyEpoch: 2,
        version: 2,
      }
      useNotesStore.setState({ notes: [opened], selectedNote: opened })
      vi.mocked(contentService.updateNote)
        .mockRejectedValueOnce(Object.assign(new Error('409'), { code: 'KEY_CHANGED' }))
        .mockImplementationOnce(async (_id, note) => ({ ...fresh, ...note }))
      vi.mocked(contentService.getNote).mockResolvedValue(fresh)

      await useNotesStore.getState().updateNote(opened.id, { content: 'typed' })

      expect(encryptionUtils.encryptNoteChanges).toHaveBeenLastCalledWith(
        expect.objectContaining({ keyEncrypted: 'new-key' }),
        expect.objectContaining({ content: 'typed' })
      )
      // The title wasn't edited, so its ciphertext under the new key is kept
      expect(contentService.updateNote).toHaveBeenLastCalledWith(
        opened.id,
        expect.objectContaining({ title: 'new-cipher', keyEpoch: 2 }),
        { keepReplaced: false }
      )
      const [note] = useNotesStore.getState().notes
      expect([note.keyEncrypted, note.keyEpoch]).toEqual(['new-key', 2])
    })

    it('makes the editor decrypt again after restoring the open note', async () => {
      useNotesStore.setState({ selectedNote: mockNote, noteReloadToken: 4 })
      vi.mocked(contentService.restoreNoteVersion).mockResolvedValue('Note restored')
      vi.mocked(contentService.getNote).mockResolvedValue({ ...mockNote, title: 'restored' })

      await useNotesStore.getState().restoreNoteVersion(mockNote.id, 3)
      expect(useNotesStore.getState().noteReloadToken).toBe(5)

      // Restoring a note that isn't open leaves the editor alone
      await useNotesStore.getState().restoreNoteVersion('other-note', 1)
      expect(useNotesStore.getState().noteReloadToken).toBe(5)
    })

    it('updates retention policy locally', async () => {
      vi.mocked(contentService.updateRetentionPolicy).mockResolvedValue(undefined as never)

      await useNotesStore.getState().updateRetentionPolicy(mockNote.id, 42)

      // Note: retentionPolicy is not part of the Note type, but the API call should succeed
      expect(contentService.updateRetentionPolicy).toHaveBeenCalledWith(mockNote.id, 42)
    })
  })

  describe('bulk and tag operations', () => {
    beforeEach(() => {
      useNotesStore.setState({
        notes: [{ ...mockNote }, { ...mockNote, id: 'note-2', tags: ['alpha'] }],
        folders: [],
        tags: [],
        selectedNote: null,
        selectedFolder: null,
        isLoading: false,
      })
    })

    it('filters by a folder or a tag, never both', () => {
      const { selectFolder, selectTag } = useNotesStore.getState()
      selectFolder('folder-x')
      selectTag('alpha')
      expect(useNotesStore.getState()).toMatchObject({ selectedTag: 'alpha', selectedFolder: null })
      selectFolder('folder-x')
      expect(useNotesStore.getState()).toMatchObject({
        selectedTag: null,
        selectedFolder: 'folder-x',
      })
      selectFolder(null)
      expect(useNotesStore.getState()).toMatchObject({ selectedTag: null, selectedFolder: null })
    })

    it('moves notes to folder and updates state', async () => {
      await useNotesStore.getState().moveNotesToFolder(['note-1', 'note-2'], 'folder-x')

      expect(contentService.bulkMoveNotesToFolder).toHaveBeenCalledWith(
        ['note-1', 'note-2'],
        'folder-x'
      )
      expect(contentService.moveNoteToFolder).not.toHaveBeenCalled()
      const notes = useNotesStore.getState().notes
      expect(notes.every((note) => note.folderId === 'folder-x')).toBe(true)
    })

    it('adds tags to selected notes', async () => {
      localStorage.setItem('user', JSON.stringify(mockUser))
      vi.mocked(organizationService.createTag).mockResolvedValue({
        id: 'tag-beta',
        name: 'beta',
        color: '#3b82f6',
        userId: '123',
      })

      await useNotesStore.getState().updateNotesTags(['note-1', 'note-2'], ['beta'], [])

      expect(organizationService.bulkUpdateNoteTags).toHaveBeenCalledWith(
        ['note-1', 'note-2'],
        ['tag-beta'],
        []
      )

      const second = useNotesStore.getState().notes.find((note) => note.id === 'note-2')
      expect(second?.tags).toEqual(expect.arrayContaining(['alpha', 'beta']))
    })

    it('removes tags from selected notes', async () => {
      useNotesStore.setState({
        tags: [{ id: 'tag-alpha', name: 'alpha', color: '#000000', userId: '123' }],
      })

      await useNotesStore.getState().updateNotesTags(['note-2'], [], ['alpha'])

      expect(organizationService.bulkUpdateNoteTags).toHaveBeenCalledWith(
        ['note-2'],
        [],
        ['tag-alpha']
      )

      const second = useNotesStore.getState().notes.find((note) => note.id === 'note-2')
      expect(second?.tags).toEqual([])
    })

    it('keeps the open note in step after bulk changes', async () => {
      useNotesStore.setState({
        selectedNote: { ...mockNote, id: 'note-2', tags: ['alpha'], folderId: 'folder-a' },
        tags: [{ id: 'tag-alpha', name: 'alpha', color: '#000000', userId: '123' }],
      })

      await useNotesStore.getState().moveNotesToFolder(['note-2'], '')
      await useNotesStore.getState().updateNotesTags(['note-2'], [], ['alpha'])

      expect(contentService.bulkMoveNotesToFolder).toHaveBeenCalledWith(['note-2'], null)
      expect(useNotesStore.getState().selectedNote).toMatchObject({ folderId: null, tags: [] })
    })

    it('makes no request when no tag resolves', async () => {
      await useNotesStore.getState().updateNotesTags(['note-1'], [], ['unknown'])
      expect(organizationService.bulkUpdateNoteTags).not.toHaveBeenCalled()
    })

    it('performs bulk delete and reloads data', async () => {
      const loadDataMock = vi.fn().mockResolvedValue(undefined)
      useNotesStore.setState((state) => ({ ...state, loadData: loadDataMock }))
      vi.mocked(contentService.bulkDeleteNotes).mockResolvedValue({
        successful: 2,
        failed: 0,
        errors: [],
      })

      const result = await useNotesStore.getState().bulkDeleteNotes(['note-1', 'note-2'])

      expect(contentService.bulkDeleteNotes).toHaveBeenCalledWith(['note-1', 'note-2'])
      expect(loadDataMock).toHaveBeenCalled()
      expect(result.successful).toBe(2)
    })

    it('performs bulk restore', async () => {
      const loadDataMock = vi.fn().mockResolvedValue(undefined)
      useNotesStore.setState((state) => ({ ...state, loadData: loadDataMock }))
      vi.mocked(contentService.bulkRestoreNotes).mockResolvedValue({
        successful: 1,
        failed: 1,
        errors: ['error'],
      })

      const outcome = await useNotesStore.getState().bulkRestoreNotes(['note-1'])
      expect(contentService.bulkRestoreNotes).toHaveBeenCalledWith(['note-1'])
      expect(outcome.failed).toBe(1)
    })

    it('performs bulk permanent delete', async () => {
      const loadDataMock = vi.fn().mockResolvedValue(undefined)
      useNotesStore.setState((state) => ({ ...state, loadData: loadDataMock }))
      vi.mocked(contentService.bulkPermanentlyDeleteNotes).mockResolvedValue({
        successful: 1,
        failed: 0,
        errors: [],
      })

      await useNotesStore.getState().bulkPermanentlyDeleteNotes(['note-2'])

      expect(contentService.bulkPermanentlyDeleteNotes).toHaveBeenCalledWith(['note-2'])
      expect(loadDataMock).toHaveBeenCalled()
    })
  })

  describe('updateNote', () => {
    beforeEach(() => {
      useNotesStore.setState({ notes: [mockNote] })
    })

    it('should update a note with encryption', async () => {
      const updates = {
        title: 'Updated Title',
        content: 'Updated Content',
      }

      encryptText
        .mockResolvedValueOnce('encrypted-updated-title')
        .mockResolvedValueOnce('encrypted-updated-content')

      const updatedNote = { ...mockNote, ...updates }
      vi.mocked(contentService.updateNote).mockResolvedValue(updatedNote)

      const result = await useNotesStore.getState().updateNote('note-1', updates)

      expect(encryptText).toHaveBeenCalledWith('Updated Title')
      expect(encryptText).toHaveBeenCalledWith('Updated Content')
      expect(contentService.updateNote).toHaveBeenCalled()
      expect(result).toEqual(updatedNote)
    })

    it('should throw error if note ID is missing', async () => {
      await expect(useNotesStore.getState().updateNote('', {})).rejects.toThrow(
        'Note ID is required'
      )
    })

    it('should throw error if note is not found', async () => {
      await expect(
        useNotesStore.getState().updateNote('non-existent', { title: 'Test' })
      ).rejects.toThrow('Note not found')
    })

    it('encrypts only the changed field, with the key of the note', async () => {
      encryptText.mockResolvedValueOnce('encrypted-updated-title')
      vi.mocked(contentService.updateNote).mockResolvedValue(mockNote)

      await useNotesStore.getState().updateNote('note-1', { title: 'Updated' })

      expect(encryptionUtils.encryptNoteChanges).toHaveBeenCalledWith(
        expect.objectContaining({ keyEncrypted: 'note-key' }),
        {
          title: 'Updated',
          content: undefined,
        }
      )
      expect(contentService.updateNote).toHaveBeenCalledWith(
        'note-1',
        {
          title: 'encrypted-updated-title',
          content: 'encrypted-content',
          encryptionVersion: 1,
        },
        { keepReplaced: false }
      )
    })

    it('pins the note in the store', async () => {
      const updates = {
        pinned: true,
      }

      const updatedNote = { ...mockNote, pinned: true }
      vi.mocked(contentService.updateNote).mockResolvedValue(updatedNote)

      await useNotesStore.getState().updateNote('note-1', updates)

      const state = useNotesStore.getState()
      expect(state.notes.find((n) => n.id === 'note-1')?.pinned).toBe(true)
      expect(socialService.togglePin).toHaveBeenCalledWith('note-1', true)
      expect(contentService.updateNote).not.toHaveBeenCalled()
    })

    it('moves the note through the folder endpoint', async () => {
      await useNotesStore.getState().updateNote('note-1', { folderId: 'folder-9' })

      expect(contentService.moveNoteToFolder).toHaveBeenCalledWith('note-1', 'folder-9')
      expect(useNotesStore.getState().notes[0].folderId).toBe('folder-9')
    })

    it('syncs tag changes through the note tag endpoints', async () => {
      useNotesStore.setState({
        notes: [{ ...mockNote, tags: ['old'] }],
        tags: [
          { id: 'tag-old', name: 'old', color: '#000000', userId: '123' },
          { id: 'tag-new', name: 'new', color: '#000000', userId: '123' },
        ],
      })

      await useNotesStore.getState().updateNote('note-1', { tags: ['new'] })

      expect(organizationService.assignTagToNote).toHaveBeenCalledWith('note-1', 'tag-new')
      expect(organizationService.removeTagFromNote).toHaveBeenCalledWith('note-1', 'tag-old')
      expect(useNotesStore.getState().notes[0].tags).toEqual(['new'])
    })

    it('should return current note if no meaningful changes', async () => {
      vi.mocked(contentService.updateNote).mockResolvedValue(mockNote)

      const result = await useNotesStore.getState().updateNote('note-1', {})

      expect(result).toEqual(mockNote)
    })
  })

  describe('deleteNote', () => {
    beforeEach(() => {
      useNotesStore.setState({ notes: [mockNote], selectedNote: mockNote })
    })

    it('deletes a note permanently', async () => {
      vi.mocked(contentService.permanentlyDeleteNote).mockResolvedValue(undefined)

      await useNotesStore.getState().deleteNote('note-1')

      expect(contentService.permanentlyDeleteNote).toHaveBeenCalledWith('note-1')
      expect(contentService.deleteNote).not.toHaveBeenCalled()
      expect(useNotesStore.getState().notes).toEqual([])
      expect(useNotesStore.getState().selectedNote).toBeNull()
    })

    it('should not clear selectedNote if deleting different note', async () => {
      const anotherNote = { ...mockNote, id: 'note-2' }
      useNotesStore.setState({ notes: [mockNote, anotherNote], selectedNote: mockNote })

      vi.mocked(contentService.permanentlyDeleteNote).mockResolvedValue(undefined)

      await useNotesStore.getState().deleteNote('note-2')

      expect(useNotesStore.getState().selectedNote).toEqual(mockNote)
    })

    it('should throw error on API failure', async () => {
      vi.mocked(contentService.permanentlyDeleteNote).mockRejectedValue(new Error('Delete failed'))

      await expect(useNotesStore.getState().deleteNote('note-1')).rejects.toThrow('Delete failed')
    })
  })

  describe('selectNote', () => {
    beforeEach(() => {
      useNotesStore.setState({ notes: [mockNote, { ...mockNote, id: 'note-2' }] })
    })

    it('should select a note by ID', () => {
      useNotesStore.getState().selectNote('note-1')

      expect(useNotesStore.getState().selectedNote).toEqual(mockNote)
      expect(localStorage.getItem('lastSeenNoteId')).toBe('note-1')
    })

    it('should deselect note when ID is null', () => {
      useNotesStore.setState({ selectedNote: mockNote })

      useNotesStore.getState().selectNote(null)

      expect(useNotesStore.getState().selectedNote).toBeNull()
    })

    it('should not update state if selecting the same note', () => {
      useNotesStore.setState({ selectedNote: mockNote })
      const stateBefore = useNotesStore.getState()

      useNotesStore.getState().selectNote('note-1')

      const stateAfter = useNotesStore.getState()
      expect(stateBefore.selectedNote).toBe(stateAfter.selectedNote)
    })

    it('should handle selecting non-existent note', () => {
      useNotesStore.getState().selectNote('non-existent')

      expect(useNotesStore.getState().selectedNote).toBeNull()
    })

    it('should not save trashed note to lastSeenNoteId', () => {
      const trashedNote = { ...mockNote, isTrashed: true }
      useNotesStore.setState({ notes: [trashedNote] })

      useNotesStore.getState().selectNote(trashedNote.id)

      expect(localStorage.getItem('lastSeenNoteId')).toBeNull()
    })
  })

  describe('createFolder', () => {
    beforeEach(() => {
      localStorage.setItem('user', JSON.stringify(mockUser))
    })

    it('adds the created folder to the store', async () => {
      const folderInput = {
        name: 'New Folder',
        parentId: null,
      }

      vi.mocked(contentService.createFolder).mockResolvedValue(mockFolder)

      const createdFolder = await useNotesStore.getState().createFolder(folderInput)

      expect(contentService.createFolder).toHaveBeenCalledWith({
        ...folderInput,
        userId: '123',
      })
      expect(createdFolder).toEqual(mockFolder)
      expect(useNotesStore.getState().folders).toContain(mockFolder)
    })

    it('should throw error if no user is logged in', async () => {
      localStorage.removeItem('user')

      await expect(useNotesStore.getState().createFolder({ name: 'Test' })).rejects.toThrow(
        'No user logged in'
      )
    })

    it('should handle API error', async () => {
      vi.mocked(contentService.createFolder).mockRejectedValue(new Error('Create folder failed'))

      await expect(useNotesStore.getState().createFolder({ name: 'Test' })).rejects.toThrow(
        'Create folder failed'
      )
    })
  })

  describe('selectFolder', () => {
    it('should select a folder by ID', () => {
      useNotesStore.getState().selectFolder('folder-1')

      expect(useNotesStore.getState().selectedFolder).toBe('folder-1')
    })

    it('should deselect folder when ID is null', () => {
      useNotesStore.setState({ selectedFolder: 'folder-1' })

      useNotesStore.getState().selectFolder(null)

      expect(useNotesStore.getState().selectedFolder).toBeNull()
    })
  })

  describe('deleteTag', () => {
    beforeEach(() => {
      const note1 = { ...mockNote, id: 'note-1', tags: ['tag1', 'tag2'] }
      const note2 = { ...mockNote, id: 'note-2', tags: ['tag1'] }
      useNotesStore.setState({ notes: [note1, note2], tags: [mockTag] })
    })

    it('should delete a tag and remove it from all notes', async () => {
      vi.mocked(organizationService.deleteTag).mockResolvedValue(undefined)

      await useNotesStore.getState().deleteTag('tag-1')

      expect(organizationService.deleteTag).toHaveBeenCalledWith('tag-1')
      expect(useNotesStore.getState().tags).toEqual([])
    })

    it('should handle API error', async () => {
      vi.mocked(organizationService.deleteTag).mockRejectedValue(new Error('Delete tag failed'))

      await expect(useNotesStore.getState().deleteTag('tag-1')).rejects.toThrow('Delete tag failed')
    })
  })

  describe('moveToTrash', () => {
    beforeEach(() => {
      useNotesStore.setState({ notes: [mockNote], selectedNote: mockNote })
    })

    it('should move note to trash', async () => {
      vi.mocked(contentService.deleteNote).mockResolvedValue(undefined)

      await useNotesStore.getState().moveToTrash('note-1')

      expect(contentService.deleteNote).toHaveBeenCalledWith('note-1')
      const note = useNotesStore.getState().notes.find((n) => n.id === 'note-1')
      expect(note?.isTrashed).toBe(true)
      expect(note?.trashedAt).toBeDefined()
    })

    it('should clear selectedNote if trashing selected note', async () => {
      vi.mocked(contentService.deleteNote).mockResolvedValue(undefined)

      await useNotesStore.getState().moveToTrash('note-1')

      expect(useNotesStore.getState().selectedNote).toBeNull()
    })
  })

  describe('restoreFromTrash', () => {
    beforeEach(() => {
      const trashedNote = { ...mockNote, isTrashed: true, trashedAt: new Date().toISOString() }
      useNotesStore.setState({ notes: [trashedNote] })
    })

    it('should restore note from trash', async () => {
      vi.mocked(contentService.restoreNote).mockResolvedValue(undefined)

      await useNotesStore.getState().restoreFromTrash('note-1')

      expect(contentService.restoreNote).toHaveBeenCalledWith('note-1')
      const note = useNotesStore.getState().notes.find((n) => n.id === 'note-1')
      expect(note?.isTrashed).toBe(false)
      expect(note?.trashedAt).toBeUndefined()
    })
  })

  describe('getTrashedNotes', () => {
    it('should get trashed notes from API', async () => {
      const trashedNote = { ...mockNote, isTrashed: true }
      vi.mocked(contentService.getTrash).mockResolvedValue([trashedNote])

      const result = await useNotesStore.getState().getTrashedNotes()

      expect(contentService.getTrash).toHaveBeenCalled()
      expect(result).toEqual([trashedNote])
    })

    it('should return empty array on error', async () => {
      vi.mocked(contentService.getTrash).mockRejectedValue(new Error('API error'))

      const result = await useNotesStore.getState().getTrashedNotes()

      expect(result).toEqual([])
    })
  })

  describe('Note Version Management', () => {
    describe('getNoteVersions', () => {
      it('should get note versions', async () => {
        const versions = [
          { id: 'v1', versionNumber: 1 },
          { id: 'v2', versionNumber: 2 },
        ]
        vi.mocked(contentService.getNoteVersions).mockResolvedValue(versions as any)

        const result = await useNotesStore.getState().getNoteVersions('note-1')

        expect(contentService.getNoteVersions).toHaveBeenCalledWith('note-1')
        expect(result).toEqual(versions)
      })

      it('should return empty array on error', async () => {
        vi.mocked(contentService.getNoteVersions).mockRejectedValue(new Error('API error'))

        const result = await useNotesStore.getState().getNoteVersions('note-1')

        expect(result).toEqual([])
      })
    })

    describe('restoreNoteVersion', () => {
      beforeEach(() => {
        useNotesStore.setState({ notes: [mockNote], selectedNote: mockNote })
      })

      it('should restore a note version', async () => {
        const restoredNote = { ...mockNote, title: 'Restored Title' }
        vi.mocked(contentService.restoreNoteVersion).mockResolvedValue('Note restored')
        vi.mocked(contentService.getNote).mockResolvedValue(restoredNote)

        await useNotesStore.getState().restoreNoteVersion('note-1', 1)

        expect(contentService.restoreNoteVersion).toHaveBeenCalledWith(
          'note-1',
          1,
          expect.objectContaining({ content: 'enc(dec(old-content))' })
        )
        expect(contentService.getNote).toHaveBeenCalledWith('note-1')
        expect(useNotesStore.getState().notes[0].title).toBe('Restored Title')
        expect(useNotesStore.getState().selectedNote?.title).toBe('Restored Title')
      })
    })

    describe('deleteNoteVersion', () => {
      it('should delete a note version', async () => {
        vi.mocked(contentService.deleteNoteVersion).mockResolvedValue(undefined)

        await useNotesStore.getState().deleteNoteVersion('note-1', 'version-1')

        expect(contentService.deleteNoteVersion).toHaveBeenCalledWith('note-1', 'version-1')
      })
    })
  })

  describe('Bulk Operations', () => {
    beforeEach(() => {
      localStorage.setItem('user', JSON.stringify(mockUser))
    })

    describe('bulkDeleteNotes', () => {
      it('should bulk delete notes', async () => {
        const result = { successful: 2, failed: 0, errors: [] }
        vi.mocked(contentService.bulkDeleteNotes).mockResolvedValue(result)
        const loadDataMock = vi.fn().mockResolvedValue(undefined)
        useNotesStore.setState((state) => ({ ...state, loadData: loadDataMock }))

        const deleteResult = await useNotesStore.getState().bulkDeleteNotes(['note-1', 'note-2'])

        expect(contentService.bulkDeleteNotes).toHaveBeenCalledWith(['note-1', 'note-2'])
        expect(deleteResult).toEqual(result)
        expect(loadDataMock).toHaveBeenCalled()
      })

      it('should handle bulk delete errors', async () => {
        vi.mocked(contentService.bulkDeleteNotes).mockRejectedValue(new Error('Bulk delete failed'))

        await expect(
          useNotesStore.getState().bulkDeleteNotes(['note-1', 'note-2'])
        ).rejects.toThrow('Bulk delete failed')
      })
    })

    describe('bulkRestoreNotes', () => {
      it('should bulk restore notes', async () => {
        const result = { successful: 2, failed: 0, errors: [] }
        vi.mocked(contentService.bulkRestoreNotes).mockResolvedValue(result)
        vi.mocked(contentService.getNotes).mockResolvedValue([])
        vi.mocked(contentService.getFolders).mockResolvedValue([])
        vi.mocked(organizationService.getTags).mockResolvedValue([])

        const restoreResult = await useNotesStore.getState().bulkRestoreNotes(['note-1', 'note-2'])

        expect(contentService.bulkRestoreNotes).toHaveBeenCalledWith(['note-1', 'note-2'])
        expect(restoreResult).toEqual(result)
      })
    })

    describe('bulkPermanentlyDeleteNotes', () => {
      it('should bulk permanently delete notes', async () => {
        const result = { successful: 2, failed: 0, errors: [] }
        vi.mocked(contentService.bulkPermanentlyDeleteNotes).mockResolvedValue(result)
        vi.mocked(contentService.getNotes).mockResolvedValue([])
        vi.mocked(contentService.getFolders).mockResolvedValue([])
        vi.mocked(organizationService.getTags).mockResolvedValue([])

        const deleteResult = await useNotesStore
          .getState()
          .bulkPermanentlyDeleteNotes(['note-1', 'note-2'])

        expect(contentService.bulkPermanentlyDeleteNotes).toHaveBeenCalledWith(['note-1', 'note-2'])
        expect(deleteResult).toEqual(result)
      })
    })

    describe('moveNotesToFolder', () => {
      beforeEach(() => {
        const note1 = { ...mockNote, id: 'note-1', folderId: null }
        const note2 = { ...mockNote, id: 'note-2', folderId: null }
        useNotesStore.setState({ notes: [note1, note2] })
      })

      it('should move notes to a folder', async () => {
        await useNotesStore.getState().moveNotesToFolder(['note-1', 'note-2'], 'folder-1')

        expect(contentService.bulkMoveNotesToFolder).toHaveBeenCalledTimes(1)
        expect(contentService.bulkMoveNotesToFolder).toHaveBeenCalledWith(
          ['note-1', 'note-2'],
          'folder-1'
        )
        expect(useNotesStore.getState().notes[0].folderId).toBe('folder-1')
        expect(useNotesStore.getState().notes[1].folderId).toBe('folder-1')
      })
    })

    describe('addTagsToNotes', () => {
      beforeEach(() => {
        const note1 = { ...mockNote, id: 'note-1', tags: ['existing'] }
        const note2 = { ...mockNote, id: 'note-2', tags: [] }
        useNotesStore.setState({
          notes: [note1, note2],
          tags: [
            { id: 'tag-existing', name: 'existing', color: '#000000', userId: '123' },
            { id: 'tag-new', name: 'new-tag', color: '#000000', userId: '123' },
          ],
        })
      })

      it('should add tags to notes', async () => {
        await useNotesStore.getState().updateNotesTags(['note-1', 'note-2'], ['new-tag'], [])

        expect(organizationService.bulkUpdateNoteTags).toHaveBeenCalledWith(
          ['note-1', 'note-2'],
          ['tag-new'],
          []
        )
        expect(organizationService.createTag).not.toHaveBeenCalled()
        expect(useNotesStore.getState().notes[0].tags).toContain('new-tag')
        expect(useNotesStore.getState().notes[1].tags).toContain('new-tag')
      })

      it('should not duplicate existing tags', async () => {
        await useNotesStore.getState().updateNotesTags(['note-1'], ['existing'], [])

        const tags = useNotesStore.getState().notes[0].tags
        expect(tags.filter((t) => t === 'existing')).toHaveLength(1)
      })
    })

    describe('removeTagsFromNotes', () => {
      beforeEach(() => {
        const note1 = { ...mockNote, id: 'note-1', tags: ['tag1', 'tag2'] }
        const note2 = { ...mockNote, id: 'note-2', tags: ['tag1'] }
        useNotesStore.setState({
          notes: [note1, note2],
          tags: [{ id: 'tag-1', name: 'tag1', color: '#000000', userId: '123' }],
        })
      })

      it('should remove tags from notes', async () => {
        await useNotesStore.getState().updateNotesTags(['note-1', 'note-2'], [], ['tag1'])

        expect(organizationService.bulkUpdateNoteTags).toHaveBeenCalledWith(
          ['note-1', 'note-2'],
          [],
          ['tag-1']
        )
        expect(useNotesStore.getState().notes[0].tags).not.toContain('tag1')
        expect(useNotesStore.getState().notes[1].tags).not.toContain('tag1')
      })
    })
  })

  describe('updateRetentionPolicy', () => {
    beforeEach(() => {
      useNotesStore.setState({ notes: [mockNote] })
    })

    it('should update note retention policy', async () => {
      vi.mocked(contentService.updateRetentionPolicy).mockResolvedValue(undefined)

      await useNotesStore.getState().updateRetentionPolicy('note-1', 30)

      expect(contentService.updateRetentionPolicy).toHaveBeenCalledWith('note-1', 30)
      // Note: retentionPolicy is not part of the Note type in the actual implementation,
      // but the store adds it dynamically during the update. This test verifies the API call.
    })
  })

  describe('emptyTrash', () => {
    const trashed = (n: number) =>
      Array.from({ length: n }, (_, i) => ({ ...mockNote, id: `trashed-${i}`, isTrashed: true }))

    it('deletes a trash of 150 notes, loaded or not, with one bulk request', async () => {
      vi.mocked(contentService.getTrash).mockResolvedValue(trashed(150))
      vi.mocked(contentService.bulkPermanentlyDeleteNotes).mockResolvedValue({
        successful: 150,
        failed: 0,
        errors: [],
      })
      useNotesStore.setState({ notes: [{ ...mockNote, id: 'kept' }, ...trashed(2)] })

      await useNotesStore.getState().emptyTrash()

      expect(contentService.bulkPermanentlyDeleteNotes).toHaveBeenCalledTimes(1)
      expect(vi.mocked(contentService.bulkPermanentlyDeleteNotes).mock.calls[0][0]).toHaveLength(
        150
      )
      expect(contentService.permanentlyDeleteNote).not.toHaveBeenCalled()
      expect(useNotesStore.getState().notes.map((n) => n.id)).toEqual(['kept'])
    })

    it('sends no request when the trash is empty', async () => {
      vi.mocked(contentService.getTrash).mockResolvedValue([])

      await useNotesStore.getState().emptyTrash()

      expect(contentService.bulkPermanentlyDeleteNotes).not.toHaveBeenCalled()
    })

    it('rejects and keeps the trashed notes when the server deletes only some', async () => {
      vi.mocked(contentService.getTrash).mockResolvedValue(trashed(3))
      vi.mocked(contentService.bulkPermanentlyDeleteNotes).mockResolvedValue({
        successful: 2,
        failed: 1,
        errors: [],
      })
      useNotesStore.setState({ notes: trashed(3) })

      await expect(useNotesStore.getState().emptyTrash()).rejects.toThrow(
        '1 of 3 notes were not deleted'
      )
      expect(useNotesStore.getState().notes).toHaveLength(3)
    })
  })

  describe('initializeDefaultNote', () => {
    const at = (id: string, updatedAt: string, extra: Partial<Note> = {}): Note => ({
      ...mockNote,
      id,
      updatedAt,
      ...extra,
    })
    const notes = [
      at('old', '2026-01-01T00:00:00Z'),
      at('newest', '2026-03-01T00:00:00Z'),
      at('trashed', '2026-04-01T00:00:00Z', { isTrashed: true }),
    ]
    const start = async (behavior: 'last-seen' | 'new-note') => {
      useSettingsStore.setState({
        settings: { ...useSettingsStore.getState().settings, defaultNoteBehavior: behavior },
      })
      useNotesStore.setState({ notes })
      await useNotesStore.getState().initializeDefaultNote()
      return useNotesStore.getState().selectedNote
    }

    beforeEach(() => {
      localStorage.setItem('user', JSON.stringify(mockUser))
    })

    it('opens the last note viewed', async () => {
      localStorage.setItem('lastSeenNoteId', 'old')
      expect((await start('last-seen'))?.id).toBe('old')
    })

    it('opens the newest note when the last one viewed is gone or trashed', async () => {
      localStorage.setItem('lastSeenNoteId', 'trashed')
      expect((await start('last-seen'))?.id).toBe('newest')
      expect(localStorage.getItem('lastSeenNoteId')).toBe('newest')
    })

    it('opens an unsaved draft when set to a new note', async () => {
      const selected = await start('new-note')
      expect(selected && isDraftNoteId(selected.id)).toBe(true)
      expect(contentService.createNote).not.toHaveBeenCalled()
    })

    it('keeps a note that is already open', async () => {
      useNotesStore.setState({ selectedNote: notes[0] })
      expect((await start('new-note'))?.id).toBe('old')
    })

    it('does nothing when signed out', async () => {
      localStorage.removeItem('user')
      expect(await start('last-seen')).toBeNull()
    })
  })

  describe('togglePin', () => {
    it('pins through the pin endpoint and keeps the order', async () => {
      vi.mocked(socialService.togglePin).mockResolvedValue(undefined as never)
      useNotesStore.setState({ notes: [mockNote] })

      await useNotesStore.getState().togglePin('note-1', true, 2)

      expect(socialService.togglePin).toHaveBeenCalledWith('note-1', true, 2)
      expect(useNotesStore.getState().notes[0]).toMatchObject({ pinned: true, pinnedOrder: 2 })
    })

    it('leaves the note alone when the request fails', async () => {
      vi.mocked(socialService.togglePin).mockRejectedValue(new Error('offline'))
      useNotesStore.setState({ notes: [mockNote] })

      await expect(useNotesStore.getState().togglePin('note-1', true)).rejects.toThrow('offline')
      expect(useNotesStore.getState().notes[0].pinned).toBe(false)
    })
  })

  describe('deleting a folder or tag', () => {
    it("moves the folder's notes, open note included, to the root", async () => {
      vi.mocked(contentService.deleteFolder).mockResolvedValue(undefined)
      const inFolder = { ...mockNote, folderId: 'folder-1' }
      useNotesStore.setState({
        notes: [inFolder, { ...mockNote, id: 'elsewhere', folderId: 'folder-2' }],
        folders: [mockFolder],
        selectedNote: inFolder,
        selectedFolder: 'folder-1',
      })

      await useNotesStore.getState().deleteFolder('folder-1')

      const state = useNotesStore.getState()
      expect(state.notes.map((n) => n.folderId)).toEqual([null, 'folder-2'])
      expect(state.selectedNote?.folderId).toBeNull()
      expect(state.folders).toEqual([])
      expect(state.selectedFolder).toBeNull()
    })

    it('removes a deleted tag from the open note too', async () => {
      vi.mocked(organizationService.deleteTag).mockResolvedValue(undefined)
      const tagged = { ...mockNote, tags: ['test-tag', 'keep'] }
      useNotesStore.setState({ notes: [tagged], tags: [mockTag], selectedNote: tagged })

      await useNotesStore.getState().deleteTag('tag-1')

      expect(useNotesStore.getState().notes[0].tags).toEqual(['keep'])
      expect(useNotesStore.getState().selectedNote?.tags).toEqual(['keep'])
    })

    it('adds a created tag to the store', async () => {
      localStorage.setItem('user', JSON.stringify(mockUser))
      vi.mocked(organizationService.createTag).mockResolvedValue(mockTag)

      await useNotesStore.getState().createTag({ name: 'test-tag' })

      expect(organizationService.createTag).toHaveBeenCalledWith({
        name: 'test-tag',
        userId: '123',
      })
      expect(useNotesStore.getState().tags).toEqual([mockTag])
    })
  })
})
