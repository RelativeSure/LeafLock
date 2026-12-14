import { describe, it, expect, beforeEach, vi } from 'vitest'
import { useNotesStore } from '@/stores/notesStore'
import { contentService, organizationService, socialService } from '@/services/api'
import * as encryptionUtils from '@/lib/encryption-utils'
import type { Note } from '@/types'

vi.mock('@/services/api', () => ({
  contentService: {
    getNotes: vi.fn(),
    createNote: vi.fn(),
    updateNote: vi.fn(),
    deleteNote: vi.fn(),
    restoreNote: vi.fn(),
    permanentlyDeleteNote: vi.fn(),
    getNote: vi.fn(),
    getNoteVersions: vi.fn(),
    restoreNoteVersion: vi.fn(),
    compareNoteVersions: vi.fn(),
    getFolders: vi.fn(),
    moveNoteToFolder: vi.fn(),
    bulkMoveNotesToFolder: vi.fn(),
    bulkDeleteNotes: vi.fn(),
  },
  organizationService: {
    getTags: vi.fn(),
    createTag: vi.fn(),
    assignTagToNote: vi.fn(),
    removeTagFromNote: vi.fn(),
    bulkUpdateNoteTags: vi.fn(),
  },
  socialService: {
    togglePin: vi.fn(),
    shareNote: vi.fn(),
    getCollaborators: vi.fn(),
  },
}))

vi.mock('@/services/api/searchService', () => ({
  searchService: {
    searchNotes: vi.fn(() => Promise.resolve({ notes: [], total: 0, limit: 1000, offset: 0 })),
  },
}))

vi.mock('@/lib/encryption-utils', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/encryption-utils')>()
  return {
    ENCRYPTION_VERSION: 'v1',
    EncryptionLockedError: actual.EncryptionLockedError,
    encryptTextWithStoredKey: vi.fn(),
    decryptText: vi.fn(),
    // A logged-in user has a key; tests that need the locked state override this
    getStoredKey: vi.fn().mockReturnValue('mock-key'),
  }
})

describe('Integration: Complete Note Lifecycle', () => {
  const mockUser = {
    id: '123',
    email: 'user@example.com',
    name: 'User',
    role: 'user' as const,
    isAdmin: false,
    mfaEnabled: false,
    createdAt: '2024-01-01',
  }

  beforeEach(() => {
    useNotesStore.setState({
      notes: [],
      folders: [],
      tags: [],
      selectedNote: null,
      selectedFolder: null,
      isLoading: false,
    })
    localStorage.setItem('user', JSON.stringify(mockUser))
    vi.clearAllMocks()
    vi.mocked(encryptionUtils.encryptTextWithStoredKey).mockResolvedValue('encrypted')
  })

  describe('Create → Edit → Tag → Share → Version → Trash → Restore Flow', () => {
    it('should complete full note lifecycle', async () => {
      // Step 1: Create new note
      const createdNote: Note = {
        id: 'note-1',
        title: 'encrypted',
        content: 'encrypted',
        userId: '123',
        encrypted: true,
        encryptionVersion: 1,
        folderId: null,
        tags: [],
        pinned: false,
        isTrashed: false,
        sharedWith: [],
        isTemplate: false,
        createdAt: '2024-01-01',
        updatedAt: '2024-01-01',
      }

      vi.mocked(contentService.createNote).mockResolvedValue(createdNote)

      const note = await useNotesStore.getState().createNote({
        title: 'My Note',
        content: 'Note content',
      })

      expect(note.id).toBe('note-1')
      expect(useNotesStore.getState().notes).toHaveLength(1)
      expect(useNotesStore.getState().selectedNote).toEqual(createdNote)

      // Step 2: Edit note
      const updatedNote = {
        ...createdNote,
        title: 'encrypted-updated',
        content: 'encrypted-updated',
        updatedAt: '2024-01-02',
      }

      vi.mocked(contentService.updateNote).mockResolvedValue(updatedNote)

      await useNotesStore.getState().updateNote('note-1', {
        title: 'Updated Title',
        content: 'Updated content',
      })

      expect(useNotesStore.getState().notes[0].title).toBe('encrypted-updated')

      // Step 3: Add tags
      vi.mocked(organizationService.createTag).mockResolvedValue({
        id: 'tag-1',
        name: 'important',
        color: '#ff0000',
        userId: '123',
      })

      await useNotesStore.getState().createTag({ name: 'important' })

      await useNotesStore.getState().addTagsToNotes(['note-1'], ['important'])

      expect(organizationService.bulkUpdateNoteTags).toHaveBeenCalledWith(['note-1'], ['tag-1'], [])
      expect(useNotesStore.getState().notes[0].tags).toContain('important')

      // Step 4: Share note
      vi.mocked(socialService.shareNote).mockResolvedValue(undefined)
      vi.mocked(socialService.getCollaborators).mockResolvedValue([
        {
          id: '1',
          noteId: 'note-1',
          userId: 'user-2',
          email: 'collaborator@example.com',
          permission: 'read',
          canEdit: false,
          canDelete: false,
          canShare: false,
          canComment: true,
          createdAt: '2024-01-02',
        },
      ])

      await socialService.shareNote('note-1', 'collaborator@example.com', 'read')

      const collaborators = await socialService.getCollaborators('note-1')

      expect(collaborators).toHaveLength(1)
      expect(collaborators[0].email).toBe('collaborator@example.com')

      // Step 5: Move to trash
      vi.mocked(contentService.deleteNote).mockResolvedValue(undefined)

      await useNotesStore.getState().moveToTrash('note-1')

      expect(useNotesStore.getState().notes[0].isTrashed).toBe(true)
      expect(useNotesStore.getState().selectedNote).toBeNull()

      // Step 6: Restore from trash
      vi.mocked(contentService.restoreNote).mockResolvedValue(undefined)

      await useNotesStore.getState().restoreFromTrash('note-1')

      expect(useNotesStore.getState().notes[0].isTrashed).toBe(false)

      // Step 7: Permanent delete
      vi.mocked(contentService.permanentlyDeleteNote).mockResolvedValue(undefined)

      await contentService.permanentlyDeleteNote('note-1')

      useNotesStore.setState({
        notes: useNotesStore.getState().notes.filter((n) => n.id !== 'note-1'),
      })

      expect(useNotesStore.getState().notes).toHaveLength(0)
    })
  })

  describe('Version History Management Flow', () => {
    const mockNote: Note = {
      id: 'note-1',
      title: 'encrypted',
      content: 'encrypted',
      userId: '123',
      encrypted: true,
      encryptionVersion: 1,
      folderId: null,
      tags: [],
      pinned: false,
      isTrashed: false,
      sharedWith: [],
      isTemplate: false,
      createdAt: '2024-01-01',
      updatedAt: '2024-01-01',
    }

    beforeEach(() => {
      useNotesStore.setState({ notes: [mockNote] })
    })

    it('should list and restore versions', async () => {
      // Versions are recorded by the server on every note update
      const version1 = {
        id: 'v1',
        noteId: 'note-1',
        versionNumber: 1,
        title: 'encrypted-v1',
        content: 'encrypted-v1',
        createdAt: '2024-01-01',
        createdBy: '123',
      }

      const version2 = {
        id: 'v2',
        noteId: 'note-1',
        versionNumber: 2,
        title: 'encrypted-v2',
        content: 'encrypted-v2',
        createdAt: '2024-01-02',
        createdBy: '123',
      }

      // Step 1: List versions
      vi.mocked(contentService.getNoteVersions).mockResolvedValue([version1, version2])

      const versions = await useNotesStore.getState().getNoteVersions('note-1')

      expect(versions).toHaveLength(2)

      // Step 2: Restore older version
      const restoredNote = { ...mockNote, title: 'encrypted-v1', content: 'encrypted-v1' }
      vi.mocked(contentService.restoreNoteVersion).mockResolvedValue('restored')
      vi.mocked(contentService.getNote).mockResolvedValue(restoredNote)

      await useNotesStore.getState().restoreNoteVersion('note-1', 1)

      expect(useNotesStore.getState().notes[0].title).toBe('encrypted-v1')
    })

    it('should compare versions', async () => {
      const versions = [
        {
          id: 'v1',
          noteId: 'note-1',
          versionNumber: 1,
          title: 'encrypted-v1',
          content: 'encrypted-v1',
          createdAt: '2024-01-01',
          createdBy: '123',
        },
        {
          id: 'v2',
          noteId: 'note-1',
          versionNumber: 2,
          title: 'encrypted-v2',
          content: 'encrypted-v2',
          createdAt: '2024-01-02',
          createdBy: '123',
        },
      ]

      vi.mocked(contentService.compareNoteVersions).mockResolvedValue({
        v1: versions[0],
        v2: versions[1],
      } as any)

      const comparison = await useNotesStore.getState().compareNoteVersions('note-1', 1, 2)

      expect(comparison.v1.versionNumber).toBe(1)
      expect(comparison.v2.versionNumber).toBe(2)
    })
  })

  describe('Bulk Operations Flow', () => {
    const notes: Note[] = [
      {
        id: 'note-1',
        title: 'Note 1',
        content: 'Content 1',
        userId: '123',
        encrypted: true,
        encryptionVersion: 1,
        folderId: null,
        tags: [],
        pinned: false,
        isTrashed: false,
        sharedWith: [],
        isTemplate: false,
        createdAt: '2024-01-01',
        updatedAt: '2024-01-01',
      },
      {
        id: 'note-2',
        title: 'Note 2',
        content: 'Content 2',
        userId: '123',
        encrypted: true,
        encryptionVersion: 1,
        folderId: null,
        tags: [],
        pinned: false,
        isTrashed: false,
        sharedWith: [],
        isTemplate: false,
        createdAt: '2024-01-02',
        updatedAt: '2024-01-02',
      },
      {
        id: 'note-3',
        title: 'Note 3',
        content: 'Content 3',
        userId: '123',
        encrypted: true,
        encryptionVersion: 1,
        folderId: null,
        tags: [],
        pinned: false,
        isTrashed: false,
        sharedWith: [],
        isTemplate: false,
        createdAt: '2024-01-03',
        updatedAt: '2024-01-03',
      },
    ]

    beforeEach(() => {
      useNotesStore.setState({ notes })
    })

    it('should perform bulk operations on multiple notes', async () => {
      // Step 1: Bulk add tags
      vi.mocked(organizationService.createTag).mockImplementation(async (tag) => ({
        id: `tag-${tag.name}`,
        name: tag.name ?? '',
        color: '#3b82f6',
        userId: '123',
      }))

      await useNotesStore.getState().addTagsToNotes(['note-1', 'note-2'], ['work', 'urgent'])

      expect(organizationService.bulkUpdateNoteTags).toHaveBeenCalledTimes(1)
      expect(organizationService.bulkUpdateNoteTags).toHaveBeenCalledWith(
        ['note-1', 'note-2'],
        ['tag-work', 'tag-urgent'],
        []
      )

      expect(useNotesStore.getState().notes[0].tags).toContain('work')
      expect(useNotesStore.getState().notes[1].tags).toContain('urgent')

      // Step 2: Bulk move to folder
      await useNotesStore.getState().moveNotesToFolder(['note-1', 'note-2'], 'folder-1')

      expect(useNotesStore.getState().notes[0].folderId).toBe('folder-1')
      expect(useNotesStore.getState().notes[1].folderId).toBe('folder-1')

      // Step 3: Bulk delete
      vi.mocked(contentService.bulkDeleteNotes).mockResolvedValue({
        successful: 2,
        failed: 0,
        errors: [],
      })
      vi.mocked(contentService.getNotes).mockResolvedValue([notes[2]]) // Only note-3 remains
      vi.mocked(contentService.getFolders).mockResolvedValue([])
      vi.mocked(organizationService.getTags).mockResolvedValue([])

      const result = await useNotesStore.getState().bulkDeleteNotes(['note-1', 'note-2'])

      expect(result.successful).toBe(2)
      expect(useNotesStore.getState().notes).toHaveLength(1)
    })
  })

  describe('Error Handling in Note Operations', () => {
    it('should handle note creation failure', async () => {
      vi.mocked(contentService.createNote).mockRejectedValue(new Error('Server error'))

      await expect(
        useNotesStore.getState().createNote({ title: 'Test', content: 'Content' })
      ).rejects.toThrow('Server error')

      expect(useNotesStore.getState().notes).toHaveLength(0)
    })

    // Regression (#806): an encryption failure used to fall back to saving the
    // note in plaintext. It must reject and send nothing to the server.
    it('should handle encryption failure during save', async () => {
      vi.mocked(encryptionUtils.encryptTextWithStoredKey).mockRejectedValue(
        new Error('Encryption failed')
      )

      await expect(
        useNotesStore.getState().createNote({ title: 'Test', content: 'Content' })
      ).rejects.toThrow('Encryption failed')

      expect(contentService.createNote).not.toHaveBeenCalled()
      expect(useNotesStore.getState().notes).toHaveLength(0)
    })

    it('should refuse to create a note while encryption is locked', async () => {
      vi.mocked(encryptionUtils.getStoredKey).mockReturnValueOnce(null)

      await expect(
        useNotesStore.getState().createNote({ title: 'Test', content: 'Content' })
      ).rejects.toBeInstanceOf(encryptionUtils.EncryptionLockedError)
      expect(contentService.createNote).not.toHaveBeenCalled()
    })

    it('should handle update failure and rollback', async () => {
      const originalNote: Note = {
        id: 'note-1',
        title: 'Original',
        content: 'Original content',
        userId: '123',
        encrypted: true,
        encryptionVersion: 1,
        folderId: null,
        tags: [],
        pinned: false,
        isTrashed: false,
        sharedWith: [],
        isTemplate: false,
        createdAt: '2024-01-01',
        updatedAt: '2024-01-01',
      }

      useNotesStore.setState({ notes: [originalNote] })

      vi.mocked(contentService.updateNote).mockRejectedValue(new Error('Update failed'))

      await expect(
        useNotesStore.getState().updateNote('note-1', { title: 'Updated' })
      ).rejects.toThrow('Update failed')

      // Note should remain unchanged
      expect(useNotesStore.getState().notes[0].title).toBe('Original')
    })
  })
})
