import { describe, it, expect, beforeEach, vi } from 'vitest'

vi.mock('@/lib/config', () => ({
  config: {
    apiUrl: 'http://localhost:8080/api/v1',
  },
}))

const setupSocialService = async () => {
  const module = await import('../socialService')
  const requestSpy = vi.spyOn(module.socialService as any, 'request')
  return { socialService: module.socialService, requestSpy }
}

describe('socialService', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.clearAllMocks()
  })

  describe('collaboration', () => {
    it('retrieves collaborators for a note', async () => {
      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({
        collaborators: [
          {
            id: '1',
            note_id: 'note-1',
            user_id: 'user-1',
            user_email: 'user1@example.com',
            permission: 'read',
            can_edit: false,
            can_delete: false,
            can_share: false,
            can_comment: true,
            created_at: '2024-01-01T00:00:00Z',
          },
        ],
      })

      const result = await socialService.getCollaborators('note-1')

      expect(requestSpy).toHaveBeenCalledWith('/notes/note-1/collaborators')
      expect(result).toEqual([
        {
          id: '1',
          noteId: 'note-1',
          userId: 'user-1',
          email: 'user1@example.com',
          permission: 'read',
          canEdit: false,
          canDelete: false,
          canShare: false,
          canComment: true,
          expiresAt: undefined,
          createdAt: '2024-01-01T00:00:00Z',
        },
      ])
    })

    it('shares a note with provided user email and permission', async () => {
      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({})

      await socialService.shareNote('note-1', 'user@example.com', 'write')

      expect(requestSpy).toHaveBeenCalledWith(
        '/notes/note-1/share',
        expect.objectContaining({
          method: 'POST',
          body: JSON.stringify({ user_email: 'user@example.com', permission: 'write' }),
        })
      )
    })

    it('shares a note with default read permission', async () => {
      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({})

      await socialService.shareNote('note-1', 'user@example.com')

      expect(requestSpy).toHaveBeenCalledWith(
        '/notes/note-1/share',
        expect.objectContaining({
          method: 'POST',
          body: JSON.stringify({ user_email: 'user@example.com', permission: 'read' }),
        })
      )
    })

    it('removes a collaborator from a note', async () => {
      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({})

      await socialService.removeCollaborator('note-1', 'user-123')

      expect(requestSpy).toHaveBeenCalledWith(
        '/notes/note-1/collaborators/user-123',
        expect.objectContaining({
          method: 'DELETE',
        })
      )
    })

    it('retrieves shared notes', async () => {
      const sharedNotes = [
        { id: 'note-1', title: 'Shared Note 1' },
        { id: 'note-2', title: 'Shared Note 2' },
      ]

      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({ notes: sharedNotes })

      const result = await socialService.getSharedNotes()

      expect(requestSpy).toHaveBeenCalledWith('/collaborations')
      expect(result.map((note) => note.id)).toEqual(['note-1', 'note-2'])
    })
  })

  describe('share links', () => {
    it('creates a share link for a note', async () => {
      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({ id: 'link-1' })
      const body = {
        token: 'token',
        key_encrypted: 'key',
        owner_link_encrypted: 'link',
        key_epoch: 1,
        expires_in: '7d',
      }

      const link = await socialService.createShareLink('note-1', body)

      expect(requestSpy).toHaveBeenCalledWith(
        '/notes/note-1/share-links',
        expect.objectContaining({
          method: 'POST',
          body: JSON.stringify(body),
        })
      )
      expect(link).toEqual({ id: 'link-1' })
    })

    it('retrieves share links for a note', async () => {
      const shareLinks = [
        { token: 'token-1', expiresAt: '2025-01-01' },
        { token: 'token-2', expiresAt: '2025-02-01' },
      ]

      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({ share_links: shareLinks })

      const result = await socialService.getNoteShareLinks('note-1')

      expect(requestSpy).toHaveBeenCalledWith('/notes/note-1/share-links')
      expect(result).toEqual(shareLinks)
    })

    it('retrieves all share links', async () => {
      const allShareLinks = [
        { token: 'token-1', noteId: 'note-1' },
        { token: 'token-2', noteId: 'note-2' },
      ]

      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({ share_links: allShareLinks })

      const result = await socialService.getAllShareLinks()

      expect(requestSpy).toHaveBeenCalledWith('/share-links')
      expect(result).toEqual(allShareLinks)
    })

    it('revokes a share link', async () => {
      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({})

      await socialService.revokeShareLink('link-1')

      expect(requestSpy).toHaveBeenCalledWith(
        '/share-links/link-1/revoke',
        expect.objectContaining({ method: 'POST' })
      )
    })

    it('opens a shared note, sending a password only in the body', async () => {
      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({})

      await socialService.getSharedNote('tok')
      expect(requestSpy.mock.lastCall?.[0]).toBe('/share/tok')
      expect(requestSpy).not.toHaveBeenCalledWith(
        '/share/tok',
        expect.objectContaining({ method: 'POST' })
      )

      await socialService.getSharedNote('tok', 'blåbær')
      expect(requestSpy).toHaveBeenLastCalledWith(
        '/share/tok',
        expect.objectContaining({ method: 'POST', body: JSON.stringify({ password: 'blåbær' }) })
      )
    })

    it('updates a share link', async () => {
      const { socialService, requestSpy } = await setupSocialService()
      requestSpy.mockResolvedValue({ message: 'Share link updated successfully' })

      const result = await socialService.updateShareLink('link-1', { expires_in: '30d' })

      expect(requestSpy).toHaveBeenCalledWith(
        '/share-links/link-1',
        expect.objectContaining({
          method: 'PUT',
          body: JSON.stringify({ expires_in: '30d' }),
        })
      )
      expect(result).toEqual({ message: 'Share link updated successfully' })
    })
  })
})
