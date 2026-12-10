import { ApiClient } from './apiClient'
import { Note, normalizeNoteResponse } from './types'

/** One entry of `GET /notes/:id/collaborators` (`{ collaborators: [...] }`). */
export interface Collaborator {
  id: string
  noteId: string
  userId: string
  email: string
  permission: string
  canEdit: boolean
  canDelete: boolean
  canShare: boolean
  canComment: boolean
  expiresAt?: string
  createdAt: string
}

interface RawCollaborator {
  id: string
  note_id: string
  user_id: string
  user_email: string
  permission: string
  can_edit: boolean
  can_delete: boolean
  can_share: boolean
  can_comment: boolean
  expires_at?: string
  created_at: string
}

function normalizeCollaborator(raw: RawCollaborator): Collaborator {
  return {
    id: raw.id,
    noteId: raw.note_id,
    userId: raw.user_id,
    email: raw.user_email,
    permission: raw.permission,
    canEdit: raw.can_edit,
    canDelete: raw.can_delete,
    canShare: raw.can_share,
    canComment: raw.can_comment,
    expiresAt: raw.expires_at,
    createdAt: raw.created_at,
  }
}

class SocialService extends ApiClient {
  // Collaboration methods
  async shareNote(
    noteId: string,
    userEmail: string,
    permission: 'read' | 'write' | 'admin' = 'read'
  ): Promise<void> {
    await this.request(`/notes/${noteId}/share`, {
      method: 'POST',
      body: JSON.stringify({ user_email: userEmail, permission }),
    })
  }

  async getCollaborators(noteId: string): Promise<Collaborator[]> {
    const response = await this.request<{ collaborators?: RawCollaborator[] }>(
      `/notes/${noteId}/collaborators`
    )
    return (response?.collaborators ?? []).map(normalizeCollaborator)
  }

  async removeCollaborator(noteId: string, userId: string): Promise<void> {
    await this.request(`/notes/${noteId}/collaborators/${userId}`, {
      method: 'DELETE',
    })
  }

  /** Notes other users shared with the current user (`{ notes: [...] }`). */
  async getSharedNotes(): Promise<Note[]> {
    const response = await this.request<{ notes?: unknown[] }>('/collaborations')
    return (response?.notes ?? []).map(normalizeNoteResponse)
  }

  // Note links methods
  async createNoteLink(
    sourceNoteId: string,
    targetNoteId: string,
    linkText?: string
  ): Promise<any> {
    return this.request(`/notes/${sourceNoteId}/links`, {
      method: 'POST',
      body: JSON.stringify({ target_note_id: targetNoteId, link_text: linkText }),
    })
  }

  async getNoteLinks(noteId: string): Promise<{ links: any[] }> {
    return this.request(`/notes/${noteId}/links`)
  }

  async getNoteBacklinks(noteId: string): Promise<{ backlinks: any[] }> {
    return this.request(`/notes/${noteId}/backlinks`)
  }

  async deleteNoteLink(noteId: string, linkId: string): Promise<void> {
    await this.request(`/notes/${noteId}/links/${linkId}`, {
      method: 'DELETE',
    })
  }

  // Share links methods
  async createShareLink(noteId: string, options: any): Promise<any> {
    return this.request(`/notes/${noteId}/share-links`, {
      method: 'POST',
      body: JSON.stringify(options),
    })
  }

  async getNoteShareLinks(noteId: string): Promise<unknown[]> {
    const response = await this.request<{ share_links?: unknown[] }>(`/notes/${noteId}/share-links`)
    return response?.share_links ?? []
  }

  async getAllShareLinks(): Promise<unknown[]> {
    const response = await this.request<{ share_links?: unknown[] }>('/share-links')
    return response?.share_links ?? []
  }

  async revokeShareLink(token: string): Promise<void> {
    await this.request(`/share-links/${token}`, {
      method: 'DELETE',
    })
  }

  async updateShareLink(token: string, options: any): Promise<any> {
    return this.request(`/share-links/${token}`, {
      method: 'PUT',
      body: JSON.stringify(options),
    })
  }

  // Pin/Lock methods
  async togglePin(noteId: string, isPinned: boolean, pinnedOrder?: number): Promise<any> {
    return this.request(`/notes/${noteId}/pin`, {
      method: 'POST',
      body: JSON.stringify({
        is_pinned: isPinned,
        pinned_order: pinnedOrder,
      }),
    })
  }

  async toggleLock(noteId: string, isLocked: boolean): Promise<any> {
    return this.request(`/notes/${noteId}/lock`, {
      method: 'POST',
      body: JSON.stringify({
        is_locked: isLocked,
      }),
    })
  }
}

export const socialService = new SocialService()
