import { ApiClient } from './apiClient'
import {
  CreateShareLinkOptions,
  Note,
  ShareLink,
  UpdateShareLinkOptions,
  normalizeNoteResponse,
} from './types'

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

  // Share links methods
  async createShareLink(noteId: string, options: CreateShareLinkOptions): Promise<ShareLink> {
    return this.request<ShareLink>(`/notes/${noteId}/share-links`, {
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

  // Links are addressed by ID: the server keeps only a hash of the token (#874)
  async revokeShareLink(linkId: string): Promise<void> {
    await this.request(`/share-links/${linkId}`, {
      method: 'DELETE',
    })
  }

  async updateShareLink(
    linkId: string,
    options: UpdateShareLinkOptions
  ): Promise<{ message: string }> {
    return this.request<{ message: string }>(`/share-links/${linkId}`, {
      method: 'PUT',
      body: JSON.stringify(options),
    })
  }

  // Pin/Lock methods
  async togglePin(
    noteId: string,
    isPinned: boolean,
    pinnedOrder?: number
  ): Promise<{ message: string; is_pinned: boolean; pinned_order: number | null }> {
    return this.request(`/notes/${noteId}/pin`, {
      method: 'POST',
      body: JSON.stringify({
        is_pinned: isPinned,
        pinned_order: pinnedOrder,
      }),
    })
  }
}

export const socialService = new SocialService()
