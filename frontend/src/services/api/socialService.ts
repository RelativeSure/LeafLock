import { ApiClient } from './apiClient'
import {
  CreateShareLinkRequest,
  KeyRotationRequest,
  Note,
  ShareLink,
  SharedNoteResponse,
  normalizeNoteResponse,
} from './types'

export type SharePermission = 'read' | 'write'

/** Someone the user shares a note with. */
export interface Collaborator {
  userId: string
  email: string
  permission: SharePermission
  publicKey: string | null
  /** The public key the user encrypted for, encrypted with their account key. */
  contactKeyEncrypted: string | null
  /** Shows that the user gave them access (`createAccessProof`). */
  accessProof: string | null
}

/** Someone who lost access to a note by resetting their password. */
export interface LostAccess {
  userId: string
  email: string
  /** What they could do before. */
  permission: SharePermission
}

interface RawCollaborator {
  user_id: string
  user_email: string
  permission: SharePermission
  public_key: string | null
  contact_key_encrypted: string | null
  access_proof: string | null
}

export interface ShareNoteRequest {
  user_email: string
  permission: SharePermission
  /** The note key, encrypted for `recipient_public_key`. */
  key_encrypted: string
  recipient_public_key: string
  sender_public_key: string
  key_epoch: number
  /** `recipient_public_key`, encrypted with the account key. */
  contact_key_encrypted: string
  access_proof: string
}

class SocialService extends ApiClient {
  // Collaboration methods
  /** The public key of the account with this email address, and the one used before. */
  async findRecipient(
    noteId: string,
    email: string
  ): Promise<{ publicKey: string; contactKeyEncrypted: string | null }> {
    const found = await this.post<{ public_key: string; contact_key_encrypted?: string | null }>(
      `/notes/${noteId}/share/recipient`,
      { user_email: email }
    )
    return {
      publicKey: found.public_key,
      contactKeyEncrypted: found.contact_key_encrypted ?? null,
    }
  }

  async shareNote(noteId: string, body: ShareNoteRequest): Promise<void> {
    await this.post(`/notes/${noteId}/share`, body)
  }

  async getCollaborators(noteId: string): Promise<Collaborator[]> {
    return (await this.getSharing(noteId)).collaborators
  }

  /** Who has access to a note, and who lost it. */
  async getSharing(
    noteId: string
  ): Promise<{ collaborators: Collaborator[]; lostAccess: LostAccess[] }> {
    const response = await this.request<{
      collaborators?: RawCollaborator[]
      lost_access?: Pick<RawCollaborator, 'user_id' | 'user_email' | 'permission'>[]
    }>(`/notes/${noteId}/collaborators`)
    const collaborators = (response?.collaborators ?? []).map((raw) => ({
      userId: raw.user_id,
      email: raw.user_email,
      permission: raw.permission,
      publicKey: raw.public_key,
      contactKeyEncrypted: raw.contact_key_encrypted ?? null,
      accessProof: raw.access_proof ?? null,
    }))
    const lostAccess = (response?.lost_access ?? []).map((raw) => ({
      userId: raw.user_id,
      email: raw.user_email,
      permission: raw.permission,
    }))
    return { collaborators, lostAccess }
  }

  /** The user's notes that someone lost access to. */
  async getLostAccessNoteIds(): Promise<string[]> {
    const response = await this.request<{ note_ids?: string[] }>('/notes/lost-access')
    return response?.note_ids ?? []
  }

  async dismissLostAccess(noteId: string, userId: string): Promise<void> {
    await this.request(`/notes/${noteId}/lost-access/${userId}`, { method: 'DELETE' })
  }

  async updateCollaborator(
    noteId: string,
    userId: string,
    permission: SharePermission
  ): Promise<void> {
    await this.put(`/notes/${noteId}/collaborators/${userId}`, { permission })
  }

  /** Takes away someone's access. Without a rotation the note keeps its key. */
  async removeCollaborator(
    noteId: string,
    userId: string,
    rotation?: KeyRotationRequest
  ): Promise<void> {
    await this.post(`/notes/${noteId}/collaborators/${userId}/remove`, { rotation })
  }

  /** Notes other users shared with the current user (`{ notes: [...] }`). */
  async getSharedNotes(): Promise<Note[]> {
    const response = await this.request<{ notes?: unknown[] }>('/collaborations')
    return (response?.notes ?? []).map(normalizeNoteResponse)
  }

  // Share links methods
  async createShareLink(noteId: string, body: CreateShareLinkRequest): Promise<ShareLink> {
    return this.request<ShareLink>(`/notes/${noteId}/share-links`, {
      method: 'POST',
      body: JSON.stringify(body),
    })
  }

  async getNoteShareLinks(noteId: string): Promise<ShareLink[]> {
    const response = await this.request<{ share_links?: ShareLink[] }>(
      `/notes/${noteId}/share-links`
    )
    return response?.share_links ?? []
  }

  async getAllShareLinks(): Promise<ShareLink[]> {
    const response = await this.request<{ share_links?: ShareLink[] }>('/share-links')
    return response?.share_links ?? []
  }

  // Links are addressed by ID: the server keeps only a hash of the token (#874)
  async revokeShareLink(linkId: string, rotation?: KeyRotationRequest): Promise<void> {
    await this.request(`/share-links/${linkId}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ rotation }),
    })
  }

  async updateShareLink(
    linkId: string,
    options: { expires_in: string }
  ): Promise<{ message: string }> {
    return this.request<{ message: string }>(`/share-links/${linkId}`, {
      method: 'PUT',
      body: JSON.stringify(options),
    })
  }

  /** Opens a share link; no session needed. A protected link answers 401 without its password. */
  async getSharedNote(token: string, password?: string): Promise<SharedNoteResponse> {
    const endpoint = `/share/${encodeURIComponent(token)}`
    return password
      ? this.post<SharedNoteResponse>(endpoint, { password })
      : this.get<SharedNoteResponse>(endpoint)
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
