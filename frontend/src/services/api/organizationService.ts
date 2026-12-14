import { ApiClient } from './apiClient'
import { Tag, UserSettings, Note, normalizeNoteResponse } from './types'

class OrganizationService extends ApiClient {
  // Tags methods
  async getTags(): Promise<Tag[]> {
    const response = await this.request<{
      tags: Array<Partial<Tag> & { id: string; created_at?: string; user_id?: string }>
    }>('/tags')
    return (response.tags || []).map((tag) => ({
      id: tag.id,
      name: tag.name ?? '',
      color: tag.color ?? '',
      userId: tag.user_id ?? tag.userId ?? '',
      createdAt: tag.created_at ?? tag.createdAt,
    }))
  }

  /** `POST /tags` answers `{ id, message }`; the tag is rebuilt from the request. */
  async createTag(tag: Partial<Tag>): Promise<Tag> {
    const color = tag.color || '#3b82f6'
    const response = await this.request<{ id: string }>('/tags', {
      method: 'POST',
      body: JSON.stringify({ name: tag.name, color }),
    })
    return { id: response.id, name: tag.name ?? '', color, userId: tag.userId ?? '' }
  }

  async deleteTag(id: string): Promise<void> {
    await this.request(`/tags/${id}`, {
      method: 'DELETE',
    })
  }

  async assignTagToNote(noteId: string, tagId: string): Promise<void> {
    await this.request(`/notes/${noteId}/tags`, {
      method: 'POST',
      body: JSON.stringify({ tag_id: tagId }),
    })
  }

  async removeTagFromNote(noteId: string, tagId: string): Promise<void> {
    await this.request(`/notes/${noteId}/tags/${tagId}`, {
      method: 'DELETE',
    })
  }

  /** Add and remove tags on many notes in one request. */
  async bulkUpdateNoteTags(
    noteIds: string[],
    addTagIds: string[],
    removeTagIds: string[]
  ): Promise<{ updated: number }> {
    return this.request<{ updated: number }>('/notes/bulk/tags', {
      method: 'POST',
      body: JSON.stringify({
        note_ids: noteIds,
        add_tag_ids: addTagIds,
        remove_tag_ids: removeTagIds,
      }),
    })
  }

  async getNotesByTag(tagId: string): Promise<Note[]> {
    const response = await this.request<{ notes?: unknown[] }>(`/tags/${tagId}/notes`)
    return (response?.notes ?? []).map(normalizeNoteResponse)
  }

  // Settings methods
  async getSettings(): Promise<UserSettings> {
    return this.request<UserSettings>('/settings')
  }

  async updateSettings(settings: Partial<UserSettings>): Promise<UserSettings> {
    return this.request<UserSettings>('/settings', {
      method: 'PUT',
      body: JSON.stringify(settings),
    })
  }

  // Health check
  async healthCheck(): Promise<unknown> {
    return this.request('/health/live')
  }
}

export const organizationService = new OrganizationService()
