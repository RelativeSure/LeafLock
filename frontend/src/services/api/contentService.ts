import { ApiClient } from './apiClient'
import {
  ApiNote,
  Note,
  Folder,
  Template,
  NoteVersion,
  normalizeNoteResponse,
  normalizeNoteVersion,
} from './types'

/**
 * Fields `POST /notes` and `PUT /notes/:id` accept. Folder and tag membership are
 * separate endpoints: `POST /notes/:id/folder` and `POST /notes/:id/tags`.
 */
function buildNotePayload(note: Partial<Note>) {
  return {
    title_encrypted: note.title || '',
    content_encrypted: note.content || '',
    encryption_version: note.encryptionVersion,
    ...(note.pinned !== undefined ? { is_pinned: note.pinned } : {}),
    ...(note.pinnedOrder !== undefined ? { pinned_order: note.pinnedOrder } : {}),
  }
}

/** A template as the API sends it; some older payloads used camelCase names. */
interface ApiTemplate {
  id: string
  name?: string
  description?: string
  content?: string
  tags?: string[]
  icon?: string | null
  is_public?: boolean
  isPublic?: boolean
  user_id?: string | null
  userId?: string | null
  created_at?: string
  createdAt?: string
  updated_at?: string
  updatedAt?: string
  usage_count?: number
  usageCount?: number
}

class ContentService extends ApiClient {
  // Notes methods
  async getNotes(): Promise<Note[]> {
    const response = await this.request<{ notes: ApiNote[] }>('/notes')
    const notes = response?.notes
    if (!Array.isArray(notes)) {
      return []
    }
    return notes.map(normalizeNoteResponse)
  }

  async getNote(id: string): Promise<Note> {
    const response = await this.request<ApiNote | { note: ApiNote }>(`/notes/${id}`)
    if (response && typeof response === 'object' && 'note' in response) {
      return normalizeNoteResponse(response.note)
    }
    return normalizeNoteResponse(response)
  }

  async createNote(note: Partial<Note>): Promise<Note> {
    const noteData = buildNotePayload(note)

    const response = await this.request<ApiNote | { note: ApiNote }>('/notes', {
      method: 'POST',
      body: JSON.stringify(noteData),
    })

    if (response && typeof response === 'object' && 'note' in response) {
      return normalizeNoteResponse(response.note)
    }

    return normalizeNoteResponse(response)
  }

  async updateNote(id: string, note: Partial<Note>): Promise<Note> {
    const noteData = buildNotePayload(note)

    const response = await this.request<ApiNote | { note: ApiNote }>(`/notes/${id}`, {
      method: 'PUT',
      body: JSON.stringify(noteData),
    })

    if (response && typeof response === 'object' && 'note' in response) {
      return normalizeNoteResponse(response.note)
    }

    return normalizeNoteResponse(response)
  }

  async deleteNote(id: string): Promise<void> {
    await this.request(`/notes/${id}`, {
      method: 'DELETE',
    })
  }

  async getTrash(): Promise<Note[]> {
    const response = await this.request<{ notes: ApiNote[] }>('/notes/trash')
    return (response.notes || []).map(normalizeNoteResponse)
  }

  async restoreNote(id: string): Promise<void> {
    await this.request(`/notes/${id}/restore`, {
      method: 'POST',
    })
  }

  async permanentlyDeleteNote(id: string): Promise<void> {
    await this.request(`/notes/${id}/permanent`, {
      method: 'DELETE',
    })
  }

  // Folders methods
  async getFolders(): Promise<Folder[]> {
    const response = await this.request<{ folders: Folder[] }>('/folders')
    return response.folders || []
  }

  async getFolderTree(): Promise<Folder[]> {
    const response = await this.request<{ folders: Folder[] }>('/folders/tree')
    return response.folders || []
  }

  async createFolder(folder: Partial<Folder>): Promise<Folder> {
    return this.request<Folder>('/folders', {
      method: 'POST',
      body: JSON.stringify(folder),
    })
  }

  async deleteFolder(id: string): Promise<void> {
    await this.request(`/folders/${id}`, {
      method: 'DELETE',
    })
  }

  async moveFolderToParent(folderId: string, parentId: string | null): Promise<void> {
    await this.request(`/folders/${folderId}/move`, {
      method: 'POST',
      body: JSON.stringify({ parent_id: parentId }),
    })
  }

  /** Pass null to move the note out of any folder. */
  async moveNoteToFolder(noteId: string, folderId: string | null): Promise<void> {
    await this.request(`/notes/${noteId}/folder`, {
      method: 'POST',
      body: JSON.stringify({ folder_id: folderId }),
    })
  }

  // Templates methods
  async getTemplates(): Promise<Template[]> {
    const response = await this.request<{ templates: ApiTemplate[] }>('/templates')
    const templates = Array.isArray(response.templates) ? response.templates : []
    return templates.map((template) => this.transformTemplateResponse(template))
  }

  async getTemplate(id: string): Promise<Template> {
    const response = await this.request<ApiTemplate>(`/templates/${id}`)
    return this.transformTemplateResponse(response)
  }

  async createTemplate(template: Partial<Template>): Promise<Template> {
    const payload = this.buildTemplatePayload(template)
    const response = await this.request<ApiTemplate>('/templates', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
    return this.transformTemplateResponse(response)
  }

  async updateTemplate(id: string, template: Partial<Template>): Promise<Template> {
    const payload = this.buildTemplatePayload(template)
    const response = await this.request<ApiTemplate>(`/templates/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
    return this.transformTemplateResponse(response)
  }

  async deleteTemplate(id: string): Promise<void> {
    await this.request(`/templates/${id}`, {
      method: 'DELETE',
    })
  }

  async useTemplate(id: string): Promise<{ content: string; tags: string[] }> {
    const response = await this.request<{ content: string; tags: string[] }>(
      `/templates/${id}/use`,
      {
        method: 'POST',
        body: JSON.stringify({}), // Backend expects request body
      }
    )

    return {
      content: response.content || '',
      tags: response.tags || [],
    }
  }

  private buildTemplatePayload(template: Partial<Template>) {
    return {
      name: template.name ?? '',
      description: template.description ?? '',
      content: template.content ?? '',
      tags: template.tags ?? [],
      icon: template.icon ?? '',
      is_public: template.isPublic ?? false,
    }
  }

  private transformTemplateResponse(data: ApiTemplate): Template {
    if (!data) {
      throw new Error('Invalid template payload received from API')
    }

    const tags = Array.isArray(data.tags) ? data.tags : []
    const createdAtRaw = data.created_at ?? data.createdAt
    const updatedAtRaw = data.updated_at ?? data.updatedAt
    const userIdRaw = data.user_id ?? data.userId ?? null
    const usageCountRaw = data.usage_count ?? data.usageCount

    return {
      id: data.id,
      name: data.name ?? '',
      description: data.description ?? '',
      content: data.content ?? undefined,
      tags,
      icon: data.icon ?? null,
      isPublic: data.is_public ?? data.isPublic ?? false,
      userId: userIdRaw ?? null,
      createdAt: this.normalizeIsoString(createdAtRaw),
      updatedAt: updatedAtRaw ? this.normalizeIsoString(updatedAtRaw) : undefined,
      usageCount: typeof usageCountRaw === 'number' ? usageCountRaw : 0,
    }
  }

  private normalizeIsoString(value: unknown): string {
    if (!value) {
      return new Date().toISOString()
    }

    if (typeof value === 'string') {
      const parsed = new Date(value)
      if (!Number.isNaN(parsed.getTime())) {
        return parsed.toISOString()
      }
      return value
    }

    if (value instanceof Date) {
      return value.toISOString()
    }

    if (typeof value === 'number') {
      const parsed = new Date(value)
      if (!Number.isNaN(parsed.getTime())) {
        return parsed.toISOString()
      }
    }

    return new Date().toISOString()
  }

  // Version methods. The server keeps the state before a save as a version,
  // at most one per 5 minutes of editing, pruned to the note's retention policy.
  async getNoteVersions(noteId: string): Promise<NoteVersion[]> {
    return (await this.getNoteVersionHistory(noteId)).versions
  }

  /** Version list (metadata only, newest first) plus the note's retention policy. */
  async getNoteVersionHistory(
    noteId: string
  ): Promise<{ versions: NoteVersion[]; retentionPolicy: number }> {
    const response = await this.request<{
      versions: unknown[] | null
      retention_policy?: number
    }>(`/notes/${noteId}/versions`)
    const versions = Array.isArray(response?.versions) ? response.versions : []
    return {
      versions: versions.map((version) => normalizeNoteVersion(version, noteId)),
      retentionPolicy:
        typeof response?.retention_policy === 'number' ? response.retention_policy : 20,
    }
  }

  /** One version with its encrypted title and content. */
  async getNoteVersion(noteId: string, versionNumber: number): Promise<NoteVersion> {
    const response = await this.request<unknown>(`/notes/${noteId}/versions/${versionNumber}`)
    return normalizeNoteVersion(response, noteId)
  }

  /** Restores the note to `versionNumber`. The server answers `{ message }`, not the note. */
  async restoreNoteVersion(noteId: string, versionNumber: number): Promise<string> {
    const response = await this.request<{ message?: string }>(
      `/notes/${noteId}/versions/${versionNumber}`,
      { method: 'POST' }
    )
    return response?.message ?? ''
  }

  async deleteNoteVersion(noteId: string, versionId: string): Promise<void> {
    await this.request<void>(`/notes/${noteId}/versions/${versionId}`, {
      method: 'DELETE',
    })
  }

  async compareNoteVersions(
    noteId: string,
    v1: number,
    v2: number
  ): Promise<{ v1: NoteVersion; v2: NoteVersion }> {
    const response = await this.request<{ v1: unknown; v2: unknown }>(
      `/notes/${noteId}/versions/compare?v1=${v1}&v2=${v2}`
    )
    return {
      v1: normalizeNoteVersion(response.v1, noteId),
      v2: normalizeNoteVersion(response.v2, noteId),
    }
  }

  async updateRetentionPolicy(noteId: string, policy: number): Promise<void> {
    await this.request<void>(`/notes/${noteId}/retention`, {
      method: 'PUT',
      body: JSON.stringify({ retention_policy: policy }),
    })
  }

  // Bulk operations
  async bulkDeleteNotes(
    noteIds: string[]
  ): Promise<{ successful: number; failed: number; errors: string[] }> {
    return this.request<{ successful: number; failed: number; errors: string[] }>(
      '/notes/bulk/delete',
      {
        method: 'POST',
        body: JSON.stringify({ note_ids: noteIds }),
      }
    )
  }

  /** Move notes into a folder, or out of any folder with null. One request. */
  async bulkMoveNotesToFolder(
    noteIds: string[],
    folderId: string | null
  ): Promise<{ updated: number }> {
    return this.request<{ updated: number }>('/notes/bulk/folder', {
      method: 'POST',
      body: JSON.stringify({ note_ids: noteIds, folder_id: folderId }),
    })
  }

  async bulkRestoreNotes(
    noteIds: string[]
  ): Promise<{ successful: number; failed: number; errors: string[] }> {
    return this.request<{ successful: number; failed: number; errors: string[] }>(
      '/notes/bulk/restore',
      {
        method: 'POST',
        body: JSON.stringify({ note_ids: noteIds }),
      }
    )
  }

  async bulkPermanentlyDeleteNotes(
    noteIds: string[]
  ): Promise<{ successful: number; failed: number; errors: string[] }> {
    return this.request<{ successful: number; failed: number; errors: string[] }>(
      '/notes/bulk/permanent-delete',
      {
        method: 'POST',
        body: JSON.stringify({ note_ids: noteIds }),
      }
    )
  }
}

export const contentService = new ContentService()
