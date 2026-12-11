import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { DashboardView } from '../dashboard-view'
import { isDraftNoteId, useNotesStore } from '@/stores/notesStore'
import { contentService } from '@/services/api'
import type { Note } from '@/types'

// Mock user for localStorage
beforeEach(() => {
  localStorage.setItem('user', JSON.stringify({ id: 'test-user' }))
})

vi.mock('../note-editor', () => ({
  NoteEditor: () => <div data-testid="note-editor">Note Editor</div>,
}))

describe('DashboardView', () => {
  it('should render the dashboard container', () => {
    render(<DashboardView />)
    const container = document.querySelector('.h-full.w-full.flex.flex-col.bg-background')
    expect(container).toBeInTheDocument()
  })

  it('should render NoteEditor via Suspense', async () => {
    render(<DashboardView />)
    const editor = await screen.findByTestId('note-editor')
    expect(editor).toBeInTheDocument()
  })

  // Issue #807: opening the dashboard used to store an empty note every time.
  it('opens an unsaved draft when no note is selected', async () => {
    useNotesStore.setState({ selectedNote: null, notes: [] })
    const createSpy = vi.spyOn(contentService, 'createNote')

    render(<DashboardView />)
    await screen.findByTestId('note-editor')

    expect(isDraftNoteId(useNotesStore.getState().selectedNote?.id)).toBe(true)
    expect(createSpy).not.toHaveBeenCalled()
  })

  it('keeps the note ProtectedLayout already selected', async () => {
    const note = { id: 'note-1', title: 't', content: 'c', tags: [] } as unknown as Note
    useNotesStore.setState({ selectedNote: note, notes: [note] })

    render(<DashboardView />)
    await screen.findByTestId('note-editor')

    expect(useNotesStore.getState().selectedNote).toBe(note)
  })
})
