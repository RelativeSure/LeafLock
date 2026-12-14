import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { NoteBacklinks } from '../note-backlinks'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useNotesStore } from '@/stores/notesStore'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'

describe('NoteBacklinks', () => {
  beforeEach(() => {
    useNoteIndexStore.getState().setNotes([
      { id: A, title: 'Target', content: '<p>plain</p>' },
      {
        id: B,
        title: 'Source',
        content: `<p>about <a data-note-link="${A}">Target</a> here</p>`,
      },
    ])
  })

  it('lists the notes that link here and opens them', () => {
    const selectNote = vi.fn()
    useNotesStore.setState({ selectNote })
    render(<NoteBacklinks noteId={A} />)

    expect(screen.getByRole('heading', { name: /Linked from \(1\)/ })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Source/ }))
    expect(selectNote).toHaveBeenCalledWith(B)
  })

  it('explains how to link when nothing links here', () => {
    render(<NoteBacklinks noteId={B} />)
    expect(screen.getByText(/Type \[\[ in another note/)).toBeInTheDocument()
  })
})
