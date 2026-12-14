import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { NoteGraphDialog } from '../note-graph-dialog'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useNotesStore } from '@/stores/notesStore'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'
const C = '33333333-3333-4333-8333-333333333333'

const selectNote = vi.fn()

beforeEach(() => {
  selectNote.mockReset()
  useNotesStore.setState({ selectNote, selectedNote: null })
  useNoteIndexStore.getState().setNotes([
    { id: A, title: 'Alpha', content: `<a data-note-link="${B}">Beta</a>` },
    { id: B, title: 'Beta', content: '' },
    { id: C, title: 'Loner', content: '' },
  ])
})

describe('NoteGraphDialog', () => {
  it('shows linked notes and hides unlinked ones until asked', () => {
    render(<NoteGraphDialog open onOpenChange={vi.fn()} />)
    expect(
      screen.getByText('3 notes, 1 links. Built in this browser from your decrypted notes.')
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Open Alpha' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Open Loner' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByLabelText('Only notes with links'))
    expect(screen.getByRole('button', { name: 'Open Loner' })).toBeInTheDocument()
  })

  it('opens a note by click or keyboard and closes', () => {
    const onOpenChange = vi.fn()
    render(<NoteGraphDialog open onOpenChange={onOpenChange} />)

    fireEvent.click(screen.getByRole('button', { name: 'Open Beta' }))
    expect(selectNote).toHaveBeenCalledWith(B)
    expect(onOpenChange).toHaveBeenCalledWith(false)

    fireEvent.keyDown(screen.getByRole('button', { name: 'Open Alpha' }), { key: 'Enter' })
    expect(selectNote).toHaveBeenCalledWith(A)
  })

  it('explains what to do when nothing is linked', () => {
    useNoteIndexStore.getState().setNotes([{ id: C, title: 'Loner', content: '' }])
    useNotesStore.setState({ selectedNote: { id: C } as never })
    render(<NoteGraphDialog open onOpenChange={vi.fn()} />)
    expect(screen.getByText(/No links yet/)).toBeInTheDocument()
    // The open note is always shown, even without links
    expect(screen.getByRole('button', { name: 'Open Loner' })).toBeInTheDocument()
  })
})
