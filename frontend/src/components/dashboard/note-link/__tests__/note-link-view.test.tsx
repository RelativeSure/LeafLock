import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import type { ReactNode } from 'react'
import type { ReactNodeViewProps } from '@tiptap/react'
import { NoteLinkView } from '../note-link-view'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useNotesStore } from '@/stores/notesStore'

// The wrapper needs a live editor; a span is enough here
vi.mock('@tiptap/react', () => ({
  NodeViewWrapper: ({ children }: { children: ReactNode }) => <span>{children}</span>,
}))

const ID = '11111111-1111-4111-8111-111111111111'
const view = (attrs: Record<string, string>) =>
  ({ node: { attrs } }) as unknown as ReactNodeViewProps

const selectNote = vi.fn()

beforeEach(() => {
  selectNote.mockReset()
  useNotesStore.setState({ selectNote })
  useNoteIndexStore.getState().setNotes([])
})

describe('NoteLinkView', () => {
  it('shows the current title and opens the note', () => {
    useNoteIndexStore.getState().setNotes([{ id: ID, title: 'Renamed', content: '<p>x</p>' }])
    render(<NoteLinkView {...view({ id: ID, title: 'Old title' })} />)

    const link = screen.getByRole('link', { name: 'Renamed' })
    fireEvent.click(link)
    expect(selectNote).toHaveBeenCalledWith(ID)
    fireEvent.keyDown(link, { key: 'Enter' })
    expect(selectNote).toHaveBeenCalledTimes(2)
  })

  it('strikes through a link to a note that is gone', () => {
    render(<NoteLinkView {...view({ id: ID, title: 'Deleted note' })} />)
    const link = screen.getByRole('link', { name: 'Deleted note' })
    expect(link).toHaveClass('line-through')
    expect(link).toHaveAttribute('title', 'This note no longer exists')
    fireEvent.click(link)
    expect(selectNote).not.toHaveBeenCalled()
  })
})
