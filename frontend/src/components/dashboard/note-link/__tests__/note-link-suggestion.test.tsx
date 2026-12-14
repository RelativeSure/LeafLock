import { describe, it, expect, beforeEach } from 'vitest'
import { useEffect } from 'react'
import { act, render, screen, waitFor } from '@testing-library/react'
import { EditorContent, useEditor, type Editor } from '@tiptap/react'
import StarterKit from '@tiptap/starter-kit'
import { NoteLink } from '../note-link-extension'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useNotesStore } from '@/stores/notesStore'

const PLAN = '11111111-1111-4111-8111-111111111111'
const PLANT = '22222222-2222-4222-8222-222222222222'
const SELF = '33333333-3333-4333-8333-333333333333'

let editor: Editor | null = null

// jsdom has no layout; the popup positioning and ProseMirror ask for rects
const emptyRects = () => Object.assign([], { item: () => null }) as unknown as DOMRectList
const zeroRect = () => new DOMRect(0, 0, 0, 0)
Range.prototype.getClientRects = emptyRects
Range.prototype.getBoundingClientRect = zeroRect
Element.prototype.getClientRects = emptyRects

function TestEditor({ onReady }: { onReady: (e: Editor) => void }) {
  const e = useEditor({ extensions: [StarterKit, NoteLink], content: '<p></p>' })
  useEffect(() => {
    if (e) onReady(e)
  }, [e, onReady])
  return <EditorContent editor={e} />
}

const ready = (e: Editor) => {
  editor = e
}

const press = (key: string) =>
  act(() => {
    editor?.view.dom.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }))
  })

beforeEach(() => {
  useNotesStore.setState({ selectedNote: { id: SELF } as never })
  useNoteIndexStore.getState().setNotes([
    { id: PLAN, title: 'Plan', content: '' },
    { id: PLANT, title: 'Plant care', content: '' },
    { id: SELF, title: 'Planning (this note)', content: '' },
  ])
})

describe('[[ suggestion', () => {
  it('offers matching notes, not the open one, and inserts the picked link', async () => {
    render(<TestEditor onReady={ready} />)
    await waitFor(() => expect(editor).not.toBeNull())
    act(() => {
      editor?.chain().focus().insertContent('See [[Pla').run()
    })

    const list = await screen.findByRole('listbox', { name: 'Link to note' })
    const options = () => screen.getAllByRole('option')
    expect(options().map((o) => o.textContent)).toEqual(['Plan', 'Plant care'])
    expect(options()[0]).toHaveAttribute('aria-selected', 'true')

    const selected = (i: number) =>
      waitFor(() => expect(options()[i]).toHaveAttribute('aria-selected', 'true'))
    press('ArrowDown')
    await selected(1)
    press('ArrowUp')
    await selected(0)
    press('ArrowUp') // wraps to the bottom
    await selected(1)

    press('Enter')
    await waitFor(() => expect(list).not.toBeInTheDocument())
    const html = editor?.getHTML() ?? ''
    expect(html).toContain(`data-note-link="${PLANT}"`)
    expect(html).toContain('data-title="Plant care"')
    expect(html).not.toContain('[[')
  })

  it('swallows ]] typed after the query', async () => {
    render(<TestEditor onReady={ready} />)
    await waitFor(() => expect(editor).not.toBeNull())
    act(() => {
      editor?.chain().focus().insertContent('[[Plan]]').run()
      // Put the cursor back inside the query so the list reopens
      editor?.commands.setTextSelection(7)
    })
    await screen.findByRole('listbox')
    press('Enter')
    await waitFor(() => expect(editor?.getHTML()).toContain(`data-note-link="${PLAN}"`))
    expect(editor?.getHTML()).not.toContain(']]')
  })
})
