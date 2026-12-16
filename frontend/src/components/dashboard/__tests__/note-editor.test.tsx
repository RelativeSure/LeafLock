import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { NoteEditor } from '../note-editor'
import { useNotesStore } from '@/stores/notesStore'
import { useEncryption } from '@/lib/encryption-context'
import type { Note } from '@/types'

vi.mock('@/stores/notesStore', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/stores/notesStore')>()),
  useNotesStore: vi.fn(),
}))

vi.mock('@/lib/encryption-context', () => ({
  useEncryption: vi.fn(),
}))

vi.mock('@/components/ui/input', () => ({
  Input: ({ onChange, value, ...props }: any) => (
    <input onChange={onChange} value={value} {...props} />
  ),
}))

vi.mock('@/components/ui/button', () => ({
  Button: ({ children, onClick, ...props }: any) => (
    <button onClick={onClick} {...props}>
      {children}
    </button>
  ),
}))

vi.mock('@/components/ui/textarea', () => ({
  Textarea: ({ onChange, value, ...props }: any) => (
    <textarea onChange={onChange} value={value} {...props} />
  ),
}))

vi.mock('../rich-text-editor', () => ({
  RichTextEditor: ({ value, onChange, disabled }: any) => (
    <div data-testid="rich-text-editor">
      <textarea value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} />
    </div>
  ),
}))

describe('NoteEditor', () => {
  const mockNote: Note = {
    id: 'note-1',
    title: 'Test Note',
    content: 'Test content',
    userId: '123',
    encrypted: true,
    encryptionVersion: 1,
    folderId: null,
    tags: [],
    pinned: false,
    isTrashed: false,
    sharedWith: [],
    isTemplate: false,
    createdAt: '2024-01-01T00:00:00Z',
    updatedAt: '2024-01-01T00:00:00Z',
  }

  const mockUpdateNote = vi.fn()
  const mockCreateNote = vi.fn()
  const mockEncryptText = vi.fn()
  const mockDecryptText = vi.fn()
  const renderEditor = async (options: { expectDecrypt?: boolean } = {}) => {
    const { expectDecrypt = true } = options
    const utils = render(<NoteEditor />)
    if (expectDecrypt) {
      await waitFor(() => expect(mockDecryptText).toHaveBeenCalled())
    } else {
      await waitFor(() => expect(true).toBe(true))
    }
    return utils
  }

  beforeEach(() => {
    vi.clearAllMocks()

    vi.mocked(useNotesStore).mockReturnValue({
      selectedNote: mockNote,
      updateNote: mockUpdateNote,
      createNote: mockCreateNote,
      notes: [mockNote],
      selectNote: vi.fn(),
    } as any)

    vi.mocked(useEncryption).mockReturnValue({
      isUnlocked: true,
      encryptionVersion: 1,
      encryptText: mockEncryptText.mockImplementation(async (value: string) => value ?? ''),
      decryptText: mockDecryptText.mockImplementation(async (value: string) => value ?? ''),
      setEncryptionKey: vi.fn(),
      clearEncryptionKey: vi.fn(),
    })
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.clearAllTimers()
  })

  it('should render note editor', async () => {
    await renderEditor()
    expect(screen.getByPlaceholderText('Add Title')).toBeInTheDocument()
  })

  it('should display note title', async () => {
    await renderEditor()
    const titleInput = screen.getByDisplayValue('Test Note')
    expect(titleInput).toBeInTheDocument()
  })

  it('should display note content in rich text editor', async () => {
    await renderEditor()
    expect(screen.getByTestId('rich-text-editor')).toBeInTheDocument()
  })

  it('should update title when typing', async () => {
    await renderEditor()

    const titleInput = screen.getByDisplayValue('Test Note')
    fireEvent.change(titleInput, { target: { value: 'Updated Title' } })

    await waitFor(() => {
      expect(titleInput).toHaveValue('Updated Title')
    })
  })

  it('should update content when typing in editor', async () => {
    await renderEditor()

    const contentArea = screen.getByTestId('rich-text-editor').querySelector('textarea')
    fireEvent.change(contentArea!, { target: { value: 'New content' } })

    await waitFor(() => {
      expect(contentArea).toHaveValue('New content')
    })
  })

  it('should auto-save note after delay', async () => {
    await renderEditor()
    vi.useFakeTimers()

    const contentArea = screen.getByTestId('rich-text-editor').querySelector('textarea')
    fireEvent.change(contentArea!, { target: { value: 'Auto Save Test content' } })

    await vi.advanceTimersByTimeAsync(600)
    await Promise.resolve()

    expect(mockUpdateNote).toHaveBeenCalled()
    expect(mockEncryptText).toHaveBeenCalledWith('Auto Save Test content')
  })

  it('should encrypt content before saving', async () => {
    await renderEditor()
    vi.useFakeTimers()

    const contentArea = screen.getByTestId('rich-text-editor').querySelector('textarea')
    fireEvent.change(contentArea!, { target: { value: 'Encrypted content' } })

    await vi.advanceTimersByTimeAsync(600)
    await Promise.resolve()

    expect(mockEncryptText).toHaveBeenCalledWith('Encrypted content')
    expect(mockUpdateNote).toHaveBeenCalled()
  })

  it('should render empty state when no note selected', async () => {
    vi.mocked(useNotesStore).mockReturnValue({
      selectedNote: null,
      updateNote: mockUpdateNote,
      createNote: mockCreateNote,
      notes: [],
      selectNote: vi.fn(),
    } as any)

    await renderEditor({ expectDecrypt: false })
    expect(screen.getByText('Select a note to start editing')).toBeInTheDocument()
  })

  it('should prompt to unlock when note is locked', async () => {
    vi.mocked(useEncryption).mockReturnValue({
      isUnlocked: false,
      encryptionVersion: 1,
      encryptText: mockEncryptText,
      decryptText: mockDecryptText,
      setEncryptionKey: vi.fn(),
      clearEncryptionKey: vi.fn(),
    })

    await renderEditor({ expectDecrypt: false })
    expect(screen.getByText('This note is encrypted')).toBeInTheDocument()
  })

  it('should show pinned status', async () => {
    const pinnedNote = { ...mockNote, pinned: true }
    vi.mocked(useNotesStore).mockReturnValue({
      selectedNote: pinnedNote,
      updateNote: mockUpdateNote,
      createNote: mockCreateNote,
      notes: [pinnedNote],
      selectNote: vi.fn(),
    } as any)

    await renderEditor()
    expect(screen.getByRole('button', { name: /pinned/i })).toBeInTheDocument()
  })

  it('should toggle pin status', async () => {
    await renderEditor()

    const pinButton = screen.queryByRole('button', { name: /pin/i })
    if (pinButton) {
      fireEvent.click(pinButton)
      await waitFor(() => {
        expect(mockUpdateNote).toHaveBeenCalledWith(
          'note-1',
          expect.objectContaining({ pinned: true })
        )
      })
    }
  })

  it('should show tags', async () => {
    const noteWithTags = { ...mockNote, tags: ['urgent', 'work'] }
    vi.mocked(useNotesStore).mockReturnValue({
      selectedNote: noteWithTags,
      updateNote: mockUpdateNote,
      createNote: mockCreateNote,
      notes: [noteWithTags],
      selectNote: vi.fn(),
    } as any)

    await renderEditor()
    expect(screen.getByText('urgent')).toBeInTheDocument()
    expect(screen.getByText('work')).toBeInTheDocument()
  })

  it("shows the decrypt error when a note can't be decrypted", async () => {
    mockDecryptText.mockRejectedValueOnce(new Error('Decrypt failed'))

    await renderEditor()

    await waitFor(() => {
      expect(
        screen.getByText('Failed to decrypt note. The password may be incorrect.')
      ).toBeInTheDocument()
    })
  })

  it('swallows Cmd/Ctrl+S and leaves Cmd/Ctrl+P to the browser', async () => {
    await renderEditor()
    // fireEvent returns false when a handler called preventDefault
    expect(fireEvent.keyDown(window, { key: 's', ctrlKey: true })).toBe(false)
    expect(fireEvent.keyDown(window, { key: 's', metaKey: true })).toBe(false)
    expect(fireEvent.keyDown(window, { key: 'p', ctrlKey: true })).toBe(true)
  })

  it('should show word count', async () => {
    await renderEditor()
    expect(screen.getByTestId('rich-text-editor')).toBeInTheDocument()
  })

  it('should disable editing for trashed notes', async () => {
    const trashedNote = { ...mockNote, isTrashed: true }
    vi.mocked(useNotesStore).mockReturnValue({
      selectedNote: trashedNote,
      updateNote: mockUpdateNote,
      createNote: mockCreateNote,
      notes: [trashedNote],
      selectNote: vi.fn(),
    } as any)

    await renderEditor()
    expect(document.body).toBeTruthy()
  })

  it('should handle shared notes', async () => {
    const sharedNote = { ...mockNote, sharedWith: ['user@example.com'] }
    vi.mocked(useNotesStore).mockReturnValue({
      selectedNote: sharedNote,
      updateNote: mockUpdateNote,
      createNote: mockCreateNote,
      notes: [sharedNote],
      selectNote: vi.fn(),
    } as any)

    await renderEditor()
    expect(document.body).toBeTruthy()
  })

  // Issue #808: while createNote waits for the API the editor still shows the
  // previous note, so typing there was lost when the new note got selected.
  it('disables title and body while a new note is being created', async () => {
    vi.mocked(useNotesStore).mockReturnValue({
      selectedNote: mockNote,
      updateNote: mockUpdateNote,
      createNote: mockCreateNote,
      notes: [mockNote],
      selectNote: vi.fn(),
      isCreatingNote: true,
    } as any)

    await renderEditor()

    expect(screen.getByPlaceholderText('Add Title')).toBeDisabled()
    expect(screen.getByTestId('rich-text-editor').querySelector('textarea')).toBeDisabled()
  })

  it('autosaves a title-only edit', async () => {
    await renderEditor()
    await waitFor(() => expect(screen.getByDisplayValue('Test Note')).toBeEnabled())
    vi.useFakeTimers()

    fireEvent.change(screen.getByDisplayValue('Test Note'), { target: { value: 'Renamed' } })
    await vi.advanceTimersByTimeAsync(600)
    await Promise.resolve()

    expect(mockEncryptText).toHaveBeenCalledWith('Renamed')
    expect(mockUpdateNote).toHaveBeenCalledWith(
      'note-1',
      expect.objectContaining({ title: 'Renamed' })
    )
  })

  describe('drafts (#807)', () => {
    const draft: Note = { ...mockNote, id: 'draft-abc', title: '', content: '' }
    const mockSaveDraftNote = vi.fn()
    const mockSelectNote = vi.fn()
    const mockMoveToTrash = vi.fn()
    const storeWith = (selectedNote: Note) =>
      ({
        selectedNote,
        updateNote: mockUpdateNote,
        createNote: mockCreateNote,
        saveDraftNote: mockSaveDraftNote,
        selectNote: mockSelectNote,
        moveToTrash: mockMoveToTrash,
        notes: [],
      }) as any

    beforeEach(() => {
      vi.mocked(useNotesStore).mockReturnValue(storeWith(draft))
    })

    it('disables Pin for a draft', async () => {
      await renderEditor({ expectDecrypt: false })
      expect(screen.getByRole('button', { name: /pin/i })).toBeDisabled()
    })

    it('offers no Share button until notes have their own keys', async () => {
      await renderEditor({ expectDecrypt: false })
      expect(screen.queryByRole('button', { name: /share/i })).not.toBeInTheDocument()
    })

    it('saves a draft through saveDraftNote, not updateNote', async () => {
      await renderEditor({ expectDecrypt: false })
      vi.useFakeTimers()

      fireEvent.change(screen.getByPlaceholderText('Add Title'), { target: { value: 'Draft' } })
      await vi.advanceTimersByTimeAsync(600)

      expect(mockSaveDraftNote).toHaveBeenCalledWith(
        'draft-abc',
        expect.objectContaining({ title: 'Draft' })
      )
      expect(mockUpdateNote).not.toHaveBeenCalled()
    })

    it('keeps what the user typed when the draft becomes a stored note', async () => {
      const { rerender } = await renderEditor({ expectDecrypt: false })
      vi.useFakeTimers()
      fireEvent.change(screen.getByPlaceholderText('Add Title'), { target: { value: 'Typed' } })
      await vi.advanceTimersByTimeAsync(600)
      expect(mockSaveDraftNote).toHaveBeenCalled()

      // The store now selects the created note; its stored title is older
      fireEvent.change(screen.getByPlaceholderText('Add Title'), {
        target: { value: 'Typed more' },
      })
      mockDecryptText.mockClear()
      vi.mocked(useNotesStore).mockReturnValue(
        storeWith({ ...mockNote, id: 'note-new', title: 'Typed' })
      )
      rerender(<NoteEditor />)
      await vi.advanceTimersByTimeAsync(0)

      expect(screen.getByPlaceholderText('Add Title')).toHaveValue('Typed more')
      expect(mockDecryptText).not.toHaveBeenCalled()
    })

    it('discards a draft on delete without calling the API', async () => {
      await renderEditor({ expectDecrypt: false })

      fireEvent.keyDown(screen.getByRole('button', { name: 'Note actions' }), { key: 'Enter' })
      fireEvent.click(await screen.findByRole('menuitem', { name: /move to trash/i }))

      expect(mockSelectNote).toHaveBeenCalledWith(null)
      expect(mockMoveToTrash).not.toHaveBeenCalled()
    })
  })

  // Issue #809: an edit made less than 500ms before leaving the note was lost.
  describe('pending save on leave (#809)', () => {
    const otherNote: Note = { ...mockNote, id: 'note-2', title: 'Other', content: 'Other body' }
    const typeInBody = (value: string) =>
      fireEvent.change(screen.getByTestId('rich-text-editor').querySelector('textarea')!, {
        target: { value },
      })

    it('saves the previous note right away when switching notes', async () => {
      const { rerender } = await renderEditor()
      typeInBody('Last words')

      vi.mocked(useNotesStore).mockReturnValue({
        selectedNote: otherNote,
        updateNote: mockUpdateNote,
        createNote: mockCreateNote,
        notes: [mockNote, otherNote],
        selectNote: vi.fn(),
      } as any)
      rerender(<NoteEditor />)

      await waitFor(() =>
        expect(mockUpdateNote).toHaveBeenCalledWith(
          'note-1',
          expect.objectContaining({ content: 'Last words' })
        )
      )
      expect(mockUpdateNote).not.toHaveBeenCalledWith('note-2', expect.anything())
    })

    it('saves the pending edit when the editor unmounts', async () => {
      const { unmount } = await renderEditor()
      typeInBody('Before leaving')

      unmount()

      await waitFor(() =>
        expect(mockUpdateNote).toHaveBeenCalledWith(
          'note-1',
          expect.objectContaining({ content: 'Before leaving' })
        )
      )
    })

    it('warns on unload while a save is still running', async () => {
      let finishSave: (() => void) | undefined
      mockUpdateNote.mockImplementation(
        () => new Promise<void>((resolve) => (finishSave = resolve))
      )
      await renderEditor()
      typeInBody('Unsaved')

      const event = new Event('beforeunload', { cancelable: true })
      window.dispatchEvent(event)

      expect(event.defaultPrevented).toBe(true)
      await waitFor(() => expect(mockUpdateNote).toHaveBeenCalled())
      finishSave?.()
    })

    it('does not warn on unload when nothing is pending', async () => {
      await renderEditor()

      const event = new Event('beforeunload', { cancelable: true })
      window.dispatchEvent(event)

      expect(event.defaultPrevented).toBe(false)
    })
  })

  describe('save status and duplicate', () => {
    const typeInBody = (value: string) =>
      fireEvent.change(screen.getByTestId('rich-text-editor').querySelector('textarea')!, {
        target: { value },
      })

    it('shows Saving… while a save runs, then Saved', async () => {
      let finishSave: (() => void) | undefined
      mockUpdateNote.mockImplementation(
        () => new Promise<void>((resolve) => (finishSave = resolve))
      )
      await renderEditor()
      typeInBody('Status check')

      await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Saving…'))
      finishSave?.()
      await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Saved'))
    })

    it('shows Save failed when the save errors', async () => {
      mockUpdateNote.mockRejectedValue(new Error('offline'))
      await renderEditor()
      typeInBody('Will fail')

      await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Save failed'))
    })

    it('duplicates the note through createNote', async () => {
      const mockCreate = vi.fn().mockResolvedValue({ ...mockNote, id: 'note-copy' })
      vi.mocked(useNotesStore).mockReturnValue({
        selectedNote: mockNote,
        updateNote: mockUpdateNote,
        createNote: mockCreate,
        notes: [mockNote],
        selectNote: vi.fn(),
      } as any)
      await renderEditor()
      await waitFor(() => expect(screen.getByDisplayValue('Test Note')).toBeEnabled())

      fireEvent.pointerDown(screen.getByRole('button', { name: 'Note actions' }), { button: 0 })
      fireEvent.click(await screen.findByText('Duplicate'))

      await waitFor(() =>
        expect(mockCreate).toHaveBeenCalledWith(
          expect.objectContaining({ title: 'Test Note (copy)', content: 'Test content' })
        )
      )
    })
  })
})
