import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import React from 'react'
import { SidebarNoteList } from '../sidebar-note-list'
import { useNotesStore } from '@/stores/notesStore'
import { useDecryptedNotes } from '@/hooks/use-decrypted-notes'

const selectNoteMock = vi.fn()
const updateNoteMock = vi.fn()
const moveToTrashMock = vi.fn()

vi.mock('@/stores/notesStore', () => ({
  useNotesStore: vi.fn(),
}))

const moveToTrashWithUndoMock = vi.fn()
vi.mock('@/stores/trashWithUndo', () => ({
  moveToTrashWithUndo: (id: string) => moveToTrashWithUndoMock(id),
}))

vi.mock('@/hooks/use-decrypted-notes', () => ({
  useDecryptedNotes: vi.fn(),
}))

vi.mock('@/components/ui/button', () => ({
  Button: ({ children, onClick, variant, size, className, ...props }: any) => (
    <button
      onClick={onClick}
      data-variant={variant}
      data-size={size}
      className={className}
      data-testid="button"
      {...props}
    >
      {children}
    </button>
  ),
}))

vi.mock('@/components/ui/skeleton', () => ({
  Skeleton: ({ className }: any) => <div data-testid="skeleton" className={className} />,
}))

vi.mock('@/components/ui/sidebar', () => ({
  SidebarMenu: ({ children }: any) => <ul data-testid="sidebar-menu">{children}</ul>,
  SidebarMenuItem: ({ children }: any) => <li data-testid="sidebar-menu-item">{children}</li>,
  SidebarMenuButton: ({ children, onClick, isActive, className }: any) => (
    <button
      onClick={onClick}
      data-active={isActive}
      className={className}
      data-testid="sidebar-menu-button"
    >
      {children}
    </button>
  ),
  SidebarInput: (props: any) => <input data-testid="sidebar-input" {...props} />,
  useSidebar: () => sidebarState,
}))

const sidebarState = { isMobile: false, setOpenMobile: vi.fn() }

vi.mock('@/components/ui/dropdown-menu', () => ({
  DropdownMenu: ({ children }: any) => <div data-testid="dropdown-menu">{children}</div>,
  DropdownMenuContent: ({ children, align }: any) => (
    <div data-testid="dropdown-menu-content" data-align={align}>
      {children}
    </div>
  ),
  DropdownMenuItem: ({ children, onClick }: any) => (
    <button onClick={onClick} data-testid="dropdown-menu-item">
      {children}
    </button>
  ),
  DropdownMenuTrigger: ({ children, asChild }: any) => {
    if (asChild) {
      return React.cloneElement(children, { 'data-testid': 'dropdown-trigger' })
    }
    return <button data-testid="dropdown-trigger">{children}</button>
  },
}))

vi.mock('@/components/ui/context-menu', () => ({
  ContextMenu: ({ children }: any) => <div data-testid="context-menu">{children}</div>,
  ContextMenuContent: ({ children }: any) => (
    <div data-testid="context-menu-content">{children}</div>
  ),
  ContextMenuItem: ({ children, onClick, className }: any) => (
    <button onClick={onClick} className={className} data-testid="context-menu-item">
      {children}
    </button>
  ),
  ContextMenuSeparator: () => <hr data-testid="context-menu-separator" />,
  ContextMenuSub: ({ children }: any) => <div>{children}</div>,
  ContextMenuSubTrigger: ({ children }: any) => <div>{children}</div>,
  ContextMenuSubContent: ({ children }: any) => <div>{children}</div>,
  ContextMenuRadioGroup: ({ children }: any) => <div role="radiogroup">{children}</div>,
  ContextMenuRadioItem: ({ children, value }: any) => (
    <div role="menuitemradio" data-value={value}>
      {children}
    </div>
  ),
  ContextMenuTrigger: ({ children, asChild }: any) => {
    if (asChild) {
      return React.cloneElement(children, { 'data-testid': 'context-trigger' })
    }
    return <button data-testid="context-trigger">{children}</button>
  },
}))

vi.mock('lucide-react', () => ({
  FileText: () => <span data-testid="icon-file-text">file</span>,
  FolderInput: () => <span data-testid="icon-folder-input">move</span>,
  Lock: () => <span data-testid="icon-lock">lock</span>,
  Pin: () => <span data-testid="icon-pin">pin</span>,
  ArrowUpDown: () => <span data-testid="icon-arrow-up-down">sort</span>,
  Trash2: () => <span data-testid="icon-trash">trash</span>,
  Search: () => <span data-testid="icon-search">search</span>,
  X: () => <span data-testid="icon-x">x</span>,
  ListChecks: () => <span data-testid="icon-list-checks">select</span>,
}))

vi.mock('@/components/ui/checkbox', () => ({
  Checkbox: ({ checked, onCheckedChange, ...props }: any) => (
    <input
      type="checkbox"
      aria-label={props['aria-label']}
      data-state={checked === 'indeterminate' ? 'indeterminate' : checked ? 'checked' : 'unchecked'}
      checked={checked === true}
      onChange={(e) => onCheckedChange?.(e.target.checked)}
    />
  ),
}))

vi.mock('../bulk-actions-bar', () => ({
  BulkActionsBar: ({ selectedIds, onDone }: any) => (
    <div data-testid="bulk-bar" data-selected={selectedIds.join(',')}>
      <button onClick={onDone}>bulk done</button>
    </div>
  ),
}))

vi.mock('date-fns', () => ({
  formatDistanceToNow: vi.fn((date: Date) => {
    const now = new Date()
    const diffMs = now.getTime() - date.getTime()
    const diffMins = Math.floor(diffMs / 60000)
    if (diffMins < 60) return `${diffMins} minutes ago`
    const diffHours = Math.floor(diffMins / 60)
    if (diffHours < 24) return `${diffHours} hours ago`
    return `${Math.floor(diffHours / 24)} days ago`
  }),
}))

const mockNotes = [
  {
    id: 'note-1',
    title: 'First Note',
    content: 'Content 1',
    folderId: 'folder-1',
    tags: ['important'],
    pinned: true,
    encrypted: true,
    isTrashed: false,
    createdAt: '2024-01-01T00:00:00Z',
    updatedAt: '2024-01-15T10:00:00Z',
  },
  {
    id: 'note-2',
    title: 'Second Note',
    content: 'Content 2',
    folderId: 'folder-1',
    tags: ['work'],
    pinned: false,
    encrypted: false,
    isTrashed: false,
    createdAt: '2024-01-02T00:00:00Z',
    updatedAt: '2024-01-10T10:00:00Z',
  },
  {
    id: 'note-3',
    title: 'Third Note',
    content: 'Content 3',
    folderId: 'folder-2',
    tags: [],
    pinned: false,
    encrypted: false,
    isTrashed: false,
    createdAt: '2024-01-03T00:00:00Z',
    updatedAt: '2024-01-05T10:00:00Z',
  },
  {
    id: 'note-4',
    title: 'Trashed Note',
    content: 'Trashed content',
    folderId: null,
    tags: [],
    pinned: false,
    encrypted: false,
    isTrashed: true,
    createdAt: '2024-01-04T00:00:00Z',
    updatedAt: '2024-01-04T10:00:00Z',
  },
]

const mockDecryptedNotes = {
  'note-1': {
    title: 'First Note Decrypted',
    content: '<p>Decrypted Content 1</p>',
    timestamp: Date.now(),
  },
  'note-2': { title: 'Second Note', content: '<p>Content 2</p>', timestamp: Date.now() },
  'note-3': { title: 'Third Note', content: '<p>Content 3</p>', timestamp: Date.now() },
}

describe('SidebarNoteList', () => {
  let consoleErrorSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    vi.clearAllMocks()
    updateNoteMock.mockResolvedValue({})
    moveToTrashMock.mockResolvedValue({})

    vi.mocked(useNotesStore).mockReturnValue({
      notes: mockNotes,
      selectedNote: null,
      selectedFolder: null,
      selectNote: selectNoteMock,
      updateNote: updateNoteMock,
      moveToTrash: moveToTrashMock,
    } as any)

    vi.mocked(useDecryptedNotes).mockReturnValue({
      decryptedNotes: mockDecryptedNotes,
      isUnlocked: true,
      isDecrypting: false,
    })

    consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
  })

  afterEach(() => {
    consoleErrorSpy.mockRestore()
  })

  describe('Rendering', () => {
    it('should render the note list', () => {
      render(<SidebarNoteList />)
      expect(screen.getByTestId('sidebar-menu')).toBeInTheDocument()
    })

    it('should render search input', () => {
      render(<SidebarNoteList />)
      expect(screen.getByPlaceholderText('Search notes...')).toBeInTheDocument()
    })

    it('should render sort dropdown', () => {
      render(<SidebarNoteList />)
      const sortOptions = screen.getAllByText('Last Updated')
      expect(sortOptions.length).toBeGreaterThan(0)
    })

    it('should filter out trashed notes', () => {
      render(<SidebarNoteList />)
      expect(screen.queryByText('Trashed Note')).not.toBeInTheDocument()
    })

    it('should render non-trashed notes', () => {
      render(<SidebarNoteList />)
      expect(screen.getByText('First Note Decrypted')).toBeInTheDocument()
      expect(screen.getByText('Second Note')).toBeInTheDocument()
      expect(screen.getByText('Third Note')).toBeInTheDocument()
    })

    it('should show pin icon for pinned notes', () => {
      render(<SidebarNoteList />)
      const pinIcons = screen.getAllByTestId('icon-pin')
      expect(pinIcons.length).toBeGreaterThan(0)
    })

    it('should show lock icon for encrypted notes', () => {
      render(<SidebarNoteList />)
      const lockIcons = screen.getAllByTestId('icon-lock')
      expect(lockIcons.length).toBeGreaterThan(0)
    })

    it('should show empty state when no notes', () => {
      vi.mocked(useNotesStore).mockReturnValue({
        notes: [],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      expect(screen.getByText('No notes found')).toBeInTheDocument()
    })
  })

  describe('Note selection', () => {
    it('should call selectNote when clicking a note', () => {
      render(<SidebarNoteList />)
      const noteButtons = screen.getAllByTestId('sidebar-menu-button')
      fireEvent.click(noteButtons[0])

      expect(selectNoteMock).toHaveBeenCalledWith('note-1')
    })

    it('should highlight selected note', () => {
      vi.mocked(useNotesStore).mockReturnValue({
        notes: mockNotes,
        selectedNote: { id: 'note-2' },
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      const noteButtons = screen.getAllByTestId('sidebar-menu-button')
      const selectedButton = noteButtons.find((btn) => btn.getAttribute('data-active') === 'true')
      expect(selectedButton).toBeInTheDocument()
    })
  })

  describe('Search functionality', () => {
    it('should filter notes by search query', () => {
      render(<SidebarNoteList />)
      const searchInput = screen.getByPlaceholderText('Search notes...')
      fireEvent.change(searchInput, { target: { value: 'First' } })

      expect(screen.getByText('First Note Decrypted')).toBeInTheDocument()
      expect(screen.queryByText('Second Note')).not.toBeInTheDocument()
    })

    it('should filter notes by tag', () => {
      render(<SidebarNoteList />)
      const searchInput = screen.getByPlaceholderText('Search notes...')
      fireEvent.change(searchInput, { target: { value: 'important' } })

      expect(screen.getByText('First Note Decrypted')).toBeInTheDocument()
    })

    it('should show clear button when search has value', () => {
      render(<SidebarNoteList />)
      const searchInput = screen.getByPlaceholderText('Search notes...')
      fireEvent.change(searchInput, { target: { value: 'test' } })

      const clearButtons = screen.getAllByTestId('button')
      expect(clearButtons.some((btn) => btn.querySelector('[data-testid="icon-x"]'))).toBeTruthy()
    })

    it('should clear search when clicking clear button', () => {
      render(<SidebarNoteList />)
      const searchInput = screen.getByPlaceholderText('Search notes...')
      fireEvent.change(searchInput, { target: { value: 'test' } })

      const clearButton = screen
        .getAllByTestId('button')
        .find((btn) => btn.querySelector('[data-testid="icon-x"]'))
      fireEvent.click(clearButton!)

      expect(searchInput).toHaveValue('')
    })

    it('should show empty state when search matches nothing', () => {
      render(<SidebarNoteList />)
      const searchInput = screen.getByPlaceholderText('Search notes...')
      fireEvent.change(searchInput, { target: { value: 'nonexistent' } })

      expect(screen.getByText('No notes found')).toBeInTheDocument()
    })
  })

  describe('Folder filtering', () => {
    it('should filter notes by selected folder', () => {
      vi.mocked(useNotesStore).mockReturnValue({
        notes: mockNotes,
        selectedNote: null,
        selectedFolder: 'folder-2',
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      expect(screen.getByText('Third Note')).toBeInTheDocument()
      expect(screen.queryByText('First Note Decrypted')).not.toBeInTheDocument()
    })
  })

  describe('Tag filtering', () => {
    it('shows only notes with the selected tag', () => {
      vi.mocked(useNotesStore).mockReturnValue({
        notes: mockNotes,
        selectedNote: null,
        selectedFolder: null,
        selectedTag: 'work',
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      expect(screen.getByText('Second Note')).toBeInTheDocument()
      expect(screen.queryByText('First Note Decrypted')).not.toBeInTheDocument()
      expect(screen.queryByText('Third Note')).not.toBeInTheDocument()
    })
  })

  describe('Move to folder', () => {
    it('lists No folder and every folder in the note menu', () => {
      vi.mocked(useNotesStore).mockReturnValue({
        notes: mockNotes,
        folders: [{ id: 'folder-9', name: 'Archive', color: '#000' }],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      expect(screen.getAllByText('Move to folder').length).toBeGreaterThan(0)
      expect(screen.getAllByText('No folder').length).toBeGreaterThan(0)
      expect(screen.getAllByText('Archive').length).toBeGreaterThan(0)
    })
  })

  describe('Sorting', () => {
    it('should sort by last updated by default', () => {
      render(<SidebarNoteList />)
      const sortOptions = screen.getAllByText('Last Updated')
      expect(sortOptions.length).toBeGreaterThan(0)
    })

    it('should change sort option when clicking dropdown items', async () => {
      render(<SidebarNoteList />)
      const dateCreatedItems = screen.getAllByText('Date Created')
      fireEvent.click(dateCreatedItems[0])

      await waitFor(() => {
        const options = screen.getAllByText('Date Created')
        expect(options.length).toBeGreaterThan(0)
      })
    })

    it('should sort by title option', async () => {
      render(<SidebarNoteList />)
      const titleItems = screen.getAllByText('Title')
      fireEvent.click(titleItems[0])

      await waitFor(() => {
        const options = screen.getAllByText('Title')
        expect(options.length).toBeGreaterThan(0)
      })
    })

    it('should always show pinned notes first', () => {
      render(<SidebarNoteList />)
      const noteButtons = screen.getAllByTestId('sidebar-menu-button')
      const firstNoteButton = noteButtons[0]
      expect(firstNoteButton).toHaveTextContent('First Note Decrypted')
    })

    it('should handle sorting with created date', async () => {
      render(<SidebarNoteList />)
      const dateCreatedItems = screen.getAllByText('Date Created')
      fireEvent.click(dateCreatedItems[0])

      // Verify notes are still displayed after sorting
      await waitFor(() => {
        expect(screen.getByText('First Note Decrypted')).toBeInTheDocument()
      })
    })

    it('should handle sorting with title', async () => {
      render(<SidebarNoteList />)
      const titleItems = screen.getAllByText('Title')
      fireEvent.click(titleItems[0])

      // Verify notes are still displayed after sorting
      await waitFor(() => {
        expect(screen.getByText('First Note Decrypted')).toBeInTheDocument()
      })
    })
  })

  describe('Context menu actions', () => {
    it('should render context menu for notes', () => {
      render(<SidebarNoteList />)
      const contextMenus = screen.getAllByTestId('context-menu')
      expect(contextMenus.length).toBeGreaterThan(0)
    })

    it('should have Open action in context menu', () => {
      render(<SidebarNoteList />)
      expect(screen.getAllByText('Open').length).toBeGreaterThan(0)
    })

    it('should have Pin/Unpin action in context menu', () => {
      render(<SidebarNoteList />)
      expect(screen.getAllByText('Unpin').length).toBeGreaterThan(0)
      expect(screen.getAllByText('Pin').length).toBeGreaterThan(0)
    })

    it('should have Delete action in context menu', () => {
      render(<SidebarNoteList />)
      expect(screen.getAllByText('Delete').length).toBeGreaterThan(0)
    })

    it('should call selectNote when clicking Open', () => {
      render(<SidebarNoteList />)
      const openButtons = screen.getAllByText('Open')
      fireEvent.click(openButtons[0])

      expect(selectNoteMock).toHaveBeenCalled()
    })

    it('should toggle pin when clicking Pin/Unpin', async () => {
      render(<SidebarNoteList />)
      const pinButtons = screen.getAllByText('Pin')
      fireEvent.click(pinButtons[0])

      await waitFor(() => {
        expect(updateNoteMock).toHaveBeenCalledWith(expect.any(String), { pinned: true })
      })
    })

    it('moves the note to trash with undo when clicking Delete', async () => {
      moveToTrashWithUndoMock.mockResolvedValue(undefined)
      render(<SidebarNoteList />)
      const deleteButtons = screen.getAllByText('Delete')
      fireEvent.click(deleteButtons[1])

      await waitFor(() => {
        expect(moveToTrashWithUndoMock).toHaveBeenCalledWith(expect.any(String))
      })
    })
  })

  describe('Error handling', () => {
    it('should handle pin toggle error', async () => {
      updateNoteMock.mockRejectedValue(new Error('Failed to update'))

      render(<SidebarNoteList />)
      const pinButtons = screen.getAllByText('Pin')
      fireEvent.click(pinButtons[0])

      await waitFor(() => {
        expect(consoleErrorSpy).toHaveBeenCalledWith('Failed to toggle pin:', expect.any(Error))
      })
    })

    it('should handle delete error', async () => {
      moveToTrashWithUndoMock.mockRejectedValue(new Error('Failed to delete'))

      render(<SidebarNoteList />)
      const deleteButtons = screen.getAllByText('Delete')
      fireEvent.click(deleteButtons[0])

      await waitFor(() => {
        expect(consoleErrorSpy).toHaveBeenCalledWith('Failed to delete note:', expect.any(Error))
      })
    })
  })

  describe('Locked state', () => {
    it('should show "Locked Note" when not unlocked', () => {
      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {},
        isUnlocked: false,
        isDecrypting: false,
      })

      render(<SidebarNoteList />)
      const lockedNotes = screen.getAllByText('Locked Note')
      expect(lockedNotes.length).toBeGreaterThan(0)
    })

    it('should show skeleton when decrypting', () => {
      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {},
        isUnlocked: true,
        isDecrypting: true,
      })

      render(<SidebarNoteList />)
      const skeletons = screen.getAllByTestId('skeleton')
      expect(skeletons.length).toBeGreaterThan(0)
    })
  })

  describe('Time formatting', () => {
    it('should display relative time for notes', () => {
      render(<SidebarNoteList />)
      const timeElements = screen.getAllByText(/ago/)
      expect(timeElements.length).toBeGreaterThan(0)
    })

    it("still lists a note whose date can't be parsed", () => {
      vi.mocked(useNotesStore).mockReturnValue({
        notes: [
          {
            id: 'note-invalid',
            title: 'Invalid Date Note',
            updatedAt: 'invalid-date',
            isTrashed: false,
          },
        ],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {
          'note-invalid': { title: 'Invalid Date Note', content: '', timestamp: Date.now() },
        },
        isUnlocked: true,
        isDecrypting: false,
      })

      render(<SidebarNoteList />)
      expect(screen.getByText('Invalid Date Note')).toBeInTheDocument()
    })

    it('should handle missing updatedAt', () => {
      vi.mocked(useNotesStore).mockReturnValue({
        notes: [
          {
            id: 'note-no-date',
            title: 'No Date Note',
            isTrashed: false,
          },
        ],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {
          'note-no-date': { title: 'No Date Note', content: '', timestamp: Date.now() },
        },
        isUnlocked: true,
        isDecrypting: false,
      })

      render(<SidebarNoteList />)
      expect(screen.getByText('No Date Note')).toBeInTheDocument()
    })
  })

  describe('Untitled notes', () => {
    it('should show "Untitled" for notes without title', () => {
      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {
          'note-1': { title: '', content: 'Some content', timestamp: Date.now() },
        },
        isUnlocked: true,
        isDecrypting: false,
      })

      vi.mocked(useNotesStore).mockReturnValue({
        notes: [mockNotes[0]],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      expect(screen.getByText('Untitled')).toBeInTheDocument()
    })
  })

  describe('Search with complex HTML content', () => {
    it('should filter notes with complex HTML and special characters', () => {
      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {
          'note-1': {
            title: 'HTML Test',
            content: '<p>Test <strong>bold</strong> <em>italic</em> content</p>',
            timestamp: Date.now(),
          },
        },
        isUnlocked: true,
        isDecrypting: false,
      })

      vi.mocked(useNotesStore).mockReturnValue({
        notes: [mockNotes[0]],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      const searchInput = screen.getByPlaceholderText('Search notes...')
      fireEvent.change(searchInput, { target: { value: 'bold' } })

      expect(screen.getByText('HTML Test')).toBeInTheDocument()
    })

    it('should filter notes with multiple consecutive spaces in content', () => {
      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {
          'note-1': {
            title: 'Spaces Test',
            content: '<p>Test    multiple     spaces</p>',
            timestamp: Date.now(),
          },
        },
        isUnlocked: true,
        isDecrypting: false,
      })

      vi.mocked(useNotesStore).mockReturnValue({
        notes: [mockNotes[0]],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      const searchInput = screen.getByPlaceholderText('Search notes...')
      fireEvent.change(searchInput, { target: { value: 'multiple' } })

      expect(screen.getByText('Spaces Test')).toBeInTheDocument()
    })

    it('should filter notes by tags when content is empty', () => {
      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {
          'note-1': {
            title: 'Tagged Note',
            content: '',
            timestamp: Date.now(),
          },
        },
        isUnlocked: true,
        isDecrypting: false,
      })

      vi.mocked(useNotesStore).mockReturnValue({
        notes: [mockNotes[0]],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      render(<SidebarNoteList />)
      const searchInput = screen.getByPlaceholderText('Search notes...')
      fireEvent.change(searchInput, { target: { value: 'important' } })

      expect(screen.getByText('Tagged Note')).toBeInTheDocument()
    })
  })

  describe('Date formatting edge cases', () => {
    it('should render notes when updatedAt is null', () => {
      vi.mocked(useNotesStore).mockReturnValue({
        notes: [
          {
            id: 'note-null-date',
            title: 'Null Date Note',
            updatedAt: null,
            isTrashed: false,
          },
        ],
        selectedNote: null,
        selectedFolder: null,
        selectNote: selectNoteMock,
        updateNote: updateNoteMock,
        moveToTrash: moveToTrashMock,
      } as any)

      vi.mocked(useDecryptedNotes).mockReturnValue({
        decryptedNotes: {
          'note-null-date': { title: 'Null Date Note', content: '', timestamp: Date.now() },
        },
        isUnlocked: true,
        isDecrypting: false,
      })

      render(<SidebarNoteList />)
      expect(screen.getByText('Null Date Note')).toBeInTheDocument()
    })
  })

  describe('Sort display text branches', () => {
    it('should display "Date Created" when sorted by created', async () => {
      render(<SidebarNoteList />)
      const dateCreatedItems = screen.getAllByText('Date Created')
      fireEvent.click(dateCreatedItems[0])

      await waitFor(() => {
        const sortButton = screen.getAllByText('Date Created')
        expect(sortButton.length).toBeGreaterThan(1) // One in dropdown, one as label
      })
    })

    it('should display "Title" when sorted by title', async () => {
      render(<SidebarNoteList />)
      const titleItems = screen.getAllByText('Title')
      fireEvent.click(titleItems[0])

      await waitFor(() => {
        const sortButton = screen.getAllByText('Title')
        expect(sortButton.length).toBeGreaterThan(1) // One in dropdown, one as label
      })
    })

    it('should display "Last Updated" by default', () => {
      render(<SidebarNoteList />)
      const lastUpdatedItems = screen.getAllByText('Last Updated')
      expect(lastUpdatedItems.length).toBeGreaterThan(1) // One in dropdown, one as label
    })
  })

  describe('Selection mode', () => {
    const enterSelect = () =>
      fireEvent.click(screen.getByRole('button', { name: /select$/i, pressed: false }))

    it('shows checkboxes and the bulk bar only while selecting', () => {
      render(<SidebarNoteList />)
      expect(screen.queryByTestId('bulk-bar')).not.toBeInTheDocument()
      expect(screen.queryByLabelText('Select Second Note')).not.toBeInTheDocument()

      enterSelect()
      expect(screen.getByTestId('bulk-bar')).toHaveAttribute('data-selected', '')
      expect(screen.getByLabelText('Select Second Note')).toBeInTheDocument()
      expect(screen.getByText('0 selected')).toBeInTheDocument()
    })

    it('toggles notes instead of opening them', () => {
      render(<SidebarNoteList />)
      enterSelect()

      fireEvent.click(screen.getByText('Second Note'))
      fireEvent.click(screen.getByLabelText('Select Third Note'))

      expect(selectNoteMock).not.toHaveBeenCalled()
      expect(screen.getByText('2 selected')).toBeInTheDocument()
      expect(
        screen.getByTestId('bulk-bar').getAttribute('data-selected')?.split(',').sort()
      ).toEqual(['note-2', 'note-3'])

      fireEvent.click(screen.getByText('Second Note'))
      expect(screen.getByText('1 selected')).toBeInTheDocument()
    })

    it('selects every listed note, never trashed ones', () => {
      render(<SidebarNoteList />)
      enterSelect()

      const all = screen.getByLabelText('Select all notes in the list')
      fireEvent.click(all)

      expect(screen.getByText('3 selected')).toBeInTheDocument()
      expect(screen.getByTestId('bulk-bar').getAttribute('data-selected')).not.toContain('note-4')
      expect(all).toHaveAttribute('data-state', 'checked')
    })

    it('starts from the context menu with that note selected', () => {
      render(<SidebarNoteList />)
      const selectItems = screen
        .getAllByTestId('context-menu-item')
        .filter((item) => item.textContent?.includes('Select'))
      fireEvent.click(selectItems[0])

      expect(screen.getByText('1 selected')).toBeInTheDocument()
    })

    it('ends on Escape, Done and when the bar finishes', () => {
      render(<SidebarNoteList />)
      enterSelect()
      fireEvent.keyDown(window, { key: 'Escape' })
      expect(screen.queryByTestId('bulk-bar')).not.toBeInTheDocument()

      enterSelect()
      const dialog = document.createElement('div')
      dialog.setAttribute('role', 'dialog')
      document.body.appendChild(dialog)
      fireEvent.keyDown(window, { key: 'Escape' })
      expect(screen.getByTestId('bulk-bar')).toBeInTheDocument()
      dialog.remove()

      fireEvent.click(screen.getByRole('button', { name: /done$/i, pressed: true }))
      expect(screen.queryByTestId('bulk-bar')).not.toBeInTheDocument()

      enterSelect()
      fireEvent.click(screen.getByText('bulk done'))
      expect(screen.queryByTestId('bulk-bar')).not.toBeInTheDocument()
    })
  })

  describe('On a phone', () => {
    afterEach(() => {
      sidebarState.isMobile = false
    })

    it('closes the drawer when a note is opened', () => {
      sidebarState.isMobile = true
      render(<SidebarNoteList />)
      fireEvent.click(screen.getByText('Second Note'))
      expect(selectNoteMock).toHaveBeenCalledWith('note-2')
      expect(sidebarState.setOpenMobile).toHaveBeenCalledWith(false)
    })

    it('leaves the drawer open on desktop', () => {
      render(<SidebarNoteList />)
      fireEvent.click(screen.getByText('Second Note'))
      expect(sidebarState.setOpenMobile).not.toHaveBeenCalled()
    })
  })
})
