import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { BulkActionsBar, BulkTagsDialog } from '../bulk-actions-bar'
import { useNotesStore } from '@/stores/notesStore'

vi.mock('@/stores/notesStore', () => ({ useNotesStore: vi.fn() }))

const trashMock = vi.fn()
vi.mock('@/stores/trashWithUndo', () => ({
  moveNotesToTrashWithUndo: (ids: string[]) => trashMock(ids),
}))

const ensureUnlockedMock = vi.fn()
vi.mock('@/stores/unlockStore', () => ({ ensureUnlocked: () => ensureUnlockedMock() }))

vi.mock('@/components/dashboard/export-dialog', () => ({
  ExportDialog: ({ open, notes }: { open: boolean; notes: { id: string }[] }) =>
    open ? <div data-testid="export-dialog">{notes.map((n) => n.id).join(',')}</div> : null,
}))

// Radix menus need real pointer events; render the items inline instead
vi.mock('@/components/ui/dropdown-menu', () => ({
  DropdownMenu: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuTrigger: ({ children }: { children: ReactNode }) => <>{children}</>,
  DropdownMenuContent: ({ children }: { children: ReactNode }) => <div role="menu">{children}</div>,
  DropdownMenuItem: ({ children, onClick }: { children: ReactNode; onClick: () => void }) => (
    <div role="menuitem" onClick={onClick}>
      {children}
    </div>
  ),
  DropdownMenuLabel: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuSeparator: () => <hr />,
}))

const { toastSuccess, toastError } = vi.hoisted(() => ({
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: toastSuccess, error: toastError } }))

const moveNotesToFolder = vi.fn()
const updateNotesTags = vi.fn()

const notes = [
  { id: 'n1', title: 'a', tags: ['work', 'home'] },
  { id: 'n2', title: 'b', tags: ['work'] },
  { id: 'n3', title: 'c', tags: [] },
]

beforeEach(() => {
  vi.clearAllMocks()
  moveNotesToFolder.mockResolvedValue(undefined)
  updateNotesTags.mockResolvedValue(undefined)
  ensureUnlockedMock.mockResolvedValue(undefined)
  vi.mocked(useNotesStore).mockReturnValue({
    notes,
    folders: [{ id: 'f1', name: 'Projects', color: '#000' }],
    tags: [
      { id: 't-work', name: 'work' },
      { id: 't-home', name: 'home' },
    ],
    moveNotesToFolder,
    updateNotesTags,
  } as unknown as ReturnType<typeof useNotesStore>)
})

describe('BulkActionsBar', () => {
  it('disables every action with nothing selected', () => {
    render(<BulkActionsBar selectedIds={[]} onDone={vi.fn()} />)
    for (const name of ['Move', 'Tags', 'Export', 'Trash']) {
      expect(screen.getByRole('button', { name })).toBeDisabled()
    }
  })

  it('moves the selection into a folder or out of folders', async () => {
    const onDone = vi.fn()
    render(<BulkActionsBar selectedIds={['n1', 'n2']} onDone={onDone} />)

    fireEvent.click(screen.getByRole('menuitem', { name: 'Projects' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(moveNotesToFolder).toHaveBeenCalledWith(['n1', 'n2'], 'f1')
    expect(toastSuccess).toHaveBeenCalledWith('Moved 2 notes to Projects')

    fireEvent.click(screen.getByRole('menuitem', { name: 'No folder' }))
    await waitFor(() => expect(moveNotesToFolder).toHaveBeenCalledWith(['n1', 'n2'], null))
  })

  it('keeps the selection when a move fails', async () => {
    moveNotesToFolder.mockRejectedValue(new Error('nope'))
    const onDone = vi.fn()
    render(<BulkActionsBar selectedIds={['n1']} onDone={onDone} />)

    fireEvent.click(screen.getByRole('menuitem', { name: 'Projects' }))
    await waitFor(() => expect(toastError).toHaveBeenCalledWith('Could not move the notes'))
    expect(onDone).not.toHaveBeenCalled()
  })

  it('asks before moving to the trash', async () => {
    trashMock.mockResolvedValue(2)
    const onDone = vi.fn()
    render(<BulkActionsBar selectedIds={['n1', 'n2']} onDone={onDone} />)

    fireEvent.click(screen.getByRole('button', { name: 'Trash' }))
    expect(await screen.findByText('Move 2 notes to the trash?')).toBeInTheDocument()
    expect(trashMock).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Move to trash' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(trashMock).toHaveBeenCalledWith(['n1', 'n2'])
  })

  it('unlocks before exporting the selected notes', async () => {
    render(<BulkActionsBar selectedIds={['n1', 'n3']} onDone={vi.fn()} />)
    fireEvent.click(screen.getByRole('button', { name: 'Export' }))
    expect(await screen.findByTestId('export-dialog')).toHaveTextContent('n1,n3')
    expect(ensureUnlockedMock).toHaveBeenCalled()
  })
})

describe('BulkTagsDialog', () => {
  const renderDialog = (noteIds = ['n1', 'n2'], onApplied = vi.fn()) =>
    render(<BulkTagsDialog open onOpenChange={vi.fn()} noteIds={noteIds} onApplied={onApplied} />)

  it('shows which tags all, some or none of the notes have', () => {
    renderDialog()
    expect(screen.getByRole('checkbox', { name: 'work' })).toHaveAttribute('data-state', 'checked')
    expect(screen.getByRole('checkbox', { name: 'home' })).toHaveAttribute(
      'data-state',
      'indeterminate'
    )
    expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled()
  })

  it('sends only the tags the user changed', async () => {
    const onApplied = vi.fn()
    renderDialog(['n1', 'n2'], onApplied)

    fireEvent.click(screen.getByRole('checkbox', { name: 'work' })) // all -> off
    fireEvent.click(screen.getByRole('checkbox', { name: 'home' })) // some -> on
    fireEvent.change(screen.getByLabelText('New tag name'), { target: { value: 'urgent' } })
    fireEvent.keyDown(screen.getByLabelText('New tag name'), { key: 'Enter' })
    expect(screen.getByText('(new)')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(onApplied).toHaveBeenCalled())
    expect(updateNotesTags).toHaveBeenCalledWith(['n1', 'n2'], ['urgent', 'home'], ['work'])
    expect(toastSuccess).toHaveBeenCalledWith('Updated tags on 2 notes')
  })

  it('typing an existing tag name checks that tag', () => {
    renderDialog(['n3'])
    fireEvent.change(screen.getByLabelText('New tag name'), { target: { value: 'home' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add' }))
    expect(screen.getByRole('checkbox', { name: 'home' })).toHaveAttribute('data-state', 'checked')
    expect(screen.queryByText('(new)')).not.toBeInTheDocument()
  })
})
