import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { VersionHistoryDialog, htmlToText } from '../version-history-dialog'
import { useNotesStore } from '@/stores/notesStore'

vi.mock('@/stores/notesStore', () => ({ useNotesStore: vi.fn() }))

// Ciphertext in these tests is "enc:<plaintext>"
vi.mock('@/lib/encryption-context', () => ({
  useEncryption: () => ({
    decryptNote: async (v: { title: string; content: string }) => ({
      title: v.title.replace(/^enc:/, ''),
      content: v.content.replace(/^enc:/, ''),
    }),
  }),
}))

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

// Radix Select doesn't open in jsdom; a native select keeps the same contract
vi.mock('@/components/ui/select', () => ({
  Select: ({ value, onValueChange, children }: any) => (
    <select value={value} onChange={(e) => onValueChange(e.target.value)} data-testid="select">
      {children}
    </select>
  ),
  SelectTrigger: () => null,
  SelectValue: () => null,
  SelectContent: ({ children }: any) => <>{children}</>,
  SelectItem: ({ value, children }: any) => <option value={value}>{children}</option>,
}))

const versions = [
  {
    id: 'v2',
    noteId: 'n1',
    title: '',
    content: '',
    createdAt: '2026-12-10T10:00:00Z',
    createdBy: 'a',
    versionNumber: 2,
  },
  {
    id: 'v5',
    noteId: 'n1',
    title: '',
    content: '',
    createdAt: '2026-12-12T10:00:00Z',
    createdBy: 'a',
    versionNumber: 5,
  },
]
const bodies: Record<number, { title: string; content: string }> = {
  2: { title: 'enc:Old title', content: 'enc:<p>first draft</p>' },
  5: { title: 'enc:Title', content: 'enc:<p>second draft words</p>' },
}

const store = {
  getNoteVersionHistory: vi.fn(),
  getNoteVersion: vi.fn(),
  restoreNoteVersion: vi.fn(),
  deleteNoteVersion: vi.fn(),
  updateRetentionPolicy: vi.fn(),
}

function renderDialog(onOpenChange = vi.fn()) {
  render(
    <VersionHistoryDialog
      beforeRestore={async () => {}}
      noteId="n1"
      open
      onOpenChange={onOpenChange}
      current={{ title: 'Title', content: '<p>final draft words</p>' }}
    />
  )
  return onOpenChange
}

describe('VersionHistoryDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(useNotesStore).mockReturnValue(store as never)
    store.getNoteVersionHistory.mockResolvedValue({ versions, retentionPolicy: 20 })
    store.getNoteVersion.mockImplementation(async (_n: string, v: number) => ({
      ...versions.find((x) => x.versionNumber === v),
      ...bodies[v],
    }))
    store.restoreNoteVersion.mockResolvedValue(undefined)
    store.deleteNoteVersion.mockResolvedValue(undefined)
    store.updateRetentionPolicy.mockResolvedValue(undefined)
  })

  it('lists versions newest first and opens the newest', async () => {
    renderDialog()
    const list = await screen.findByRole('list', { name: 'Versions, newest first' })
    const items = within(list).getAllByRole('button')
    expect(items).toHaveLength(2)
    expect(items[0]).toHaveTextContent('Dec 12, 2026')
    expect(items[0]).toHaveAttribute('aria-pressed', 'true')
    await waitFor(() => expect(store.getNoteVersion).toHaveBeenCalledWith('n1', 5))
  })

  it('shows decrypted changes against the note now', async () => {
    const { container } = render(
      <VersionHistoryDialog
        beforeRestore={async () => {}}
        noteId="n1"
        open
        onOpenChange={vi.fn()}
        current={{ title: 'Title', content: '<p>final draft words</p>' }}
      />
    )
    expect(await screen.findByText('second', { selector: 'del' })).toBeInTheDocument()
    expect(screen.getByText('final', { selector: 'ins' })).toBeInTheDocument()
    // The ciphertext never reaches the page
    expect(container.textContent).not.toContain('enc:')
  })

  it('compares with another version', async () => {
    renderDialog()
    await screen.findByText('second', { selector: 'del' })
    const compare = screen.getAllByTestId('select')[1]
    fireEvent.change(compare, { target: { value: '2' } })
    await waitFor(() => expect(store.getNoteVersion).toHaveBeenCalledWith('n1', 2))
    expect(await screen.findByText('first', { selector: 'ins' })).toBeInTheDocument()
  })

  it('restores only after confirming, then closes', async () => {
    const onOpenChange = renderDialog()
    fireEvent.click(await screen.findByRole('button', { name: /Restore/ }))
    expect(store.restoreNoteVersion).not.toHaveBeenCalled()

    const confirm = await screen.findByRole('alertdialog')
    fireEvent.click(within(confirm).getByRole('button', { name: 'Restore' }))
    await waitFor(() => expect(store.restoreNoteVersion).toHaveBeenCalledWith('n1', 5))
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('deletes a version only after confirming, then reloads', async () => {
    renderDialog()
    fireEvent.click(await screen.findByRole('button', { name: 'Delete this version' }))
    const confirm = await screen.findByRole('alertdialog')
    fireEvent.click(within(confirm).getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(store.deleteNoteVersion).toHaveBeenCalledWith('n1', 'v5'))
    expect(store.getNoteVersionHistory).toHaveBeenCalledTimes(2)
  })

  it('shows and changes how many versions are kept', async () => {
    store.getNoteVersionHistory.mockResolvedValue({ versions, retentionPolicy: 50 })
    renderDialog()
    const retention = (await screen.findAllByTestId('select'))[0] as HTMLSelectElement
    await waitFor(() => expect(retention.value).toBe('50'))

    fireEvent.change(retention, { target: { value: '10' } })
    await waitFor(() => expect(store.updateRetentionPolicy).toHaveBeenCalledWith('n1', 10))
  })

  it('explains when there are no versions yet', async () => {
    store.getNoteVersionHistory.mockResolvedValue({ versions: [], retentionPolicy: 20 })
    renderDialog()
    expect(await screen.findByText(/No versions yet/)).toBeInTheDocument()
  })
})

describe('htmlToText', () => {
  it('keeps text and turns blocks into lines', () => {
    expect(
      htmlToText('<h1>Head</h1><p>One <strong>two</strong></p><ul><li>a</li><li>b</li></ul>')
    ).toBe('Head\nOne two\na\nb')
    expect(htmlToText('')).toBe('')
  })
})
