import { beforeEach, describe, expect, it, vi } from 'vitest'

const toastSuccess = vi.fn()
const toastError = vi.fn()
vi.mock('sonner', () => ({
  toast: {
    success: (...a: unknown[]) => toastSuccess(...a),
    error: (...a: unknown[]) => toastError(...a),
  },
}))

const state = {
  selectedNote: null as { id: string } | null,
  moveToTrash: vi.fn(),
  restoreFromTrash: vi.fn(),
  selectNote: vi.fn(),
}
vi.mock('@/stores/notesStore', () => ({
  useNotesStore: { getState: () => state },
}))

import { moveToTrashWithUndo } from '../trashWithUndo'

type UndoToast = { action: { label: string; onClick: () => Promise<void> } }
const undoAction = () => (toastSuccess.mock.calls[0][1] as UndoToast).action

describe('moveToTrashWithUndo', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    state.selectedNote = null
    state.moveToTrash.mockResolvedValue(undefined)
    state.restoreFromTrash.mockResolvedValue(undefined)
  })

  it('moves the note and offers Undo', async () => {
    await moveToTrashWithUndo('n1')

    expect(state.moveToTrash).toHaveBeenCalledWith('n1')
    expect(toastSuccess).toHaveBeenCalledWith('Note moved to trash', expect.any(Object))
    expect(undoAction().label).toBe('Undo')
  })

  it('Undo restores the note and reselects it if it was open', async () => {
    state.selectedNote = { id: 'n1' }
    await moveToTrashWithUndo('n1')

    await undoAction().onClick()

    expect(state.restoreFromTrash).toHaveBeenCalledWith('n1')
    expect(state.selectNote).toHaveBeenCalledWith('n1')
  })

  it('Undo does not change the selection for a note that was not open', async () => {
    state.selectedNote = { id: 'other' }
    await moveToTrashWithUndo('n1')

    await undoAction().onClick()

    expect(state.restoreFromTrash).toHaveBeenCalledWith('n1')
    expect(state.selectNote).not.toHaveBeenCalled()
  })

  it('tells the user when Undo fails', async () => {
    state.restoreFromTrash.mockRejectedValue(new Error('nope'))
    await moveToTrashWithUndo('n1')

    await undoAction().onClick()

    expect(toastError).toHaveBeenCalled()
  })

  it('throws and shows no toast when the move fails', async () => {
    state.moveToTrash.mockRejectedValue(new Error('offline'))

    await expect(moveToTrashWithUndo('n1')).rejects.toThrow('offline')
    expect(toastSuccess).not.toHaveBeenCalled()
  })
})
