import { toast } from 'sonner'
import { useNotesStore } from '@/stores/notesStore'

/**
 * Move a note to the trash and offer Undo in the toast. Throws if the move fails,
 * so callers can show their own error.
 */
export async function moveToTrashWithUndo(noteId: string): Promise<void> {
  const wasSelected = useNotesStore.getState().selectedNote?.id === noteId
  await useNotesStore.getState().moveToTrash(noteId)

  toast.success('Note moved to trash', {
    action: {
      label: 'Undo',
      onClick: async () => {
        try {
          await useNotesStore.getState().restoreFromTrash(noteId)
          if (wasSelected) useNotesStore.getState().selectNote(noteId)
        } catch {
          toast.error('Could not restore the note. Find it in Trash.')
        }
      },
    },
  })
}

/**
 * Move several notes to the trash with one request and offer Undo in the toast.
 * Returns how many were moved. Throws if the request fails.
 */
export async function moveNotesToTrashWithUndo(noteIds: string[]): Promise<number> {
  const result = await useNotesStore.getState().bulkDeleteNotes(noteIds)
  const moved = result.successful
  if (moved === 0) {
    toast.error('No notes were moved to the trash')
    return 0
  }

  const label = moved === 1 ? '1 note' : `${moved} notes`
  toast.success(`${label} moved to trash`, {
    description: result.failed > 0 ? `${result.failed} could not be moved.` : undefined,
    action: {
      label: 'Undo',
      onClick: async () => {
        try {
          await useNotesStore.getState().bulkRestoreNotes(noteIds)
        } catch {
          toast.error('Could not restore the notes. Find them in Trash.')
        }
      },
    },
  })
  return moved
}
