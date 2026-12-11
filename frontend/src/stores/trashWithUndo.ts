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
