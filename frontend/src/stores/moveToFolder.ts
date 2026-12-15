import { toast } from 'sonner'
import { logger } from '@/lib/logger'
import { useNotesStore } from './notesStore'

/** Move one note into a folder (null: out of folders), in one request, with a toast. */
export async function moveNoteToFolder(noteId: string, folderId: string | null) {
  const { moveNotesToFolder, folders } = useNotesStore.getState()
  const folder = folders.find((f) => f.id === folderId)
  try {
    await moveNotesToFolder([noteId], folderId)
    toast.success(folder ? `Moved to ${folder.name}` : 'Took the note out of its folder')
  } catch (error) {
    logger.error('Move to folder failed:', error)
    toast.error('Could not move the note')
  }
}
