import { useEffect, useRef } from 'react'
import { toast } from 'sonner'
import { logger } from '@/lib/logger'
import { useNotesStore } from '@/stores/notesStore'

/**
 * Loads newer text of the open note when the user comes back to the tab, and
 * when they open a note that others can change. `hasEdits` keeps unsaved edits
 * from being replaced.
 */
export function useNoteRefresh(
  noteId: string | null,
  { shared, hasEdits }: { shared: boolean; hasEdits: () => boolean }
) {
  const hasEditsRef = useRef(hasEdits)
  useEffect(() => {
    hasEditsRef.current = hasEdits
  })

  useEffect(() => {
    if (!noteId) return
    let running = false
    const refresh = async () => {
      if (running || document.visibilityState === 'hidden') return
      running = true
      try {
        const result = await useNotesStore
          .getState()
          .refreshNote(noteId, () => hasEditsRef.current())
        if (result === 'gone') toast.info('This note is no longer shared with you')
      } catch (error) {
        logger.warn('Failed to look for changes to the note:', error)
      } finally {
        running = false
      }
    }
    if (shared) void refresh()
    // Switching windows fires only focus, switching tabs may fire both
    window.addEventListener('focus', refresh)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.removeEventListener('focus', refresh)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [noteId, shared])
}
