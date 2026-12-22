import { useEffect } from 'react'
import { logger } from '@/lib/logger'
import { useNotesStore } from '@/stores/notesStore'

/** Marks notes that someone lost access to when the user comes back to the tab (#1001). */
export function useLostAccessRefresh() {
  useEffect(() => {
    let running = false
    const refresh = async () => {
      if (running || document.visibilityState === 'hidden') return
      running = true
      try {
        await useNotesStore.getState().refreshLostAccess()
      } catch (error) {
        logger.warn('Failed to look up who lost access:', error)
      } finally {
        running = false
      }
    }
    // Switching windows fires only focus, switching tabs may fire both
    window.addEventListener('focus', refresh)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.removeEventListener('focus', refresh)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [])
}
