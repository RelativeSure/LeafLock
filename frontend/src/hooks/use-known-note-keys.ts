import { useEffect } from 'react'
import { EncryptionLockedError } from '@/lib/encryption-utils'
import { useEncryption } from '@/lib/encryption-context'
import { logger } from '@/lib/logger'
import { rememberNoteKeys } from '@/stores/knownNoteKeys'
import { useNotesStore } from '@/stores/notesStore'

/** Remembers the keys of all loaded notes, so that an older one is noticed later (#1005). */
export function useKnownNoteKeys() {
  const { isUnlocked } = useEncryption()
  const notes = useNotesStore((state) => state.notes)
  useEffect(() => {
    if (!isUnlocked) return
    rememberNoteKeys(notes).catch((error) => {
      if (error instanceof EncryptionLockedError) return
      logger.warn('Failed to remember the keys of the notes:', error)
    })
  }, [isUnlocked, notes])
}
