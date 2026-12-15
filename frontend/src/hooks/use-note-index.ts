import { useEffect, useMemo } from 'react'
import { useNotesStore, isDraftNoteId } from '@/stores/notesStore'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useDecryptedNotes } from '@/hooks/use-decrypted-notes'
import type { IndexedNote } from '@/lib/note-links'

/**
 * Keep the in-memory note index (decrypted titles and content of active
 * notes) up to date for note links, backlinks and the graph. Mount once, in
 * the app layout. Locked: the index is emptied.
 */
export function useNoteIndexSync() {
  const notes = useNotesStore((s) => s.notes)
  const active = useMemo(
    () => (notes || []).filter((n) => !n.isTrashed && !isDraftNoteId(n.id)),
    [notes]
  )
  const { decryptedNotes, isUnlocked } = useDecryptedNotes(active)
  const setNotes = useNoteIndexStore((s) => s.setNotes)

  useEffect(() => {
    if (!isUnlocked) {
      setNotes([])
      return
    }
    const indexed: IndexedNote[] = []
    for (const note of active) {
      const d = decryptedNotes[note.id]
      // Leave out notes that couldn't be decrypted
      if (!d || d.failed) continue
      indexed.push({ id: note.id, title: d.title, content: d.content })
    }
    setNotes(indexed)
  }, [active, decryptedNotes, isUnlocked, setNotes])
}
