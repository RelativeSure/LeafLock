import { create } from 'zustand'
import type { IndexedNote } from '@/lib/note-links'

/**
 * Decrypted titles and content of the user's active notes, kept in memory only
 * (never persisted). Filled by the note editor from useDecryptedNotes; read by
 * note links, backlinks and the graph. Emptied when the vault locks.
 */
interface NoteIndexState {
  notes: IndexedNote[]
  byId: Record<string, IndexedNote>
  setNotes: (notes: IndexedNote[]) => void
}

export const useNoteIndexStore = create<NoteIndexState>((set) => ({
  notes: [],
  byId: {},
  setNotes: (notes) =>
    set({
      notes,
      byId: Object.fromEntries(notes.map((n) => [n.id.toLowerCase(), n])),
    }),
}))
