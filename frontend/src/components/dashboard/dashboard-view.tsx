import React, { Suspense, useEffect } from 'react'
import { useNotesStore } from '@/stores/notesStore'

const NoteEditor = React.lazy(() =>
  import('./note-editor').then((m) => ({ default: m.NoteEditor }))
)

export function DashboardView() {
  const openDraftNote = useNotesStore((state) => state.openDraftNote)

  useEffect(() => {
    // ProtectedLayout has already loaded the notes and selected the last-seen
    // one. With nothing to show (e.g. a new account), open an unsaved draft
    // instead of storing an empty note on every visit (#807).
    if (!useNotesStore.getState().selectedNote) {
      openDraftNote()
    }
  }, [openDraftNote])

  return (
    <div className="h-full w-full flex flex-col bg-background">
      <Suspense
        fallback={
          <div className="flex h-full items-center justify-center">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary"></div>
          </div>
        }
      >
        <NoteEditor />
      </Suspense>
    </div>
  )
}
