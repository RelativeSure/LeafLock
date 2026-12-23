import { useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'
import type { Awareness } from 'y-protocols/awareness'
import type * as Y from 'yjs'
import { decryptNoteWithStoredKey, openLiveCipher } from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import { isReadOnly } from '@/lib/note-access'
import { LiveNote, type LiveSaveStatus, type LiveStatus, type Person } from '@/live/live-note'
import { personDescriber } from '@/live/person'
import { liveService } from '@/services/api/liveService'
import { socialService } from '@/services/api/socialService'
import { useAuthStore } from '@/stores/authStore'
import { NoteConflictError, useNotesStore } from '@/stores/notesStore'
import { onBeforeLock } from '@/stores/unlockStore'

interface Options {
  /** The shared note on screen, or null when it isn't edited live. */
  noteId: string | null
  /** Saves what the editor still holds from before the note was edited live. */
  beforeStart: () => Promise<void>
  onDocument: (doc: Y.Doc) => void
  onTitle: (title: string) => void
  onSaveStatus: (status: LiveSaveStatus) => void
  onSaveError: (error: unknown) => void
  onUnreadable: () => void
  /** The title of a note that has text but no title. */
  defaultTitle: () => string
}

// A note that was just left may still be saving; opening it again waits for that
const closing = new Map<string, Promise<void>>()

const storedNote = (noteId: string) =>
  useNotesStore.getState().notes.find((note) => note.id === noteId)

/** Edits a shared note together with others (#893). The document replaces the editor's text. */
export function useLiveNote({ noteId, ...callbacks }: Options) {
  const [doc, setDoc] = useState<Y.Doc | null>(null)
  const [awareness, setAwareness] = useState<Awareness | null>(null)
  const [people, setPeople] = useState<Person[]>([])
  const [status, setStatus] = useState<LiveStatus>('connecting')
  const [hasConflict, setHasConflict] = useState(false)
  const liveRef = useRef<LiveNote | null>(null)
  const callbacksRef = useRef(callbacks)
  useEffect(() => {
    callbacksRef.current = callbacks
  })

  useEffect(() => {
    if (!noteId) return
    let shown = true
    const whenShown =
      <T extends unknown[]>(run: (...args: T) => void) =>
      (...args: T) => {
        if (shown) run(...args)
      }
    const store = useNotesStore.getState()
    const live = new LiveNote(
      {
        open: (events) => liveService.open(noteId, events),
        fetchNote: () => store.fetchForLive(noteId),
        openCipher: openLiveCipher,
        decrypt: decryptNoteWithStoredKey,
        storedNote: () => storedNote(noteId),
        putInStore: (note) => store.takeLiveState(note),
        save: ({ title, content }, options) =>
          store.updateNote(noteId, { title: title.trim() || 'Untitled', content }, options),
        isConflict: (error) => error instanceof NoteConflictError,
        defaultTitle: () => callbacksRef.current.defaultTitle(),
        describePerson: personDescriber({
          ownId: useAuthStore.getState().user?.id,
          ownerEmail: storedNote(noteId)?.ownerEmail,
          getCollaborators: async () => socialService.getCollaborators(noteId),
        }),
      },
      {
        onDocument: whenShown((next: Y.Doc, nextAwareness: Awareness) => {
          setDoc(next)
          setAwareness(nextAwareness)
          callbacksRef.current.onDocument(next)
        }),
        onPeople: whenShown(setPeople),
        onTitle: whenShown((title: string) => callbacksRef.current.onTitle(title)),
        onStatus: whenShown(setStatus),
        onSaveStatus: whenShown((s: LiveSaveStatus) => callbacksRef.current.onSaveStatus(s)),
        onConflict: whenShown(setHasConflict),
        onOverwritten: () =>
          toast.info(
            'The note was also changed somewhere else. That text is in its version history.'
          ),
        // Also after leaving the note: the user must know that text was not saved
        onSaveError: (error) => callbacksRef.current.onSaveError(error),
        onUnreadable: whenShown(() => callbacksRef.current.onUnreadable()),
        onGone: () => {
          store
            .refreshNote(noteId, () => false)
            .then((result) => {
              if (result === 'gone') toast.info('This note is no longer shared with you')
            })
            .catch((error) => logger.warn('Failed to look for changes to the note:', error))
        },
      },
      { canEdit: !isReadOnly(storedNote(noteId)) }
    )
    liveRef.current = live
    const ready = (closing.get(noteId) ?? Promise.resolve()).then(() =>
      callbacksRef.current.beforeStart()
    )
    void ready.then(() => {
      if (shown) live.start()
    })

    const stopLockHook = onBeforeLock(() => live.settle())
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      if (!live.hasUnsaved()) return
      void live.settle()
      event.preventDefault()
      event.returnValue = ''
    }
    window.addEventListener('beforeunload', onBeforeUnload)

    return () => {
      shown = false
      liveRef.current = null
      stopLockHook()
      window.removeEventListener('beforeunload', onBeforeUnload)
      const closed = ready.then(() => live.close())
      closing.set(noteId, closed)
      void closed.finally(() => {
        if (closing.get(noteId) === closed) closing.delete(noteId)
      })
      setDoc(null)
      setAwareness(null)
      setPeople([])
      setStatus('connecting')
      setHasConflict(false)
    }
  }, [noteId])

  return { doc, awareness, people, status, hasConflict, liveRef }
}
