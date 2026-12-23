/**
 * Editor for the selected note. It decrypts the note in the browser and
 * autosaves a second after the last edit, encrypting title and content first.
 * The toolbar holds pin, tags and the note's actions. A draft is stored on its
 * first save (#807). When the server has newer text than this editor started
 * from, autosave stops and the user chooses which text to keep (#837). A note
 * shared with someone is edited together (#893): useLiveNote then holds the text
 * and saves it.
 */

import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { NoteConflictError, isDraftNoteId, useNotesStore } from '../../stores/notesStore'
import { useAuthStore } from '@/stores/authStore'
import { LivePeople } from './live-people'
import { useLiveNote } from '@/hooks/use-live-note'
import { useNoteRefresh } from '@/hooks/use-note-refresh'
import { moveCursor, readText, writeTitle } from '@/live/live-document'
import { isReadOnly, isSharedWithMe } from '@/lib/note-access'
import { useEncryption } from '@/lib/encryption-context'
import { toast } from 'sonner'
import { moveToTrashWithUndo } from '@/stores/trashWithUndo'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { Lock, TagIcon, FileText, X, ShieldCheck } from 'lucide-react'
import { OldKeyRefusedError } from '@/stores/knownNoteKeys'
import { onBeforeLock } from '@/stores/unlockStore'
import { SaveTemplateDialog } from './save-template-dialog'
import { VersionHistoryDialog } from './version-history-dialog'
import { ShareLinkDialog } from './share-link-dialog'
import { ShareNoteDialog } from './share-note-dialog'
import { SharedNoteBar } from './shared-note-bar'
import { NoteActionsMenu } from './note-actions-menu'
import { NoteOwnerTools } from './note-owner-tools'
import { NoteConflictAlert } from './note-conflict-alert'
import { LostAccessBar } from './lost-access-bar'
import { EncryptionUnlockDialog } from './encryption-unlock-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
// Temporarily disable version history dialog to isolate post-login crash
import { RichTextEditor } from './rich-text-editor'
import { NoteBacklinks } from './note-link/note-backlinks'
import { logger } from '@/lib/logger'

interface SaveSnapshot {
  noteId: string
  folderId: string | null
  title: string
  content: string
  tags: string[]
}

const needsDefaultTitle = (title: string, content: string) => !title.trim() && !!content.trim()

/** "Dec 21, 2026, 09:30 AM" in the user's time zone. */
const timestampTitle = () =>
  new Date().toLocaleString('en-US', {
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })

/**
 * How long typing must pause before the note is saved. One second also keeps a tab under 60 saves
 * a minute; the server allows a user 100 requests a minute (#853).
 */
const AUTOSAVE_DELAY_MS = 1000

const saveErrorMessage = (error: unknown) => {
  if (error instanceof OldKeyRefusedError) {
    return 'Not saved: the server returned an older key. Copy your text to keep it.'
  }
  return (error as { code?: string })?.code === 'READ_ONLY'
    ? 'You can only read this note now. Copy your text to keep it.'
    : 'Failed to save note'
}

type SaveStatus = 'idle' | 'saving' | 'saved' | 'error'

function SaveStatusText({ status, hasConflict }: { status: SaveStatus; hasConflict: boolean }) {
  return (
    <span
      role="status"
      aria-live="polite"
      className={`text-xs whitespace-nowrap ${
        status === 'error' ? 'text-destructive' : 'text-muted-foreground'
      }`}
    >
      {status === 'saving' && 'Saving…'}
      {status === 'saved' && 'Saved'}
      {status === 'error' && (hasConflict ? 'Not saved' : 'Save failed')}
    </span>
  )
}

export function NoteEditor() {
  // Store and context integration
  const {
    selectedNote,
    updateNote,
    selectNote,
    isCreatingNote,
    saveDraftNote,
    createNote,
    noteReloadToken,
    loadLatest,
  } = useNotesStore()
  // A draft exists only in memory until its first autosave (#807).
  const isDraft = isDraftNoteId(selectedNote?.id)
  const sharedWithMe = isSharedWithMe(selectedNote)
  const readOnly = isReadOnly(selectedNote)
  const { isUnlocked, decryptNote } = useEncryption()

  const [title, setTitle] = useState('')
  const [displayContent, setDisplayContent] = useState('')
  const [noteTags, setNoteTags] = useState<string[]>([])
  const [isSaveTemplateOpen, setIsSaveTemplateOpen] = useState(false)
  const [isHistoryOpen, setIsHistoryOpen] = useState(false)
  const [isShareOpen, setIsShareOpen] = useState(false)
  const [isSharePeopleOpen, setIsSharePeopleOpen] = useState(false)
  const [isUnlockDialogOpen, setIsUnlockDialogOpen] = useState(false)
  // Whether the tab was unlocked the last time a note was set up (see below)
  const wasUnlockedRef = useRef(false)
  const [isDecrypting, setIsDecrypting] = useState(false)
  const [decryptError, setDecryptError] = useState('')
  // Save state shown in the toolbar for the note on screen
  const [saveStatus, setSaveStatus] = useState<SaveStatus>('idle')

  /**
   * Refs, read by effects and cleanups without re-rendering:
   * isSyncingRef: Prevents autosave from running during programmatic content sync
   * decryptedBaselineRef: Tracks original decrypted content to detect user edits
   * userEditedRef: Flags when user has made changes vs. initial decrypted content
   * saveTimeoutRef: Manages auto-save debouncing
   * mountedRef: Prevents state updates on unmounted component
   * lastSavedRef: Tracks last saved state to avoid duplicate saves
   */
  const isSyncingRef = useRef<{ syncing: boolean }>({ syncing: false })
  const decryptedBaselineRef = useRef<{ title: string; content: string }>({
    title: '',
    content: '',
  })
  const userEditedRef = useRef<boolean>(false)
  const saveTimeoutRef = useRef<number | null>(null)
  const mountedRef = useRef<boolean>(false)
  const isLive = Boolean(
    selectedNote &&
    !isDraft &&
    !selectedNote.isTrashed &&
    isUnlocked &&
    (sharedWithMe || selectedNote.isShared)
  )
  const ownId = useAuthStore((state) => state.user?.id)
  const titleInputRef = useRef<HTMLInputElement>(null)
  const titleCursorRef = useRef<[number, number] | null>(null)
  const showLiveTitle = (next: string) => {
    const input = titleInputRef.current
    // One's own typing is in the field already
    if (input && input === document.activeElement && input.value !== next) {
      const move = (position: number | null) => moveCursor(position ?? 0, input.value, next)
      titleCursorRef.current = [move(input.selectionStart), move(input.selectionEnd)]
    }
    setTitle(next)
  }
  // A new value puts the cursor at the end
  useLayoutEffect(() => {
    if (titleCursorRef.current) titleInputRef.current?.setSelectionRange(...titleCursorRef.current)
    titleCursorRef.current = null
  }, [title])
  const {
    doc: liveDoc,
    awareness: liveCursors,
    people: livePeople,
    status: liveStatus,
    hasConflict: hasLiveConflict,
    liveRef,
  } = useLiveNote({
    noteId: isLive && selectedNote ? selectedNote.id : null,
    beforeStart: async () => {
      await settleOwnSaves()
      setConflict(false)
    },
    onDocument: (doc) => setDisplayContent(readText(doc).content),
    onTitle: showLiveTitle,
    onSaveStatus: setSaveStatus,
    onSaveError: (error) => {
      logger.error('[Editor] Failed to save note:', error)
      toast.error(saveErrorMessage(error), { duration: 3000 })
    },
    onUnreadable: () => setDecryptError('Failed to decrypt note. The password may be incorrect.'),
    defaultTitle: timestampTitle,
  })

  // Draft id whose first save is in flight, and the previously selected id.
  // When the draft becomes a real note the selection changes, but the editor
  // must keep what the user typed instead of reloading the note.
  const promotingDraftRef = useRef<string | null>(null)
  const prevNoteIdRef = useRef<string | null>(null)
  const seenReloadRef = useRef(noteReloadToken)
  // Autosave state (#809): the snapshot waiting for the debounce, how many
  // saves are running, and the latest runSave (for effects with stale closures).
  const pendingSaveRef = useRef<SaveSnapshot | null>(null)
  const savesInFlightRef = useRef(0)
  const runSaveRef = useRef<
    ((snap: SaveSnapshot, flush: boolean, overwrite?: boolean) => Promise<void>) | null
  >(null)
  // The note was changed elsewhere: autosave waits for the user's choice. The
  // ref is for saves, which run outside rendering.
  const [hasConflict, setHasConflict] = useState(false)
  const conflictRef = useRef(false)
  const setConflict = (conflict: boolean) => {
    conflictRef.current = conflict
    setHasConflict(conflict)
  }
  const lastSavedRef = useRef<{ title: string; content: string; tagsKey: string }>({
    title: '',
    content: '',
    tagsKey: '',
  })

  const flushPendingSave = () => {
    const pending = pendingSaveRef.current
    if (!pending) return
    pendingSaveRef.current = null
    void runSaveRef.current?.(pending, true)
  }

  /** Save pending edits now and wait until no save is in flight (5 s at most). */
  const settleSaves = async () => {
    if (liveRef.current) await liveRef.current.settle()
    else await settleOwnSaves()
  }

  const settleOwnSaves = async () => {
    // The timer would save the same text again later
    if (saveTimeoutRef.current) {
      clearTimeout(saveTimeoutRef.current)
      saveTimeoutRef.current = null
    }
    const pending = pendingSaveRef.current
    if (pending) {
      pendingSaveRef.current = null
      await runSaveRef.current?.(pending, true)
    }
    const deadline = Date.now() + 5_000
    while (savesInFlightRef.current > 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 50))
    }
  }

  const handleDelete = () => {
    if (selectedNote && isDraftNoteId(selectedNote.id)) {
      // Nothing stored yet: just discard the draft
      selectNote(null)
      return
    }
    if (selectedNote) {
      moveToTrashWithUndo(selectedNote.id).catch((error) => {
        logger.error('Failed to move note to trash:', error)
        toast.error('Failed to move note to trash')
      })
    }
  }

  const handleDuplicate = async () => {
    if (!selectedNote || isDraftNoteId(selectedNote.id)) return
    try {
      // createNote encrypts the copy and selects it
      await createNote({
        title: `${title.trim() || 'Untitled'} (copy)`,
        content: displayContent,
        tags: noteTags,
        folderId: selectedNote.folderId,
      })
    } catch (error) {
      logger.error('Failed to duplicate note:', error)
      toast.error('Failed to duplicate note', { duration: 3000 })
    }
  }

  const handleTogglePin = async () => {
    if (selectedNote && !isDraftNoteId(selectedNote.id)) {
      try {
        await updateNote(selectedNote.id, { pinned: !selectedNote.pinned })
      } catch (error) {
        logger.error('Failed to toggle pin:', error)
      }
    }
  }

  // Autosave covers Cmd/Ctrl+S; just keep the browser's save dialog away.
  // Print (P) and bookmark (D) stay with the browser.
  useEffect(() => {
    if (!selectedNote) return
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 's') e.preventDefault()
    }

    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [selectedNote])

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (saveTimeoutRef.current) {
        clearTimeout(saveTimeoutRef.current)
        saveTimeoutRef.current = null
      }
      // Leaving the editor (e.g. to settings): save what is still pending
      flushPendingSave()
    }
  }, [])

  // Lock now (sidebar): save what's pending while the key is still loaded
  useEffect(() => onBeforeLock(settleSaves), [])

  // Switching notes: save the previous note's pending edit now. This runs
  // before the selection effect below, while the refs still describe the
  // previous note.
  useEffect(() => {
    if (pendingSaveRef.current && pendingSaveRef.current.noteId !== selectedNote?.id) {
      flushPendingSave()
    }
  }, [selectedNote?.id])

  // Reload or tab close: start the save and ask the browser to warn while it runs
  useEffect(() => {
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      flushPendingSave()
      if (savesInFlightRef.current > 0) {
        e.preventDefault()
        e.returnValue = ''
      }
    }
    window.addEventListener('beforeunload', onBeforeUnload)
    return () => window.removeEventListener('beforeunload', onBeforeUnload)
  }, [])

  // This effect syncs the editor with the opened note, whose content arrives
  // through async decryption. Moving its resets into render would mean reading
  // the draft-promotion refs during render, so the rule is off for it alone.
  /* eslint-disable react-hooks/set-state-in-effect */
  useEffect(() => {
    const prevId = prevNoteIdRef.current
    prevNoteIdRef.current = selectedNote?.id ?? null
    if (
      selectedNote &&
      prevId !== null &&
      prevId === promotingDraftRef.current &&
      !isDraftNoteId(selectedNote.id)
    ) {
      // Same note, now saved on the server: keep the editor state as typed.
      promotingDraftRef.current = null
      return
    }
    const isReload = seenReloadRef.current !== noteReloadToken
    seenReloadRef.current = noteReloadToken
    setSaveStatus('idle')
    setConflict(false)
    if (selectedNote) {
      setNoteTags(selectedNote.tags || [])

      // Always decrypt title and content since all notes are encrypted
      if (isUnlocked) {
        setIsDecrypting(true)
        setDecryptError('')

        const decryptData = async () => {
          try {
            isSyncingRef.current.syncing = true
            const live = liveRef.current
            if (live && isReload) await live.showSaved(selectedNote)
            // The document may have arrived already, with newer text
            const saved = await decryptNote(selectedNote)
            const decrypted = live?.text() ?? saved
            if (decrypted.title !== title) setTitle(decrypted.title)
            if (decrypted.content !== displayContent) setDisplayContent(decrypted.content)

            // Update decrypted baseline and clear user-edited flag
            decryptedBaselineRef.current = decrypted
            userEditedRef.current = false

            // Initialize last saved snapshot to the freshly decrypted state to avoid immediate autosave
            const tagsKey = (selectedNote.tags || []).slice().sort().join('|')
            lastSavedRef.current.title = decrypted.title.trim()
            lastSavedRef.current.content = decrypted.content.trim()
            lastSavedRef.current.tagsKey = tagsKey

            setIsDecrypting(false)
            isSyncingRef.current.syncing = false
          } catch (err) {
            logger.error('Decryption failed:', err)
            setDecryptError('Failed to decrypt note. The password may be incorrect.')
            if (title !== '') setTitle('')
            if (displayContent !== '') setDisplayContent('')
            setIsDecrypting(false)
            isSyncingRef.current.syncing = false
          }
        }

        decryptData()
      } else {
        // Opening a note while locked asks for the password; locking the tab
        // on purpose (Lock notes) doesn't ask straight back
        if (!wasUnlockedRef.current) setIsUnlockDialogOpen(true)
        if (title !== '') setTitle('')
        if (displayContent !== '') setDisplayContent('')
        decryptedBaselineRef.current = { title: '', content: '' }
        userEditedRef.current = false
      }

      // Don't automatically leave collaboration session
      // Only leave when explicitly sharing or closing
    }
    wasUnlockedRef.current = isUnlocked
  }, [selectedNote?.id, isUnlocked, noteReloadToken])
  /* eslint-enable react-hooks/set-state-in-effect */

  // A note with content but no title gets the current time as its title. Set
  // while rendering, not in an effect: the condition is false once it is set.
  if (selectedNote && !isLive && !readOnly && needsDefaultTitle(title, displayContent)) {
    setTitle(timestampTitle())
  }

  /**
   * The note was changed elsewhere and the user left without choosing: save
   * their text. The server keeps the other one in the note's history.
   */
  const saveUnattended = async ({ noteId, title, content, tags }: SaveSnapshot) => {
    conflictRef.current = false
    savesInFlightRef.current += 1
    try {
      await updateNote(noteId, { title, content, tags }, { overwrite: true })
      toast.info('The note was also changed somewhere else. That text is in its version history.')
    } catch (err) {
      logger.error('[Editor] Failed to save note:', err)
      toast.error(saveErrorMessage(err))
    } finally {
      savesInFlightRef.current -= 1
    }
  }

  /** Ask the user which text to keep, or keep theirs if the note is no longer on screen. */
  const handleConflict = async (snap: SaveSnapshot, isShown: boolean) => {
    if (!isShown || !mountedRef.current) return saveUnattended(snap)
    pendingSaveRef.current ??= snap
    setConflict(true)
    setSaveStatus('error')
  }

  const isLastSaved = (title: string, content: string, tagsKey: string) => {
    const saved = lastSavedRef.current
    return saved.title === title && saved.content === content && saved.tagsKey === tagsKey
  }

  // Save one snapshot of the editor. With flush=true the user has already left
  // the note (#809): another note may be on screen, so don't touch the title
  // input or the last-saved snapshot, which now belong to that note. All ref
  // checks happen before the first await, while they still describe snap.
  const runSave = async (snap: SaveSnapshot, flush: boolean, overwrite = false) => {
    if (conflictRef.current && !overwrite) {
      // Wait for the user's choice, but keep the edit in case they leave
      if (!flush) pendingSaveRef.current ??= snap
      else await saveUnattended(snap)
      return
    }
    if (!flush) {
      if (!mountedRef.current) return
      // Don't save while decrypting to avoid race conditions
      if (isDecrypting || isSyncingRef.current.syncing) return
    }
    // Only save after the user has actually edited content vs decrypted baseline
    if (!userEditedRef.current || !isUnlocked) return

    const trimmedTitle = snap.title.trim()
    const trimmedContent = snap.content.trim()
    // Don't save empty notes
    if (!trimmedTitle && !trimmedContent) return

    // Auto-generate title from timestamp if title is empty but content exists
    const finalTitle = trimmedTitle || timestampTitle()
    if (!trimmedTitle && !flush) setTitle(finalTitle)

    // Skip if unchanged vs last saved snapshot (by plaintext)
    const tagsKey = snap.tags.slice().sort().join('|')
    if (!overwrite && isLastSaved(finalTitle, trimmedContent, tagsKey)) return

    // Only report on saves for the note that is on screen
    const isShown = (id: string) => !flush && prevNoteIdRef.current === id
    savesInFlightRef.current += 1
    if (isShown(snap.noteId)) setSaveStatus('saving')
    try {
      let savedId = snap.noteId
      if (isDraftNoteId(snap.noteId)) {
        // First save of a draft creates the note (later ones update it)
        if (!flush) promotingDraftRef.current = snap.noteId
        const saved = await saveDraftNote(snap.noteId, {
          title: finalTitle,
          content: snap.content,
          tags: snap.tags,
          folderId: snap.folderId,
        })
        savedId = saved.id
      } else {
        // updateNote encrypts the title and content
        await updateNote(
          snap.noteId,
          { title: finalTitle, content: snap.content, tags: snap.tags },
          { overwrite }
        )
      }
      if (!flush) {
        lastSavedRef.current = { title: finalTitle, content: trimmedContent, tagsKey }
      }
      if (isShown(savedId) || isShown(snap.noteId)) setSaveStatus('saved')
    } catch (err) {
      if (err instanceof NoteConflictError) {
        await handleConflict({ ...snap, title: finalTitle }, isShown(snap.noteId))
        return
      }
      logger.error('[Editor] Failed to save note:', err)
      if (isShown(snap.noteId)) setSaveStatus('error')
      toast.error(saveErrorMessage(err), { duration: 3000 })
    } finally {
      savesInFlightRef.current -= 1
    }
  }

  useEffect(() => {
    runSaveRef.current = runSave
  })

  // Debounced autosave. A newer edit replaces the pending snapshot; leaving
  // the note flushes it (see the effects above) instead of dropping it.
  useEffect(() => {
    if (!selectedNote || isLive) return
    const snap: SaveSnapshot = {
      noteId: selectedNote.id,
      folderId: selectedNote.folderId,
      title,
      content: displayContent,
      tags: noteTags || [],
    }
    pendingSaveRef.current = snap
    const timeoutId = window.setTimeout(() => {
      if (pendingSaveRef.current === snap) pendingSaveRef.current = null
      void runSaveRef.current?.(snap, false)
    }, AUTOSAVE_DELAY_MS)
    saveTimeoutRef.current = timeoutId
    return () => {
      clearTimeout(timeoutId)
      if (saveTimeoutRef.current === timeoutId) saveTimeoutRef.current = null
    }
  }, [title, displayContent, noteTags, selectedNote?.id, isLive])

  /** The editor holds text the server doesn't have. */
  const hasEdits = () => {
    if (liveRef.current) return liveRef.current.hasUnsaved()
    // Still decrypting: the editor doesn't show this note yet
    if (isSyncingRef.current.syncing) return false
    if (conflictRef.current || savesInFlightRef.current > 0) return true
    const saved = lastSavedRef.current
    return (
      userEditedRef.current &&
      (title.trim() !== saved.title || displayContent.trim() !== saved.content)
    )
  }
  // Connected, changes arrive by themselves
  const refreshes = selectedNote && !isDraft && isUnlocked && !(isLive && liveStatus !== 'offline')
  useNoteRefresh(refreshes ? selectedNote.id : null, {
    shared: sharedWithMe || Boolean(selectedNote?.isShared),
    hasEdits,
  })

  const handleKeepMine = () => {
    if (!selectedNote) return
    if (liveRef.current) {
      void liveRef.current.resolve(true)
      return
    }
    pendingSaveRef.current = null
    setConflict(false)
    const { id: noteId, folderId } = selectedNote
    void runSave({ noteId, folderId, title, content: displayContent, tags: noteTags }, false, true)
  }

  const handleLoadOther = async () => {
    if (!selectedNote) return
    try {
      if (liveRef.current) {
        await liveRef.current.resolve(false)
        return
      }
      await loadLatest(selectedNote.id)
      // The editor decrypts the note again, which also clears the conflict
      pendingSaveRef.current = null
      userEditedRef.current = false
    } catch (error) {
      logger.error('Failed to load the other version:', error)
      toast.error('Could not load the note')
    }
  }

  const handleUnlock = () => {
    // Trigger re-decryption by updating the effect dependency
    if (selectedNote) {
      setIsDecrypting(true)
    }
  }

  // Tags changed outside the editor (bulk tagging in the sidebar): take them,
  // so the next save doesn't put the old tags back. Runs only when the stored
  // tags change.
  const storeTagsKey = (selectedNote?.tags || []).slice().sort().join('|')
  const [seenTagsKey, setSeenTagsKey] = useState(storeTagsKey)
  if (storeTagsKey !== seenTagsKey) {
    setSeenTagsKey(storeTagsKey)
    if (selectedNote) setNoteTags(selectedNote.tags || [])
  }
  useEffect(() => {
    if (selectedNote) lastSavedRef.current.tagsKey = storeTagsKey
  }, [storeTagsKey])

  const changeTags = (tags: string[]) => {
    setNoteTags(tags)
    // Autosave stores them with the text; live editing saves only the text
    if (!isLive || !selectedNote) return
    updateNote(selectedNote.id, { tags }).catch((error) => {
      logger.error('Failed to change the tags:', error)
      toast.error('Failed to change the tags')
    })
  }

  const handleAddTag = (tagName: string) => {
    if (!noteTags.includes(tagName)) changeTags([...noteTags, tagName])
  }

  const handleRemoveTag = (tagName: string) => {
    changeTags(noteTags.filter((t) => t !== tagName))
  }

  if (!selectedNote) {
    return (
      <div className="flex-1 flex items-center justify-center text-muted-foreground">
        <div className="text-center space-y-2">
          <FileText className="h-16 w-16 mx-auto opacity-50" />
          <p className="text-lg">Select a note to start editing</p>
          <p className="text-sm">Or create a new one from the sidebar</p>
        </div>
      </div>
    )
  }

  if (selectedNote.encrypted && !isUnlocked) {
    return (
      <>
        <div className="flex-1 flex items-center justify-center text-muted-foreground">
          <div className="text-center space-y-4 max-w-md">
            <div className="w-16 h-16 rounded-full bg-primary/10 flex items-center justify-center mx-auto">
              <Lock className="h-8 w-8 text-primary" />
            </div>
            <div className="space-y-2">
              <h3 className="text-lg font-semibold text-foreground">This note is encrypted</h3>
              <p className="text-sm">Enter your encryption password to view and edit this note.</p>
            </div>
            <Button onClick={() => setIsUnlockDialogOpen(true)} className="gap-2">
              <ShieldCheck className="h-4 w-4" />
              Unlock Note
            </Button>
          </div>
        </div>
        <EncryptionUnlockDialog
          open={isUnlockDialogOpen}
          onOpenChange={setIsUnlockDialogOpen}
          onUnlock={handleUnlock}
        />
      </>
    )
  }

  return (
    <div className="flex-1 flex flex-col h-full bg-background">
      {sharedWithMe && <SharedNoteBar key={selectedNote.id} note={selectedNote} />}
      <LostAccessBar
        note={selectedNote}
        onReview={() => void settleSaves().then(() => setIsSharePeopleOpen(true))}
      />
      {/* Toolbar - Responsive */}
      <div className="border-b border-border p-2 sm:p-4 flex items-center justify-between gap-2 sm:gap-4 flex-shrink-0 overflow-x-auto">
        <div className="flex items-center gap-2 flex-1 flex-wrap">
          {!sharedWithMe && (
            <NoteOwnerTools
              pinned={Boolean(selectedNote.pinned)}
              isDraft={isDraft}
              noteTags={noteTags}
              onTogglePin={handleTogglePin}
              onAddTag={handleAddTag}
            />
          )}
        </div>

        <div className="flex items-center gap-2">
          <LivePeople people={livePeople} ownId={ownId} />
          {isLive && liveStatus === 'offline' && (
            <span className="text-xs whitespace-nowrap text-muted-foreground">
              Live updates paused
            </span>
          )}
          <SaveStatusText status={saveStatus} hasConflict={hasConflict || hasLiveConflict} />
          <NoteActionsMenu
            note={selectedNote}
            isDraft={isDraft}
            isOwner={!sharedWithMe}
            onDuplicate={handleDuplicate}
            onSaveTemplate={() => setIsSaveTemplateOpen(true)}
            // These show or send the note as it is saved, so let pending saves
            // land first. For the history, the latest edit may be what turns
            // the previous text into a version.
            onSharePeople={() => void settleSaves().then(() => setIsSharePeopleOpen(true))}
            onShareLink={() => void settleSaves().then(() => setIsShareOpen(true))}
            onHistory={() => void settleSaves().then(() => setIsHistoryOpen(true))}
            onDelete={handleDelete}
          />
        </div>
      </div>

      {/* Editor */}
      <div className="flex-1 flex flex-col p-4 sm:p-6 overflow-auto min-h-0">
        {decryptError && (
          <Alert variant="destructive" className="mb-4">
            <AlertDescription className="text-xs">{decryptError}</AlertDescription>
          </Alert>
        )}

        {(hasConflict || hasLiveConflict) && (
          <NoteConflictAlert
            onKeepMine={handleKeepMine}
            onLoadOther={() => void handleLoadOther()}
          />
        )}

        <Input
          ref={titleInputRef}
          value={title}
          readOnly={readOnly}
          onChange={(e) => {
            if (liveDoc) {
              writeTitle(liveDoc, e.target.value)
              return
            }
            setTitle(e.target.value)
            // Title-only edits must autosave too
            if (e.target.value.trim() !== (decryptedBaselineRef.current.title || '').trim()) {
              userEditedRef.current = true
            }
          }}
          placeholder="Add Title"
          aria-label="Note title"
          className="text-2xl sm:text-3xl font-bold mb-4 border-0 bg-transparent px-2 -mx-2"
          disabled={isDecrypting || isCreatingNote || (isLive && !liveDoc)}
        />

        {/* Tags */}
        {noteTags.length > 0 && (
          <div className="flex flex-wrap gap-2 mb-4">
            {noteTags.map((tag) => (
              <Badge key={tag} variant="secondary" className="gap-1">
                <TagIcon className="h-3 w-3" />
                {tag}
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-5 w-5 p-0 ml-1 hover:text-destructive"
                  onClick={() => handleRemoveTag(tag)}
                  aria-label={`Remove tag ${tag}`}
                >
                  <X className="h-3 w-3" />
                </Button>
              </Badge>
            ))}
          </div>
        )}

        <div className="flex-1 overflow-auto">
          <RichTextEditor
            // The editor can't switch to another document
            key={liveDoc?.guid ?? 'own'}
            liveDoc={liveDoc}
            liveCursors={liveCursors}
            content={displayContent}
            onChange={(html) => {
              if (html !== displayContent) {
                setDisplayContent(html)
                if (isLive) return
                // Mark as user-edited when diverging from decrypted baseline
                if (html.trim() !== (decryptedBaselineRef.current.content || '').trim()) {
                  userEditedRef.current = true
                }
              }
            }}
            placeholder="Start writing your note... Type [[ to link another note."
            disabled={isCreatingNote || (isLive && !liveDoc)}
            readOnly={readOnly}
          />
        </div>

        {!isDraft && <NoteBacklinks noteId={selectedNote.id} />}
      </div>

      {/* Save Template Dialog */}
      <SaveTemplateDialog
        open={isSaveTemplateOpen}
        onOpenChange={setIsSaveTemplateOpen}
        content={displayContent}
        tags={noteTags}
      />

      {!isDraft && !sharedWithMe && (
        <>
          <ShareNoteDialog
            key={`people-${selectedNote.id}`}
            noteId={selectedNote.id}
            open={isSharePeopleOpen}
            onOpenChange={setIsSharePeopleOpen}
          />
          <ShareLinkDialog
            key={`link-${selectedNote.id}`}
            noteId={selectedNote.id}
            open={isShareOpen}
            onOpenChange={setIsShareOpen}
          />
          <VersionHistoryDialog
            noteId={selectedNote.id}
            open={isHistoryOpen}
            onOpenChange={setIsHistoryOpen}
            current={{ title, content: displayContent }}
            beforeRestore={settleSaves}
          />
        </>
      )}

      <EncryptionUnlockDialog
        open={isUnlockDialogOpen}
        onOpenChange={setIsUnlockDialogOpen}
        onUnlock={handleUnlock}
      />
    </div>
  )
}
