/**
 * NoteEditor Component
 *
 * Purpose: Central component for creating, editing, and managing encrypted notes.
 * Implements end-to-end encryption, real-time collaboration, auto-save functionality,
 * and comprehensive note management features including tagging, sharing, and templating.
 *
 * User Experience Goals:
 * - Seamless editing experience with auto-save and conflict resolution
 * - Intuitive toolbar with contextual actions (pin, share, tag, etc.)
 * - Real-time collaboration indicators and user presence
 * - Progressive disclosure of advanced features
 * - Responsive design for mobile and desktop editing
 *
 * Security Considerations:
 * - All note content is encrypted using AES-256 before storage
 * - Encryption keys are never transmitted to the server
 * - Collaboration sessions are secured with unique session tokens
 * - Content is decrypted only in memory, never stored unencrypted
 * - Auto-save encrypts content transparently on each save interval
 *
 * Performance Optimizations:
 * - Debounced auto-save (500ms) to reduce API calls
 * - Content diffing to avoid unnecessary saves
 * - Memoized encryption/decryption operations
 * - Optimistic UI updates for better perceived performance
 * - Lazy loading of collaboration features
 *
 * Integration Points:
 * - NotesStore: Manages note CRUD operations and state
 * - CollaborationContext: Handles real-time multi-user editing
 * - EncryptionContext: Provides encryption/decryption capabilities
 * - RichTextEditor: Handles content editing with formatting
 *
 * State Management Strategy:
 * - Local state for UI controls (tags, dialogs, loading states)
 * - Ref-based state for tracking user edits and save baselines
 * - Store integration for persistent note data
 * - Context providers for cross-cutting concerns (encryption, collaboration)
 */

import { useEffect, useRef, useState } from 'react'
import { isDraftNoteId, useNotesStore } from '../../stores/notesStore'
import { useEncryption } from '@/lib/encryption-context'
import { toast } from 'sonner'
import { moveToTrashWithUndo } from '@/stores/trashWithUndo'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import {
  Lock,
  TagIcon,
  MoreVertical,
  Trash2,
  Copy,
  FileText,
  X,
  Plus,
  ShieldCheck,
  Pin,
  History,
  FolderInput,
} from 'lucide-react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { moveNoteToFolder } from '@/stores/moveToFolder'
import { onBeforeLock } from '@/stores/unlockStore'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { SaveTemplateDialog } from './save-template-dialog'
import { VersionHistoryDialog } from './version-history-dialog'
// Temporarily disable collaboration bar to isolate post-login crash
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

export function NoteEditor() {
  // Store and context integration
  const {
    selectedNote,
    updateNote,
    selectNote,
    tags,
    folders = [],
    createTag,
    isCreatingNote,
    saveDraftNote,
    createNote,
    noteReloadToken,
  } = useNotesStore()
  // A draft exists only in memory until its first autosave (#807).
  const isDraft = isDraftNoteId(selectedNote?.id)
  const { isUnlocked, encryptText, decryptText, encryptionVersion } = useEncryption()

  // Component state management
  const [title, setTitle] = useState('')
  const [displayContent, setDisplayContent] = useState('')
  const [noteTags, setNoteTags] = useState<string[]>([])
  const [isAddingTag, setIsAddingTag] = useState(false)
  const [newTagName, setNewTagName] = useState('')
  const [isSaveTemplateOpen, setIsSaveTemplateOpen] = useState(false)
  const [isHistoryOpen, setIsHistoryOpen] = useState(false)
  const [isUnlockDialogOpen, setIsUnlockDialogOpen] = useState(false)
  // Whether the tab was unlocked the last time a note was set up (see below)
  const wasUnlockedRef = useRef(false)
  const [isDecrypting, setIsDecrypting] = useState(false)
  const [decryptError, setDecryptError] = useState('')
  // Save state shown in the toolbar for the note on screen
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle')

  /**
   * Ref-based State Management
   *
   * Purpose: Uses refs for state that doesn't trigger re-renders but needs
   * to persist across renders and be accessible in effect cleanup functions.
   *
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
  // Draft id whose first save is in flight, and the previously selected id.
  // When the draft becomes a real note the selection changes, but the editor
  // must keep what the user typed instead of reloading the note.
  const promotingDraftRef = useRef<string | null>(null)
  const prevNoteIdRef = useRef<string | null>(null)
  // Autosave state (#809): the snapshot waiting for the debounce, how many
  // saves are running, and the latest runSave (for effects with stale closures).
  const pendingSaveRef = useRef<SaveSnapshot | null>(null)
  const savesInFlightRef = useRef(0)
  const runSaveRef = useRef<((snap: SaveSnapshot, flush: boolean) => Promise<void>) | null>(null)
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
    setSaveStatus('idle')
    if (selectedNote) {
      setNoteTags(selectedNote.tags || [])

      // Always decrypt title and content since all notes are encrypted
      if (isUnlocked) {
        setIsDecrypting(true)
        setDecryptError('')

        const decryptData = async () => {
          try {
            isSyncingRef.current.syncing = true
            // Decrypt title
            const decryptedTitle = selectedNote.title ? await decryptText(selectedNote.title) : ''
            if (decryptedTitle !== title) {
              setTitle(decryptedTitle)
            }

            // Decrypt content if it exists
            if (selectedNote.content) {
              const decryptedContent = await decryptText(selectedNote.content)
              if (decryptedContent !== displayContent) {
                setDisplayContent(decryptedContent)
              }
            } else {
              if (displayContent !== '') setDisplayContent('')
            }

            // Update decrypted baseline and clear user-edited flag
            decryptedBaselineRef.current = {
              title: selectedNote.title ? await decryptText(selectedNote.title) : '',
              content: selectedNote.content ? await decryptText(selectedNote.content) : '',
            }
            userEditedRef.current = false

            // Initialize last saved snapshot to the freshly decrypted state to avoid immediate autosave
            const trimmedTitle = (decryptedTitle || '').trim()
            const trimmedContent = (
              selectedNote.content ? await decryptText(selectedNote.content) : displayContent || ''
            ).trim()
            const tagsKey = (selectedNote.tags || []).slice().sort().join('|')
            lastSavedRef.current.title = trimmedTitle
            lastSavedRef.current.content = trimmedContent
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

  // Set default title with timestamp if title is empty and content exists
  useEffect(() => {
    if (selectedNote && !title.trim() && displayContent.trim()) {
      const now = new Date()
      const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone
      const timestamp = now.toLocaleString('en-US', {
        timeZone,
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
      setTitle(timestamp)
    }
  }, [displayContent, selectedNote, title])

  // Save one snapshot of the editor. With flush=true the user has already left
  // the note (#809): another note may be on screen, so don't touch the title
  // input or the last-saved snapshot, which now belong to that note. All ref
  // checks happen before the first await, while they still describe snap.
  const runSave = async (snap: SaveSnapshot, flush: boolean) => {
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
    let finalTitle = trimmedTitle
    if (!finalTitle) {
      const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone
      finalTitle = new Date().toLocaleString('en-US', {
        timeZone,
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
      if (!flush) setTitle(finalTitle)
    }

    // Skip if unchanged vs last saved snapshot (by plaintext)
    const tagsKey = snap.tags.slice().sort().join('|')
    if (
      lastSavedRef.current.title === finalTitle &&
      lastSavedRef.current.content === trimmedContent &&
      lastSavedRef.current.tagsKey === tagsKey
    ) {
      return
    }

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
        // Always encrypt title and content before saving
        const encryptedTitle = await encryptText(finalTitle)
        const encryptedContent = await encryptText(snap.content)
        await updateNote(snap.noteId, {
          title: encryptedTitle,
          content: encryptedContent,
          tags: snap.tags,
          encrypted: true,
          encryptionVersion,
        })
      }
      if (!flush) {
        lastSavedRef.current = { title: finalTitle, content: trimmedContent, tagsKey }
      }
      if (isShown(savedId) || isShown(snap.noteId)) setSaveStatus('saved')
    } catch (err) {
      logger.error('[Editor] Failed to save note:', err)
      if (isShown(snap.noteId)) setSaveStatus('error')
      toast.error('Failed to save note', { duration: 3000 })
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
    if (!selectedNote) return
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
    }, 500)
    saveTimeoutRef.current = timeoutId
    return () => {
      clearTimeout(timeoutId)
      if (saveTimeoutRef.current === timeoutId) saveTimeoutRef.current = null
    }
  }, [title, displayContent, noteTags, selectedNote?.id])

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
  useEffect(() => {
    if (!selectedNote) return
    setNoteTags(selectedNote.tags || [])
    lastSavedRef.current.tagsKey = storeTagsKey
  }, [storeTagsKey])

  const handleAddTag = (tagName: string) => {
    if (!noteTags.includes(tagName)) {
      setNoteTags([...noteTags, tagName])
    }
    setIsAddingTag(false)
  }

  const handleCreateAndAddTag = async () => {
    if (newTagName.trim()) {
      const tag = await createTag({ name: newTagName.trim() })
      handleAddTag(tag.name)
      setNewTagName('')
    }
  }

  const handleRemoveTag = (tagName: string) => {
    setNoteTags(noteTags.filter((t) => t !== tagName))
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
      {/* Toolbar - Responsive */}
      <div className="border-b border-border p-2 sm:p-4 flex items-center justify-between gap-2 sm:gap-4 flex-shrink-0 overflow-x-auto">
        <div className="flex items-center gap-2 flex-1 flex-wrap">
          <Button
            variant={selectedNote.pinned ? 'default' : 'outline'}
            disabled={isDraft}
            size="sm"
            onClick={handleTogglePin}
            className="gap-2"
          >
            <Pin className="h-4 w-4" />
            {selectedNote.pinned ? 'Pinned' : 'Pin'}
          </Button>

          {/* Versions temporarily disabled */}

          <Dialog open={isAddingTag} onOpenChange={setIsAddingTag}>
            <DialogTrigger asChild>
              <Button variant="outline" size="sm" className="gap-2 bg-transparent">
                <TagIcon className="h-4 w-4" />
                Add Tag
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Add Tags</DialogTitle>
              </DialogHeader>
              <div className="space-y-4">
                <div className="space-y-2">
                  <Label>Existing Tags</Label>
                  <div className="flex flex-wrap gap-2">
                    {(tags || []).map((tag) => (
                      <Button
                        key={tag.id}
                        variant={noteTags.includes(tag.name) ? 'default' : 'outline'}
                        size="sm"
                        onClick={() => handleAddTag(tag.name)}
                      >
                        {tag.name}
                      </Button>
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  <Label htmlFor="new-tag">Create New Tag</Label>
                  <div className="flex gap-2">
                    <Input
                      id="new-tag"
                      value={newTagName}
                      onChange={(e) => setNewTagName(e.target.value)}
                      placeholder="Tag name"
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          handleCreateAndAddTag()
                        }
                      }}
                    />
                    <Button onClick={handleCreateAndAddTag}>
                      <Plus className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              </div>
            </DialogContent>
          </Dialog>
        </div>

        <div className="flex items-center gap-2">
          <span
            role="status"
            aria-live="polite"
            className={`text-xs whitespace-nowrap ${
              saveStatus === 'error' ? 'text-destructive' : 'text-muted-foreground'
            }`}
          >
            {saveStatus === 'saving' && 'Saving…'}
            {saveStatus === 'saved' && 'Saved'}
            {saveStatus === 'error' && 'Save failed'}
          </span>
          {/* No Share button: notes are encrypted with the owner's key, so
              collaborators could not read them. Sharing returns with per-note
              keys (#837). */}

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="sm" aria-label="Note actions">
                <MoreVertical className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onClick={handleDuplicate} disabled={isDraft}>
                <Copy className="h-4 w-4 mr-2" />
                Duplicate
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => setIsSaveTemplateOpen(true)}>
                <FileText className="h-4 w-4 mr-2" />
                Save as Template
              </DropdownMenuItem>
              <DropdownMenuItem
                disabled={isDraft}
                onClick={() => {
                  // Let pending saves land first: the latest edit may be what
                  // turns the previous text into a version
                  void settleSaves().then(() => setIsHistoryOpen(true))
                }}
              >
                <History className="h-4 w-4 mr-2" />
                Version history
              </DropdownMenuItem>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger disabled={isDraft}>
                  <FolderInput className="h-4 w-4 mr-2" />
                  Move to folder
                </DropdownMenuSubTrigger>
                <DropdownMenuSubContent>
                  <DropdownMenuRadioGroup
                    value={selectedNote.folderId ?? ''}
                    onValueChange={(value) => moveNoteToFolder(selectedNote.id, value || null)}
                  >
                    <DropdownMenuRadioItem value="">No folder</DropdownMenuRadioItem>
                    {folders.map((folder) => (
                      <DropdownMenuRadioItem key={folder.id} value={folder.id}>
                        {folder.name}
                      </DropdownMenuRadioItem>
                    ))}
                  </DropdownMenuRadioGroup>
                </DropdownMenuSubContent>
              </DropdownMenuSub>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={handleDelete} className="text-destructive">
                <Trash2 className="h-4 w-4 mr-2" />
                Move to Trash
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Editor */}
      <div className="flex-1 flex flex-col p-4 sm:p-6 overflow-auto min-h-0">
        {decryptError && (
          <Alert variant="destructive" className="mb-4">
            <AlertDescription className="text-xs">{decryptError}</AlertDescription>
          </Alert>
        )}

        <Input
          value={title}
          onChange={(e) => {
            setTitle(e.target.value)
            // Title-only edits must autosave too
            if (e.target.value.trim() !== (decryptedBaselineRef.current.title || '').trim()) {
              userEditedRef.current = true
            }
          }}
          placeholder="Add Title"
          aria-label="Note title"
          className="text-2xl sm:text-3xl font-bold mb-4 border-0 bg-transparent px-2 -mx-2"
          disabled={isDecrypting || isCreatingNote}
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
            content={displayContent}
            onChange={(html) => {
              if (html !== displayContent) {
                setDisplayContent(html)
                // Mark as user-edited when diverging from decrypted baseline
                if (html.trim() !== (decryptedBaselineRef.current.content || '').trim()) {
                  userEditedRef.current = true
                }
              }
            }}
            placeholder="Start writing your note... Type [[ to link another note."
            disabled={isCreatingNote}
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

      {selectedNote && !isDraft && (
        <VersionHistoryDialog
          noteId={selectedNote.id}
          open={isHistoryOpen}
          onOpenChange={setIsHistoryOpen}
          current={{ title, content: displayContent }}
        />
      )}

      <EncryptionUnlockDialog
        open={isUnlockDialogOpen}
        onOpenChange={setIsUnlockDialogOpen}
        onUnlock={handleUnlock}
      />
    </div>
  )
}
