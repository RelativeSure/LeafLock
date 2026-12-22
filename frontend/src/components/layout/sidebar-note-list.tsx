import { useState, useMemo, useEffect } from 'react'
import { useNotesStore } from '@/stores/notesStore'
import { useDecryptedNotes } from '@/hooks/use-decrypted-notes'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import {
  SidebarMenu,
  SidebarMenuItem,
  SidebarMenuButton,
  SidebarInput,
  useSidebar,
} from '@/components/ui/sidebar'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuRadioGroup,
  ContextMenuRadioItem,
  ContextMenuSeparator,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
  ContextMenuTrigger,
} from '@/components/ui/context-menu'
import {
  FileText,
  FolderInput,
  Lock,
  Pin,
  ArrowUpDown,
  Trash2,
  Search,
  X,
  ListChecks,
  Users,
  UserX,
} from 'lucide-react'
import { Checkbox } from '@/components/ui/checkbox'
import { BulkActionsBar } from './bulk-actions-bar'
import { formatDistanceToNow } from 'date-fns'
import { logger } from '@/lib/logger'
import { isSharedWithMe } from '@/lib/note-access'
import { toast } from 'sonner'
import { moveToTrashWithUndo } from '@/stores/trashWithUndo'
import { moveNoteToFolder } from '@/stores/moveToFolder'

type SortOption = 'updated' | 'created' | 'title'

export function SidebarNoteList() {
  const {
    notes,
    folders = [],
    selectedNote,
    selectedFolder,
    selectedTag,
    sharedOnly,
    selectNote,
    updateNote,
  } = useNotesStore()

  const [sortBy, setSortBy] = useState<SortOption>('updated')
  const [searchQuery, setSearchQuery] = useState('')
  const { isMobile, setOpenMobile } = useSidebar()
  const [selectMode, setSelecting] = useState(false)
  // Bulk actions work on the user's own notes only
  const selecting = selectMode && !sharedOnly
  const [picked, setPicked] = useState<string[]>([])

  const activeNotes = useMemo(
    () =>
      (notes || []).filter(
        (note) => !note.isTrashed && isSharedWithMe(note) === Boolean(sharedOnly)
      ),
    [notes, sharedOnly]
  )
  const { decryptedNotes, isUnlocked, isDecrypting } = useDecryptedNotes(activeNotes)

  const handleTogglePin = async (noteId: string, currentlyPinned: boolean) => {
    try {
      await updateNote(noteId, { pinned: !currentlyPinned })
    } catch (error) {
      logger.error('Failed to toggle pin:', error)
    }
  }

  const handleDelete = async (noteId: string) => {
    try {
      await moveToTrashWithUndo(noteId)
    } catch (error) {
      logger.error('Failed to delete note:', error)
      toast.error('Failed to move note to trash')
    }
  }

  // Notes that left the list (trashed, deleted) drop out of the selection
  const selectedIds = useMemo(
    () => picked.filter((id) => activeNotes.some((note) => note.id === id)),
    [picked, activeNotes]
  )

  const startSelecting = (noteId?: string) => {
    setSelecting(true)
    setPicked(noteId ? [noteId] : [])
  }

  const stopSelecting = () => {
    setSelecting(false)
    setPicked([])
  }

  const togglePicked = (noteId: string) => {
    setPicked((prev) =>
      prev.includes(noteId) ? prev.filter((id) => id !== noteId) : [...prev, noteId]
    )
  }

  useEffect(() => {
    if (!selecting) return
    const onKeyDown = (e: KeyboardEvent) => {
      // Escape in an open dialog or menu closes that, not selection mode
      const layerOpen = document.querySelector(
        '[role="dialog"], [role="alertdialog"], [role="menu"]'
      )
      if (e.key === 'Escape' && !layerOpen) stopSelecting()
    }
    // Capture phase: runs before an open dialog handles Escape and unmounts
    window.addEventListener('keydown', onKeyDown, true)
    return () => window.removeEventListener('keydown', onKeyDown, true)
  }, [selecting])

  const filteredNotes = useMemo(() => {
    let filtered = activeNotes

    if (selectedFolder) {
      filtered = filtered.filter((note) => note.folderId === selectedFolder)
    }

    if (selectedTag) {
      filtered = filtered.filter((note) => note.tags?.includes(selectedTag))
    }

    if (searchQuery.trim()) {
      const query = searchQuery.toLowerCase()
      filtered = filtered.filter((note) => {
        const decrypted = decryptedNotes[note.id]
        const title = decrypted?.title || ''
        const content = decrypted?.content || ''
        const cleanContent = content
          .replace(/<[^>]*>/g, ' ')
          .replace(/\s+/g, ' ')
          .toLowerCase()
        return (
          title.toLowerCase().includes(query) ||
          cleanContent.includes(query) ||
          (note.tags && note.tags.some((t) => t.toLowerCase().includes(query)))
        )
      })
    }

    return filtered
  }, [activeNotes, selectedFolder, selectedTag, searchQuery, decryptedNotes])

  const sortedNotes = useMemo(() => {
    return [...filteredNotes].sort((a, b) => {
      if (a.pinned && !b.pinned) return -1
      if (!a.pinned && b.pinned) return 1

      switch (sortBy) {
        case 'updated': {
          const aTime = a.updatedAt ? new Date(a.updatedAt).getTime() : 0
          const bTime = b.updatedAt ? new Date(b.updatedAt).getTime() : 0
          return bTime - aTime
        }
        case 'created': {
          const aTime = a.createdAt ? new Date(a.createdAt).getTime() : 0
          const bTime = b.createdAt ? new Date(b.createdAt).getTime() : 0
          return bTime - aTime
        }
        case 'title': {
          const aTitle = decryptedNotes[a.id]?.title || a.title || ''
          const bTitle = decryptedNotes[b.id]?.title || b.title || ''
          return aTitle.localeCompare(bTitle)
        }
        default:
          return 0
      }
    })
  }, [filteredNotes, sortBy, decryptedNotes])

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2">
      <div className="relative px-2 group-data-[collapsible=icon]:hidden">
        <Search className="absolute left-4 top-2 h-4 w-4 text-muted-foreground" />
        <SidebarInput
          placeholder="Search notes..."
          aria-label="Search notes"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          className="pl-8 pr-8"
        />
        {searchQuery && (
          <Button
            variant="ghost"
            size="icon"
            className="absolute right-2 top-0 h-8 w-8"
            onClick={() => setSearchQuery('')}
            aria-label="Clear search"
          >
            <X className="h-3 w-3" />
          </Button>
        )}
      </div>

      <div className="flex items-center gap-1 px-2 group-data-[collapsible=icon]:hidden">
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="ghost"
              size="sm"
              className="flex-1 justify-start gap-2 h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
            >
              <ArrowUpDown className="h-3 w-3" />
              {sortBy === 'updated'
                ? 'Last Updated'
                : sortBy === 'created'
                  ? 'Date Created'
                  : 'Title'}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start">
            <DropdownMenuItem onClick={() => setSortBy('updated')}>Last Updated</DropdownMenuItem>
            <DropdownMenuItem onClick={() => setSortBy('created')}>Date Created</DropdownMenuItem>
            <DropdownMenuItem onClick={() => setSortBy('title')}>Title</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        {!sharedOnly && (
          <Button
            variant={selecting ? 'secondary' : 'ghost'}
            size="sm"
            className="h-7 gap-1 px-2 text-xs"
            aria-pressed={selecting}
            onClick={() => (selecting ? stopSelecting() : startSelecting())}
          >
            <ListChecks className="h-3 w-3" />
            {selecting ? 'Done' : 'Select'}
          </Button>
        )}
      </div>

      {selecting && (
        <div className="flex items-center gap-2 px-4 text-xs text-muted-foreground group-data-[collapsible=icon]:hidden">
          <Checkbox
            id="select-all-notes"
            aria-label="Select all notes in the list"
            checked={
              sortedNotes.length > 0 && sortedNotes.every((n) => selectedIds.includes(n.id))
                ? true
                : selectedIds.length > 0
                  ? 'indeterminate'
                  : false
            }
            onCheckedChange={(checked) =>
              setPicked(checked === true ? sortedNotes.map((n) => n.id) : [])
            }
          />
          <span aria-live="polite">{selectedIds.length} selected</span>
        </div>
      )}

      <div className="min-h-0 min-w-0 flex-1 overflow-y-auto">
        <SidebarMenu>
          {sortedNotes.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-8 text-center text-muted-foreground px-2">
              <FileText className="h-6 w-6 opacity-50 mb-2" />
              <p className="text-xs">No notes found</p>
            </div>
          ) : (
            sortedNotes.map((note) => {
              const isSelected = selectedNote?.id === note.id
              const decrypted = decryptedNotes[note.id]
              const title = isUnlocked
                ? decrypted
                  ? decrypted.failed
                    ? "Can't decrypt"
                    : decrypted.title || 'Untitled'
                  : isDecrypting
                    ? null
                    : 'Untitled'
                : 'Locked Note'

              const timeAgo = note.updatedAt
                ? (() => {
                    try {
                      const date = new Date(note.updatedAt)
                      return isNaN(date.getTime())
                        ? ''
                        : formatDistanceToNow(date, { addSuffix: true })
                    } catch {
                      return ''
                    }
                  })()
                : ''

              return (
                <SidebarMenuItem
                  key={note.id}
                  className={selecting ? 'flex items-center gap-2 pl-2' : undefined}
                >
                  {selecting && (
                    <Checkbox
                      aria-label={`Select ${title ?? 'note'}`}
                      checked={selectedIds.includes(note.id)}
                      onCheckedChange={() => togglePicked(note.id)}
                    />
                  )}
                  <ContextMenu>
                    <ContextMenuTrigger asChild>
                      <SidebarMenuButton
                        isActive={selecting ? selectedIds.includes(note.id) : isSelected}
                        onClick={() => {
                          if (selecting) return togglePicked(note.id)
                          selectNote(note.id)
                          // On a phone the list is a drawer over the note: get it out of the way
                          if (isMobile) setOpenMobile(false)
                        }}
                        className="flex min-w-0 flex-1 flex-col items-start gap-0.5 h-auto py-2"
                      >
                        <div className="flex items-center gap-1.5 w-full">
                          {note.pinned && (
                            <Pin className="h-3 w-3 fill-current text-primary shrink-0" />
                          )}
                          <span className="truncate text-sm font-medium flex-1">
                            {title === null ? (
                              <Skeleton className="h-4 w-20 inline-block" />
                            ) : (
                              title
                            )}
                          </span>
                          {note.isShared && !sharedOnly && (
                            <Users
                              className="h-3 w-3 text-muted-foreground shrink-0"
                              aria-label="Shared with others"
                            />
                          )}
                          {note.hasLostAccess && (
                            <UserX
                              className="h-3 w-3 text-muted-foreground shrink-0"
                              aria-label="Someone lost access"
                            />
                          )}
                          {note.encrypted && (
                            <Lock className="h-3 w-3 text-muted-foreground shrink-0" />
                          )}
                        </div>
                        {note.ownerEmail && (
                          <span className="w-full truncate text-xs text-muted-foreground">
                            {note.ownerEmail}
                          </span>
                        )}
                        {timeAgo && (
                          <span className="text-[10px] text-muted-foreground">{timeAgo}</span>
                        )}
                      </SidebarMenuButton>
                    </ContextMenuTrigger>
                    <ContextMenuContent>
                      <ContextMenuItem onClick={() => selectNote(note.id)}>Open</ContextMenuItem>
                      {!sharedOnly && (
                        <>
                          {!selecting && (
                            <ContextMenuItem onClick={() => startSelecting(note.id)}>
                              <ListChecks className="h-4 w-4 mr-2" />
                              Select
                            </ContextMenuItem>
                          )}
                          <ContextMenuSeparator />
                          <ContextMenuItem
                            onClick={() => handleTogglePin(note.id, Boolean(note.pinned))}
                          >
                            <Pin className="h-4 w-4 mr-2" />
                            {note.pinned ? 'Unpin' : 'Pin'}
                          </ContextMenuItem>
                          <ContextMenuSub>
                            <ContextMenuSubTrigger>
                              <FolderInput className="h-4 w-4 mr-2" />
                              Move to folder
                            </ContextMenuSubTrigger>
                            <ContextMenuSubContent>
                              <ContextMenuRadioGroup
                                value={note.folderId ?? ''}
                                onValueChange={(value) => moveNoteToFolder(note.id, value || null)}
                              >
                                <ContextMenuRadioItem value="">No folder</ContextMenuRadioItem>
                                {folders.map((folder) => (
                                  <ContextMenuRadioItem key={folder.id} value={folder.id}>
                                    {folder.name}
                                  </ContextMenuRadioItem>
                                ))}
                              </ContextMenuRadioGroup>
                            </ContextMenuSubContent>
                          </ContextMenuSub>
                          <ContextMenuSeparator />
                          <ContextMenuItem
                            className="text-destructive"
                            onClick={() => handleDelete(note.id)}
                          >
                            <Trash2 className="h-4 w-4 mr-2" />
                            Delete
                          </ContextMenuItem>
                        </>
                      )}
                    </ContextMenuContent>
                  </ContextMenu>
                </SidebarMenuItem>
              )
            })
          )}
        </SidebarMenu>
      </div>

      {selecting && <BulkActionsBar selectedIds={selectedIds} onDone={stopSelecting} />}
    </div>
  )
}
