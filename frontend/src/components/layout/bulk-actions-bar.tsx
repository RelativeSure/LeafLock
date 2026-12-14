import { useMemo, useState } from 'react'
import { toast } from 'sonner'
import { Download, Folder, FolderInput, Loader2, Tag, Trash2 } from 'lucide-react'
import { useNotesStore } from '@/stores/notesStore'
import { ensureUnlocked } from '@/stores/unlockStore'
import { moveNotesToTrashWithUndo } from '@/stores/trashWithUndo'
import { EncryptionLockedError } from '@/lib/encryption-utils'
import { logger } from '@/lib/logger'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { ExportDialog } from '@/components/dashboard/export-dialog'

const plural = (n: number) => (n === 1 ? '1 note' : `${n} notes`)

type TagState = boolean | 'indeterminate'

interface BulkActionsBarProps {
  selectedIds: string[]
  /** Called after an action that should end selection mode. */
  onDone: () => void
}

/** Actions for the notes selected in the sidebar list. */
export function BulkActionsBar({ selectedIds, onDone }: BulkActionsBarProps) {
  const { notes, folders, moveNotesToFolder } = useNotesStore()
  const [busy, setBusy] = useState<null | 'move' | 'trash'>(null)
  const [tagsOpen, setTagsOpen] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [confirmTrash, setConfirmTrash] = useState(false)

  const count = selectedIds.length
  const selectedNotes = useMemo(
    () => notes.filter((note) => selectedIds.includes(note.id)),
    [notes, selectedIds]
  )
  const none = count === 0

  const handleMove = async (folderId: string | null, folderName: string) => {
    setBusy('move')
    try {
      await moveNotesToFolder(selectedIds, folderId)
      toast.success(
        folderId
          ? `Moved ${plural(count)} to ${folderName}`
          : `Took ${plural(count)} out of folders`
      )
      onDone()
    } catch (error) {
      logger.error('Bulk move failed:', error)
      toast.error('Could not move the notes')
    } finally {
      setBusy(null)
    }
  }

  const handleTrash = async () => {
    setBusy('trash')
    try {
      const moved = await moveNotesToTrashWithUndo(selectedIds)
      if (moved > 0) onDone()
    } catch (error) {
      logger.error('Bulk trash failed:', error)
      toast.error('Could not move the notes to the trash')
    } finally {
      setBusy(null)
      setConfirmTrash(false)
    }
  }

  const handleExport = async () => {
    try {
      await ensureUnlocked()
      setExportOpen(true)
    } catch (error) {
      if (!(error instanceof EncryptionLockedError)) logger.error('Unlock failed:', error)
    }
  }

  return (
    <div
      role="toolbar"
      aria-label="Actions for selected notes"
      className="grid grid-cols-4 gap-1 px-2 group-data-[collapsible=icon]:hidden"
    >
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="outline"
            size="sm"
            className="h-11 flex-col gap-0.5 px-1 text-[11px]"
            disabled={none || busy !== null}
          >
            {busy === 'move' ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <FolderInput className="h-4 w-4" />
            )}
            Move
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start">
          <DropdownMenuLabel>Move {plural(count)} to</DropdownMenuLabel>
          <DropdownMenuSeparator />
          {folders.map((folder) => (
            <DropdownMenuItem key={folder.id} onClick={() => handleMove(folder.id, folder.name)}>
              <Folder className="mr-2 h-4 w-4" style={{ color: folder.color }} />
              {folder.name}
            </DropdownMenuItem>
          ))}
          {folders.length > 0 && <DropdownMenuSeparator />}
          <DropdownMenuItem onClick={() => handleMove(null, '')}>No folder</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>

      <Button
        variant="outline"
        size="sm"
        className="h-11 flex-col gap-0.5 px-1 text-[11px]"
        disabled={none || busy !== null}
        onClick={() => setTagsOpen(true)}
      >
        <Tag className="h-4 w-4" />
        Tags
      </Button>

      <Button
        variant="outline"
        size="sm"
        className="h-11 flex-col gap-0.5 px-1 text-[11px]"
        disabled={none || busy !== null}
        onClick={handleExport}
      >
        <Download className="h-4 w-4" />
        Export
      </Button>

      <Button
        variant="outline"
        size="sm"
        className="h-11 flex-col gap-0.5 px-1 text-[11px] text-destructive hover:text-destructive"
        disabled={none || busy !== null}
        onClick={() => setConfirmTrash(true)}
      >
        {busy === 'trash' ? (
          <Loader2 className="h-4 w-4 animate-spin" />
        ) : (
          <Trash2 className="h-4 w-4" />
        )}
        Trash
      </Button>

      <BulkTagsDialog
        open={tagsOpen}
        onOpenChange={setTagsOpen}
        noteIds={selectedIds}
        onApplied={onDone}
      />

      <ExportDialog
        open={exportOpen}
        onOpenChange={setExportOpen}
        notes={selectedNotes}
        mode="multiple"
      />

      <AlertDialog open={confirmTrash} onOpenChange={setConfirmTrash}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Move {plural(count)} to the trash?</AlertDialogTitle>
            <AlertDialogDescription>
              You can undo this right after, or restore them from Trash later.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy === 'trash'}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy === 'trash'}
              onClick={(e) => {
                e.preventDefault()
                void handleTrash()
              }}
            >
              {busy === 'trash' ? 'Moving…' : 'Move to trash'}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

interface BulkTagsDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  noteIds: string[]
  onApplied: () => void
}

/**
 * Tag picker for many notes. A tag starts checked when every selected note has
 * it, and half-checked when some do. Only the tags the user changes are sent.
 */
export function BulkTagsDialog({ open, onOpenChange, noteIds, onApplied }: BulkTagsDialogProps) {
  const { notes, tags, updateNotesTags } = useNotesStore()
  const [changes, setChanges] = useState<Record<string, boolean>>({})
  const [newTags, setNewTags] = useState<string[]>([])
  const [newTagName, setNewTagName] = useState('')
  const [saving, setSaving] = useState(false)

  const initial = useMemo(() => {
    const selected = notes.filter((note) => noteIds.includes(note.id))
    const state: Record<string, TagState> = {}
    for (const tag of tags) {
      const having = selected.filter((note) => note.tags.includes(tag.name)).length
      state[tag.name] = having === 0 ? false : having === selected.length ? true : 'indeterminate'
    }
    return state
  }, [notes, tags, noteIds])

  const reset = () => {
    setChanges({})
    setNewTags([])
    setNewTagName('')
  }

  const handleOpenChange = (next: boolean) => {
    if (!next) reset()
    onOpenChange(next)
  }

  const stateOf = (name: string): TagState =>
    name in changes ? changes[name] : (initial[name] ?? false)

  const addNewTag = () => {
    const name = newTagName.trim()
    if (!name) return
    if (name in initial) {
      setChanges((prev) => ({ ...prev, [name]: true }))
    } else if (!newTags.includes(name)) {
      setNewTags((prev) => [...prev, name])
    }
    setNewTagName('')
  }

  const add = [
    ...newTags,
    ...Object.entries(changes)
      .filter(([name, on]) => on && initial[name] !== true)
      .map(([name]) => name),
  ]
  const remove = Object.entries(changes)
    .filter(([name, on]) => !on && initial[name] !== false)
    .map(([name]) => name)

  const apply = async () => {
    setSaving(true)
    try {
      await updateNotesTags(noteIds, add, remove)
      toast.success(`Updated tags on ${plural(noteIds.length)}`)
      handleOpenChange(false)
      onApplied()
    } catch (error) {
      logger.error('Bulk tag update failed:', error)
      toast.error('Could not update the tags')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Tags for {plural(noteIds.length)}</DialogTitle>
          <DialogDescription>
            Checked tags go on every selected note; cleared tags come off. A dash means only some of
            the notes have it.
          </DialogDescription>
        </DialogHeader>

        <div className="max-h-64 space-y-1 overflow-y-auto">
          {tags.length === 0 && newTags.length === 0 && (
            <p className="text-sm text-muted-foreground">No tags yet. Create one below.</p>
          )}
          {tags.map((tag) => {
            const id = `bulk-tag-${tag.id}`
            const state = stateOf(tag.name)
            return (
              <div key={tag.id} className="flex min-h-9 items-center gap-2">
                <Checkbox
                  id={id}
                  checked={state}
                  onCheckedChange={(checked) =>
                    setChanges((prev) => ({ ...prev, [tag.name]: checked === true }))
                  }
                />
                <Label htmlFor={id} className="font-normal">
                  {tag.name}
                </Label>
              </div>
            )
          })}
          {newTags.map((name) => (
            <div key={name} className="flex min-h-9 items-center gap-2">
              <Checkbox
                id={`bulk-new-${name}`}
                checked
                onCheckedChange={() => setNewTags((prev) => prev.filter((n) => n !== name))}
              />
              <Label htmlFor={`bulk-new-${name}`} className="font-normal">
                {name} <span className="text-xs text-muted-foreground">(new)</span>
              </Label>
            </div>
          ))}
        </div>

        <div className="flex gap-2">
          <Input
            aria-label="New tag name"
            placeholder="New tag"
            value={newTagName}
            onChange={(e) => setNewTagName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                addNewTag()
              }
            }}
          />
          <Button variant="outline" onClick={addNewTag} disabled={!newTagName.trim()}>
            Add
          </Button>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => handleOpenChange(false)} disabled={saving}>
            Cancel
          </Button>
          <Button onClick={apply} disabled={saving || add.length + remove.length === 0}>
            {saving && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Apply
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
