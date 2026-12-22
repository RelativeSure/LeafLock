import {
  Copy,
  FileText,
  FolderInput,
  History,
  Link2,
  MoreVertical,
  Trash2,
  UserPlus,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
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
import { useNotesStore } from '@/stores/notesStore'
import type { Note } from '@/types'

interface NoteActionsMenuProps {
  note: Note
  isDraft: boolean
  /** Sharing, history, folders and the trash are for the owner only. */
  isOwner: boolean
  onDuplicate: () => void
  onSaveTemplate: () => void
  onSharePeople: () => void
  onShareLink: () => void
  onHistory: () => void
  onDelete: () => void
}

/** The menu behind the three dots in the editor's toolbar. */
export function NoteActionsMenu({
  note,
  isDraft,
  isOwner,
  onDuplicate,
  onSaveTemplate,
  onSharePeople,
  onShareLink,
  onHistory,
  onDelete,
}: NoteActionsMenuProps) {
  const { folders = [] } = useNotesStore()

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="sm" aria-label="Note actions">
          <MoreVertical className="h-4 w-4" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {isOwner && (
          <>
            <DropdownMenuItem disabled={isDraft} onClick={onSharePeople}>
              <UserPlus className="h-4 w-4 mr-2" />
              Share with people
            </DropdownMenuItem>
            <DropdownMenuItem disabled={isDraft} onClick={onShareLink}>
              <Link2 className="h-4 w-4 mr-2" />
              Share by link
            </DropdownMenuItem>
            <DropdownMenuSeparator />
          </>
        )}
        <DropdownMenuItem onClick={onDuplicate} disabled={isDraft}>
          <Copy className="h-4 w-4 mr-2" />
          Duplicate
        </DropdownMenuItem>
        <DropdownMenuItem onClick={onSaveTemplate}>
          <FileText className="h-4 w-4 mr-2" />
          Save as Template
        </DropdownMenuItem>
        {isOwner && (
          <>
            <DropdownMenuItem disabled={isDraft} onClick={onHistory}>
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
                  value={note.folderId ?? ''}
                  onValueChange={(value) => moveNoteToFolder(note.id, value || null)}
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
            <DropdownMenuItem onClick={onDelete} className="text-destructive">
              <Trash2 className="h-4 w-4 mr-2" />
              Move to Trash
            </DropdownMenuItem>
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
