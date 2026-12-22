import { useState } from 'react'
import { LogOut, Users } from 'lucide-react'
import { toast } from 'sonner'
import { KeyCode } from '@/components/key-code'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { isReadOnly } from '@/lib/note-access'
import { logger } from '@/lib/logger'
import { leaveNote } from '@/stores/collaborators'
import type { Note } from '@/types'

/** Above a note someone else shares with the user: whose it is, and a way out. */
export function SharedNoteBar({ note }: { note: Note }) {
  const [leaving, setLeaving] = useState(false)

  const handleLeave = async () => {
    setLeaving(true)
    try {
      await leaveNote(note.id)
      toast.success('You left the note')
    } catch (error) {
      logger.error('Failed to leave the note:', error)
      toast.error('Could not leave the note')
      setLeaving(false)
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border bg-muted/30 px-4 py-2 text-sm sm:px-6">
      <Users className="h-4 w-4 shrink-0" aria-hidden />
      <p className="min-w-0 flex-1 break-words">
        Shared by {note.ownerEmail ?? 'someone else'}
        {isReadOnly(note) && ' · read only'}
        {note.senderPublicKey && (
          <span className="block text-xs text-muted-foreground">
            Their key code: <KeyCode publicKey={note.senderPublicKey} />
          </span>
        )}
      </p>
      <AlertDialog>
        <AlertDialogTrigger asChild>
          <Button variant="outline" size="sm" disabled={leaving} className="gap-2">
            <LogOut className="h-4 w-4" aria-hidden />
            Leave note
          </Button>
        </AlertDialogTrigger>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Leave this note?</AlertDialogTitle>
            <AlertDialogDescription>
              It disappears from your notes. Only its owner can share it with you again.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => void handleLeave()}>Leave note</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
