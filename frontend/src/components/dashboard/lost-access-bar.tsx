import { UserX } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { isSharedWithMe } from '@/lib/note-access'
import type { Note } from '@/types'

/** Above the owner's note when someone lost access to it by resetting their password (#1001). */
export function LostAccessBar({ note, onReview }: { note: Note; onReview: () => void }) {
  if (!note.hasLostAccess || isSharedWithMe(note)) return null
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border bg-muted/30 px-4 py-2 text-sm sm:px-6">
      <UserX className="h-4 w-4 shrink-0" aria-hidden />
      <p className="min-w-0 flex-1">
        Someone you share this note with reset their password and can't open it any more.
      </p>
      <Button variant="outline" size="sm" onClick={onReview}>
        See who
      </Button>
    </div>
  )
}
