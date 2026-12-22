import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'

interface NoteConflictAlertProps {
  onLoadOther: () => void
  onKeepMine: () => void
}

/** Shown when the note was changed elsewhere while this editor had unsaved edits. */
export function NoteConflictAlert({ onLoadOther, onKeepMine }: NoteConflictAlertProps) {
  return (
    <Alert variant="destructive" className="mb-4">
      <AlertTitle>This note was changed somewhere else</AlertTitle>
      <AlertDescription className="space-y-3">
        <p>
          Your latest edits are not saved. If you keep yours, the other text goes to the note's
          version history.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={onKeepMine}>
            Keep mine
          </Button>
          <Button size="sm" variant="outline" onClick={onLoadOther}>
            Discard mine and load the other
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  )
}
