import { useEffect } from 'react'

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
import { useOldKeyStore } from '@/stores/knownNoteKeys'

/** Asks before an older key of a note is used again; answers `checkNoteKey()`. */
export function OldKeyPrompt() {
  const question = useOldKeyStore((state) => state.question)

  // Nobody can answer once the layout is gone, for example after a logout
  useEffect(() => () => useOldKeyStore.getState().question?.refuse(), [])

  return (
    <AlertDialog open={question !== null} onOpenChange={(open) => !open && question?.refuse()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Use an older key for this note?</AlertDialogTitle>
          <AlertDialogDescription>
            The server returned a key for this note that is not the latest one LeafLock knows.
            Someone who lost access to the note may be able to read what you save with it.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <p className="rounded-md border p-3 text-sm break-words">{question?.title}</p>
        <p className="text-sm text-muted-foreground">
          This is expected if the server was restored from a backup. Ask whoever runs it. If you use
          the older key, check afterwards who has access to the note. If you cancel, nothing is sent
          and your changes are not saved.
        </p>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction onClick={() => question?.accept()}>Use older key</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
