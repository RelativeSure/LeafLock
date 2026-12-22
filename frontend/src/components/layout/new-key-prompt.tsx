import { useEffect } from 'react'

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
} from '@/components/ui/alert-dialog'
import { useNewKeyStore } from '@/stores/contactKeys'

/** Asks before a note is encrypted for another public key than before; answers `confirmNewKeys()`. */
export function NewKeyPrompt() {
  const question = useNewKeyStore((state) => state.question)

  // Nobody can answer once the layout is gone, for example after a logout
  useEffect(() => () => useNewKeyStore.getState().question?.refuse(), [])

  return (
    <AlertDialog open={question !== null} onOpenChange={(open) => !open && question?.refuse()}>
      <AlertDialogContent className="max-h-[90vh] overflow-y-auto">
        <AlertDialogHeader>
          <AlertDialogTitle>Accept a different key?</AlertDialogTitle>
          <AlertDialogDescription>
            The server's key is not the one LeafLock remembers. A password reset gives someone a new
            key. If they didn't reset their password, someone else may be trying to read your note.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <ul className="space-y-2" aria-label="Different keys">
          {question?.people.map((person) => (
            <li key={person.email} className="rounded-md border p-3 text-sm">
              <p className="break-all">{person.email}</p>
              <p className="text-xs text-muted-foreground">
                Before:{' '}
                {person.rememberedKey ? <KeyCode publicKey={person.rememberedKey} /> : 'not known'}
              </p>
              <p className="text-xs text-muted-foreground">
                Now: <KeyCode publicKey={person.publicKey} />
              </p>
            </li>
          ))}
        </ul>
        <p className="text-sm text-muted-foreground">
          Ask them, outside LeafLock, whether Settings &gt; Security shows the code after
          &ldquo;Now&rdquo;. If you cancel, nothing changes.
        </p>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction onClick={() => question?.accept()}>Accept and go on</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
