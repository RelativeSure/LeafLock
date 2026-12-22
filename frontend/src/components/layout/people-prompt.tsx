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
import { usePeoplePromptStore, type PersonToConfirm } from '@/stores/contactKeys'

const TEXT: Record<PersonToConfirm['reason'], { title: string; intro: string; accept: string }> = {
  first: {
    title: 'Share with a new person?',
    intro:
      "You haven't shared with this person before, so LeafLock can't compare their key with an earlier one.",
    accept: 'Share',
  },
  changed: {
    title: 'Accept a different key?',
    intro:
      "The server's key is not the one LeafLock remembers. A password reset gives someone a new key. If they didn't reset their password, someone else may be trying to read your note.",
    accept: 'Accept and go on',
  },
  unlisted: {
    title: 'Keep their access?',
    intro:
      "LeafLock can't confirm that you gave everyone below access to this note. If you don't recognise someone, cancel and remove them first.",
    accept: 'Keep access and go on',
  },
}

function Person({ person }: { person: PersonToConfirm }) {
  const { publicKey, rememberedKey, reason } = person
  const differs = reason !== 'first' && rememberedKey !== publicKey
  return (
    <li className="rounded-md border p-3 text-sm">
      <p className="break-all">{person.email}</p>
      <div className="text-xs text-muted-foreground">
        {reason === 'unlisted' && <p>No record that you gave them access to this note.</p>}
        {differs && (
          <p>Before: {rememberedKey ? <KeyCode publicKey={rememberedKey} /> : 'not known'}</p>
        )}
        <p>
          {differs ? 'Now' : 'Code'}: <KeyCode publicKey={publicKey} />
        </p>
      </div>
    </li>
  )
}

/** Asks before a note key goes to someone the browser can't confirm; answers `confirmPeople()`. */
export function PeoplePrompt() {
  const question = usePeoplePromptStore((state) => state.question)

  // Nobody can answer once the layout is gone, for example after a logout
  useEffect(() => () => usePeoplePromptStore.getState().question?.refuse(), [])

  const people = question?.people ?? []
  const reason = (['unlisted', 'changed'] as const).find((r) => people.some((p) => p.reason === r))
  const text = TEXT[reason ?? 'first']

  return (
    <AlertDialog open={question !== null} onOpenChange={(open) => !open && question?.refuse()}>
      <AlertDialogContent className="max-h-[90vh] overflow-y-auto">
        <AlertDialogHeader>
          <AlertDialogTitle>{text.title}</AlertDialogTitle>
          <AlertDialogDescription>{text.intro}</AlertDialogDescription>
        </AlertDialogHeader>
        <ul className="space-y-2" aria-label="People to confirm">
          {people.map((person) => (
            <Person key={person.email} person={person} />
          ))}
        </ul>
        <p className="text-sm text-muted-foreground">
          Ask them, outside LeafLock, whether Settings &gt; Security shows them the same code. If it
          doesn't, cancel: someone else may be able to read the note. If you cancel, nothing
          changes.
        </p>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction onClick={() => question?.accept()}>{text.accept}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
