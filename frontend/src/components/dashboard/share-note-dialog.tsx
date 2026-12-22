import { useCallback, useEffect, useState } from 'react'
import { Trash2, Users } from 'lucide-react'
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
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { usePublicKey } from '@/hooks/use-public-key'
import { logger } from '@/lib/logger'
import { socialService, type LostAccess, type SharePermission } from '@/services/api'
import {
  getPeople,
  removeCollaborator,
  shareNoteWith,
  type PersonWithAccess,
} from '@/stores/collaborators'
import { isUserCancel } from '@/stores/contactKeys'
import { useNotesStore } from '@/stores/notesStore'

const PERMISSIONS: { value: SharePermission; label: string }[] = [
  { value: 'read', label: 'Can read' },
  { value: 'write', label: 'Can edit' },
]

/** What the server answers when it can't share with this address. */
const REFUSED: Record<string, string> = {
  USER_NOT_FOUND: 'Nobody on this server has that email address.',
  NO_KEYS: 'This person has to sign in once before you can share with them.',
  ALREADY_SHARED: 'You already share this note with them.',
}

function PermissionSelect({
  id,
  label,
  value,
  disabled,
  onChange,
}: {
  id?: string
  label?: string
  value: SharePermission
  disabled?: boolean
  onChange: (value: SharePermission) => void
}) {
  return (
    <Select
      value={value}
      disabled={disabled}
      onValueChange={(next) => onChange(next as SharePermission)}
    >
      <SelectTrigger id={id} aria-label={label} className="h-9 w-32 shrink-0">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {PERMISSIONS.map((permission) => (
          <SelectItem key={permission.value} value={permission.value}>
            {permission.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

/**
 * The code of the remembered key, the one the user last encrypted for. The key
 * the server returns now may be another one than when the note was shared.
 */
function PersonKey({ person }: { person: PersonWithAccess }) {
  const code = person.rememberedKey ?? person.publicKey
  return (
    <div className="text-xs">
      {code && (
        <p className="text-muted-foreground">
          <KeyCode publicKey={code} />
        </p>
      )}
      {person.publicKey !== person.rememberedKey && (
        <p className="text-destructive">
          {person.rememberedKey
            ? 'The server now returns a different key for this person.'
            : "LeafLock doesn't know which key the note was shared with."}
        </p>
      )}
    </div>
  )
}

interface ShareNoteDialogProps {
  noteId: string
  open: boolean
  onOpenChange: (open: boolean) => void
}

/** Shares a note with other accounts, and changes or takes away their access. */
export function ShareNoteDialog({ noteId, open, onOpenChange }: ShareNoteDialogProps) {
  const [people, setPeople] = useState<PersonWithAccess[]>([])
  const [lostAccess, setLostAccess] = useState<LostAccess[]>([])
  const [email, setEmail] = useState('')
  const [permission, setPermission] = useState<SharePermission>('read')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [removing, setRemoving] = useState<PersonWithAccess | null>(null)
  const ownKey = usePublicKey(open)

  const load = useCallback(async () => {
    try {
      const sharing = await getPeople(noteId)
      setPeople(sharing.people)
      setLostAccess(sharing.lostAccess)
      useNotesStore.getState().setNoteSharing(noteId, {
        isShared: sharing.people.length > 0,
        hasLostAccess: sharing.lostAccess.length > 0,
      })
    } catch (err) {
      if (isUserCancel(err)) return
      logger.error('Failed to load collaborators:', err)
      toast.error('Could not load who has access to this note')
    }
  }, [noteId])

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- state is set after the request
    if (open) void load()
  }, [open, load])

  const handleOpenChange = (next: boolean) => {
    if (!next) {
      setEmail('')
      setError('')
    }
    onOpenChange(next)
  }

  const run = async (action: () => Promise<void>, failed: (err: unknown) => void) => {
    setBusy(true)
    try {
      await action()
    } catch (err) {
      if (!isUserCancel(err)) failed(err)
    } finally {
      setBusy(false)
    }
  }

  const failWith = (message: string) => (err: unknown) => {
    logger.error(`${message}:`, err)
    toast.error(message)
  }

  const share = (address: string, allowed: SharePermission) => {
    setError('')
    void run(
      async () => {
        await shareNoteWith(noteId, address, allowed)
        setEmail('')
        toast.success(`Shared with ${address}`)
        await load()
      },
      (err) => {
        const { code, status, message } = err as {
          code?: string
          status?: number
          message?: string
        }
        const known = REFUSED[code ?? ''] ?? (status === 400 ? message : undefined)
        if (!known) logger.error('Failed to share the note:', err)
        setError(known ?? 'Could not share the note. Try again.')
      }
    )
  }

  const handleShare = (e: React.FormEvent) => {
    e.preventDefault()
    share(email.trim(), permission)
  }

  const handleDismiss = (person: LostAccess) =>
    run(async () => {
      await socialService.dismissLostAccess(noteId, person.userId)
      await load()
    }, failWith('Could not dismiss this. Try again.'))

  const handlePermission = (person: PersonWithAccess, next: SharePermission) =>
    run(async () => {
      await socialService.updateCollaborator(noteId, person.userId, next)
      await load()
    }, failWith('Could not change what they can do'))

  const handleRemove = (person: PersonWithAccess) =>
    run(async () => {
      await removeCollaborator(noteId, person.userId)
      toast.success(`${person.email} no longer has access`)
      await load()
    }, failWith('Could not take away their access. Try again.'))

  return (
    <>
      <Dialog open={open} onOpenChange={handleOpenChange}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Users className="h-5 w-5" aria-hidden />
              Share with people
            </DialogTitle>
            <DialogDescription>
              Your browser encrypts the note's key for each person. They need an account on this
              server.
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleShare} className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="share-email">Email address</Label>
              <div className="flex flex-wrap gap-2">
                <Input
                  id="share-email"
                  type="email"
                  autoComplete="off"
                  required
                  value={email}
                  aria-invalid={error !== ''}
                  aria-describedby={error ? 'share-error' : undefined}
                  onChange={(e) => {
                    setEmail(e.target.value)
                    setError('')
                  }}
                  className="min-w-48 flex-1"
                />
                <PermissionSelect
                  label="What they can do"
                  value={permission}
                  onChange={setPermission}
                />
                <Button type="submit" disabled={busy || !email.trim()}>
                  Share
                </Button>
              </div>
            </div>
            {error && (
              <p id="share-error" role="alert" className="text-sm text-destructive">
                {error}
              </p>
            )}
          </form>

          {lostAccess.length > 0 && (
            <div className="min-w-0 space-y-2">
              <h3 className="text-sm font-medium">Lost access</h3>
              <p className="text-xs text-muted-foreground">
                They reset their password, and their new key can't open this note. Once they have
                signed in again, you can share it with them again.
              </p>
              <ul className="space-y-2" aria-label="Lost access">
                {lostAccess.map((person) => (
                  <li
                    key={person.userId}
                    className="flex flex-wrap items-center gap-2 rounded-md border p-2 pl-3"
                  >
                    <div className="min-w-40 flex-1 text-sm">
                      <p className="break-all">{person.email}</p>
                      <p className="text-xs text-muted-foreground">
                        {person.permission === 'write' ? 'Could edit' : 'Could read'}
                      </p>
                    </div>
                    <Button
                      size="sm"
                      aria-label={`Share again with ${person.email}`}
                      disabled={busy}
                      onClick={() => share(person.email, person.permission)}
                    >
                      Share again
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      aria-label={`Dismiss ${person.email}`}
                      disabled={busy}
                      onClick={() => void handleDismiss(person)}
                    >
                      Dismiss
                    </Button>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {people.length > 0 && (
            <div className="min-w-0 space-y-2">
              <h3 className="text-sm font-medium">People with access</h3>
              <ul className="space-y-2" aria-label="People with access">
                {people.map((person) => (
                  <li
                    key={person.userId}
                    className="flex flex-wrap items-center gap-2 rounded-md border p-2 pl-3"
                  >
                    <div className="min-w-40 flex-1 text-sm">
                      <p className="break-all">{person.email}</p>
                      <PersonKey person={person} />
                    </div>
                    <PermissionSelect
                      label={`What ${person.email} can do`}
                      value={person.permission}
                      disabled={busy}
                      onChange={(next) => void handlePermission(person, next)}
                    />
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Remove ${person.email}`}
                      disabled={busy}
                      onClick={() => setRemoving(person)}
                    >
                      <Trash2 className="h-4 w-4" aria-hidden />
                    </Button>
                  </li>
                ))}
              </ul>
              <p className="text-xs text-muted-foreground">
                The code under each address belongs to that person's key. Ask them, outside
                LeafLock, whether Settings &gt; Security shows them the same code. If it doesn't,
                remove them: someone else may be able to read the note.
              </p>
            </div>
          )}

          {ownKey && (
            <p className="text-xs text-muted-foreground">
              Your own code: <KeyCode publicKey={ownKey} />
            </p>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog open={removing !== null} onOpenChange={(o) => !o && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Take away access?</AlertDialogTitle>
            <AlertDialogDescription>
              {removing?.email} can no longer open this note, and it gets a new key. They may have
              kept a copy of what they have already read.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              onClick={() => removing && void handleRemove(removing)}
            >
              Remove
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
