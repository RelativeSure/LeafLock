import { useCallback, useEffect, useState } from 'react'
import { Copy, Link2, Trash2 } from 'lucide-react'
import { format } from 'date-fns'
import { toast } from 'sonner'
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
import { logger } from '@/lib/logger'
import type { ShareLink } from '@/services/api'
import { isUserCancel } from '@/stores/contactKeys'
import {
  createShareLink,
  getActiveLinks,
  getShareLinkUrl,
  revokeShareLink,
  type NoteLink,
} from '@/stores/shareLinks'

const NEVER = 'never'
const EXPIRY = [
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '1 day' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
  { value: NEVER, label: 'Never' },
]

const formatTime = (iso: string) => format(new Date(iso), 'MMM d, yyyy HH:mm')

function describe(link: ShareLink, now: number): string {
  const expiry = !link.expires_at
    ? 'Never expires'
    : new Date(link.expires_at).getTime() < now
      ? `Expired ${formatTime(link.expires_at)}`
      : `Expires ${formatTime(link.expires_at)}`
  const uses = link.max_uses
    ? `opened ${link.use_count} of ${link.max_uses} times`
    : `opened ${link.use_count} ${link.use_count === 1 ? 'time' : 'times'}`
  return [expiry, uses, link.has_password && 'password'].filter(Boolean).join(' · ')
}

interface ShareLinkDialogProps {
  noteId: string
  open: boolean
  onOpenChange: (open: boolean) => void
}

/** Creates, copies and revokes read-only links to a note. */
export function ShareLinkDialog({ noteId, open, onOpenChange }: ShareLinkDialogProps) {
  const [links, setLinks] = useState<NoteLink[]>([])
  const [loadedAt, setLoadedAt] = useState(0)
  const [expiry, setExpiry] = useState('7d')
  const [password, setPassword] = useState('')
  const [maxUses, setMaxUses] = useState('')
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [revoking, setRevoking] = useState<ShareLink | null>(null)

  const load = useCallback(async () => {
    try {
      setLinks(await getActiveLinks(noteId))
      setLoadedAt(Date.now())
    } catch (error) {
      if (isUserCancel(error)) return
      logger.error('Failed to load share links:', error)
      toast.error('Could not load the links to this note')
    }
  }, [noteId])

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- state is set after the request
    if (open) void load()
  }, [open, load])

  const handleOpenChange = (next: boolean) => {
    if (!next) {
      setUrl('')
      setPassword('')
      setMaxUses('')
    }
    onOpenChange(next)
  }

  // Shows the link as well: the clipboard needs HTTPS and can be refused
  const copy = async (link: string) => {
    setUrl(link)
    try {
      await navigator.clipboard.writeText(link)
      toast.success('Link copied')
    } catch {
      toast.info('Copy the link from the box')
    }
  }

  const run = async (action: () => Promise<void>, failure: string) => {
    setBusy(true)
    try {
      await action()
    } catch (error) {
      if (!isUserCancel(error)) {
        logger.error(`${failure}:`, error)
        toast.error(failure)
      }
    } finally {
      setBusy(false)
    }
  }

  const uses = Number(maxUses)
  const usesValid = maxUses === '' || (Number.isInteger(uses) && uses >= 1 && uses <= 1_000_000)

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault()
    void run(async () => {
      const link = await createShareLink(noteId, {
        ...(expiry !== NEVER ? { expires_in: expiry } : {}),
        ...(maxUses ? { max_uses: uses } : {}),
        ...(password ? { password } : {}),
      })
      setPassword('')
      setMaxUses('')
      await copy(link)
      await load()
    }, 'Could not create the link')
  }

  const handleRevoke = (link: ShareLink) =>
    run(async () => {
      await revokeShareLink(noteId, link.id)
      setUrl('')
      toast.success('Link revoked')
      await load()
    }, 'Could not revoke the link. It still works; try again.')

  return (
    <>
      <Dialog open={open} onOpenChange={handleOpenChange}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Link2 className="h-5 w-5" aria-hidden />
              Share by link
            </DialogTitle>
            <DialogDescription>
              Anyone with the link can read this note and later changes to it. The key is part of
              the link, and LeafLock's server never receives it.
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleCreate} className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="link-expiry">Expires after</Label>
                <Select value={expiry} onValueChange={setExpiry}>
                  <SelectTrigger id="link-expiry" className="h-9 w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {EXPIRY.map(({ value, label }) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="link-uses">Times it can be opened</Label>
                <Input
                  id="link-uses"
                  inputMode="numeric"
                  placeholder="Unlimited"
                  value={maxUses}
                  aria-invalid={!usesValid}
                  onChange={(e) => setMaxUses(e.target.value.trim())}
                />
              </div>
            </div>
            <div className="space-y-2">
              <Label htmlFor="link-password">Password (optional)</Label>
              <Input
                id="link-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <Button type="submit" disabled={busy || !usesValid} className="w-full sm:w-auto">
              Create link
            </Button>
          </form>

          {url && (
            <div className="space-y-2">
              <Label htmlFor="link-url">Link</Label>
              <Input id="link-url" readOnly value={url} onFocus={(e) => e.target.select()} />
            </div>
          )}

          {links.length > 0 && (
            <div className="min-w-0 space-y-2">
              <h3 className="text-sm font-medium">Links to this note</h3>
              <ul className="space-y-2" aria-label="Links to this note">
                {links.map((link) => (
                  <li key={link.id} className="flex items-center gap-2 rounded-md border p-2 pl-3">
                    <div className="min-w-0 flex-1 text-sm">
                      <p>Created {formatTime(link.created_at)}</p>
                      <p className="text-xs text-muted-foreground">{describe(link, loadedAt)}</p>
                      {!link.own && (
                        <p className="text-xs text-destructive">
                          LeafLock has no record that you made this link for this note.
                        </p>
                      )}
                    </div>
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label="Copy link"
                      disabled={busy}
                      onClick={() =>
                        run(
                          async () => copy(await getShareLinkUrl(link)),
                          'Could not read the link'
                        )
                      }
                    >
                      <Copy className="h-4 w-4" aria-hidden />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label="Revoke link"
                      disabled={busy}
                      onClick={() => setRevoking(link)}
                    >
                      <Trash2 className="h-4 w-4" aria-hidden />
                    </Button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog open={revoking !== null} onOpenChange={(o) => !o && setRevoking(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke this link?</AlertDialogTitle>
            <AlertDialogDescription>
              It stops working for good. Someone who has already opened it may have kept a copy of
              the note.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              onClick={() => revoking && void handleRevoke(revoking)}
            >
              Revoke link
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
