import * as React from 'react'
import { toast } from 'sonner'
import { Copy, KeyRound } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { authService } from '@/services/api'
import { ApiError } from '@/services/api/apiClient'
import type { ApiKey, ApiKeyAccess } from '@/services/api/types'
import { logger } from '@/lib/logger'

const ACCESS_LABELS: Record<ApiKeyAccess, string> = {
  read: 'Read only',
  write: 'Read and write',
}
const LIFETIMES = { '30': '30 days', '90': '90 days', '365': '1 year' }

const date = (iso: string) => new Date(iso).toLocaleDateString()

function KeyDetails({ apiKey }: { apiKey: ApiKey }) {
  const [now] = React.useState(() => Date.now())
  const expired = new Date(apiKey.expires_at).getTime() <= now
  return (
    <p className="text-muted-foreground">
      {ACCESS_LABELS[apiKey.access]} ·{' '}
      {expired ? (
        <span className="text-destructive">expired {date(apiKey.expires_at)}</span>
      ) : (
        `expires ${date(apiKey.expires_at)}`
      )}{' '}
      · {apiKey.last_used_at ? `last used ${date(apiKey.last_used_at)}` : 'never used'}
    </p>
  )
}

/** Asks for the details and the password, then shows the new key once. */
function CreateKeyDialog({ onClose, onCreated }: { onClose: () => void; onCreated: () => void }) {
  const [name, setName] = React.useState('')
  const [access, setAccess] = React.useState<ApiKeyAccess>('read')
  const [days, setDays] = React.useState('90')
  const [password, setPassword] = React.useState('')
  const [error, setError] = React.useState<string | null>(null)
  const [creating, setCreating] = React.useState(false)
  const [key, setKey] = React.useState<string | null>(null)

  const handleCreate = async (event: React.FormEvent) => {
    event.preventDefault()
    setCreating(true)
    setError(null)
    try {
      setKey(
        await authService.createApiKey({
          name: name.trim(),
          access,
          expires_in_days: Number(days),
          password,
        })
      )
      setPassword('')
      onCreated()
    } catch (err) {
      const status = err instanceof ApiError ? err.status : 0
      if (status === 403) setError('That password is wrong.')
      else if (status === 409) setError('You have 20 API keys, the most you can have. Revoke one.')
      else if (status === 429) setError('Too many attempts. Wait a few minutes and try again.')
      else {
        logger.error('Failed to create an API key:', err)
        setError('The key was not created. Try again.')
      }
    } finally {
      setCreating(false)
    }
  }

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(key ?? '')
      toast.success('API key copied')
    } catch {
      toast.error('Could not copy. Select the key and copy it yourself.')
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !creating && onClose()}>
      {/* A click outside must not close the only view of a new key */}
      <DialogContent onInteractOutside={(event) => key && event.preventDefault()}>
        {key ? (
          <div className="space-y-4">
            <DialogHeader>
              <DialogTitle>Copy your API key now</DialogTitle>
              <DialogDescription>
                You can&apos;t see it again after you close this. Store it like a password.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-2">
              <Label htmlFor="new-api-key">API key</Label>
              <div className="flex gap-2">
                <Input
                  id="new-api-key"
                  readOnly
                  value={key}
                  className="font-mono"
                  onFocus={(e) => e.target.select()}
                />
                <Button type="button" variant="outline" onClick={() => void handleCopy()}>
                  <Copy className="h-4 w-4" />
                  Copy
                </Button>
              </div>
            </div>
            <DialogFooter>
              <Button onClick={onClose}>Done</Button>
            </DialogFooter>
          </div>
        ) : (
          <form onSubmit={handleCreate} className="space-y-4">
            <DialogHeader>
              <DialogTitle>Create an API key</DialogTitle>
              <DialogDescription>
                Whoever has the key can use it, so make one for each program.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-2">
              <Label htmlFor="api-key-name">Name</Label>
              <Input
                id="api-key-name"
                value={name}
                maxLength={100}
                placeholder="Backup script"
                autoComplete="off"
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="api-key-access">Access</Label>
                <Select value={access} onValueChange={(value) => setAccess(value as ApiKeyAccess)}>
                  <SelectTrigger id="api-key-access" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(ACCESS_LABELS).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="api-key-days">Expires after</Label>
                <Select value={days} onValueChange={setDays}>
                  <SelectTrigger id="api-key-days" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(LIFETIMES).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-2">
              <Label htmlFor="api-key-password">Your password</Label>
              <Input
                id="api-key-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? 'api-key-error' : undefined}
                required
              />
              {error && (
                <p id="api-key-error" role="alert" className="text-sm text-destructive">
                  {error}
                </p>
              )}
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" disabled={creating} onClick={onClose}>
                Cancel
              </Button>
              <Button type="submit" disabled={creating || !name.trim() || !password}>
                {creating ? 'Creating…' : 'Create key'}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

/** Settings > Security: keys that let programs call the API (`/api-keys`, #1074). */
export function ApiKeys() {
  const [keys, setKeys] = React.useState<ApiKey[] | null>(null)
  const [failed, setFailed] = React.useState(false)
  const [creating, setCreating] = React.useState(false)
  const [revoking, setRevoking] = React.useState<ApiKey | null>(null)

  const load = React.useCallback(
    () =>
      authService.getApiKeys().then(
        (list) => {
          setKeys(list)
          setFailed(false)
        },
        (error) => {
          logger.error('Failed to load API keys:', error)
          setFailed(true)
        }
      ),
    []
  )
  React.useEffect(() => {
    void load()
  }, [load])

  const handleRevoke = async (apiKey: ApiKey) => {
    try {
      await authService.revokeApiKey(apiKey.id)
      toast.success('API key revoked')
    } catch (error) {
      logger.error('Failed to revoke an API key:', error)
      toast.error('The API key was not revoked. Try again.')
    }
    await load()
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="h-5 w-5" />
          API keys
        </CardTitle>
        <CardDescription>
          Let your own programs use your folders, tags, templates and settings. They get notes only
          in encrypted form. A password reset ends all keys.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {failed && (
          <p role="alert" className="text-sm text-destructive">
            Couldn&apos;t load your API keys.{' '}
            <Button variant="link" className="h-auto p-0" onClick={() => void load()}>
              Try again
            </Button>
          </p>
        )}
        {!failed && keys?.length === 0 && (
          <p className="text-sm text-muted-foreground">No API keys yet.</p>
        )}
        {keys && keys.length > 0 && (
          <ul aria-label="API keys" className="divide-y rounded-md border">
            {keys.map((apiKey) => (
              <li
                key={apiKey.id}
                className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-3 py-2 text-sm"
              >
                <div className="min-w-0">
                  <p className="break-words font-medium">{apiKey.name}</p>
                  <KeyDetails apiKey={apiKey} />
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={`Revoke ${apiKey.name}`}
                  onClick={() => setRevoking(apiKey)}
                >
                  Revoke
                </Button>
              </li>
            ))}
          </ul>
        )}
        <Button onClick={() => setCreating(true)}>Create API key</Button>
      </CardContent>

      {creating && (
        <CreateKeyDialog onClose={() => setCreating(false)} onCreated={() => void load()} />
      )}
      <AlertDialog open={revoking !== null} onOpenChange={(open) => !open && setRevoking(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke this API key?</AlertDialogTitle>
            <AlertDialogDescription>
              Programs that use &quot;{revoking?.name}&quot; stop working at once. This can&apos;t
              be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => revoking && void handleRevoke(revoking)}>
              Revoke
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}
