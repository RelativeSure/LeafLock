import * as React from 'react'
import { History } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { authService } from '@/services/api'
import type { AccountActivityEntry } from '@/services/api/authService'
import { logger } from '@/lib/logger'

// Actions the backend writes to audit_log. Anything else is shown as stored.
const ACTION_LABELS: Record<string, string> = {
  user_registered: 'Account created',
  login_success: 'Signed in',
  login_failed: 'Sign-in failed (wrong password)',
  mfa_verified: 'Two-factor code accepted',
  password_reset_completed: 'Password reset',
  'account.exported': 'Account data downloaded',
  'account.delete_failed': 'Account deletion refused (wrong password)',
  share_note: 'Shared a note',
  remove_collaborator: 'Removed a collaborator',
  create_share_link: 'Created a share link',
  update_share_link: 'Changed a share link',
  revoke_share_link: 'Revoked a share link',
  create_api_key: 'Created an API key',
  revoke_api_key: 'Revoked an API key',
}

const PAGE_SIZE = 50

/** Settings > Security: the signed-in user's own audit log (`GET /audit-logs`). */
export function AccountActivity() {
  const [entries, setEntries] = React.useState<AccountActivityEntry[]>([])
  const [hasMore, setHasMore] = React.useState(false)
  const [loading, setLoading] = React.useState(true)
  const [failed, setFailed] = React.useState(false)

  // Sets state only once the request answers, so the first load can run in an effect
  const fetchPage = React.useCallback(
    (offset: number) =>
      authService.getAccountActivity(offset, PAGE_SIZE).then(
        (page) => {
          setEntries((prev) => (offset === 0 ? page.logs : [...prev, ...page.logs]))
          setHasMore(page.has_more)
          setFailed(false)
          setLoading(false)
        },
        (error) => {
          logger.error('Failed to load account activity:', error)
          setFailed(true)
          setLoading(false)
        }
      ),
    []
  )

  const load = (offset: number) => {
    setLoading(true)
    setFailed(false)
    return fetchPage(offset)
  }

  React.useEffect(() => {
    void fetchPage(0)
  }, [fetchPage])

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <History className="h-5 w-5" />
          Account activity
        </CardTitle>
        <CardDescription>Sign-ins and changes to your account, newest first.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {failed && (
          <p role="alert" className="text-sm text-destructive">
            Couldn&apos;t load your activity.{' '}
            <Button variant="link" className="h-auto p-0" onClick={() => void load(0)}>
              Try again
            </Button>
          </p>
        )}
        {!failed && !loading && entries.length === 0 && (
          <p className="text-sm text-muted-foreground">No activity yet.</p>
        )}
        {entries.length > 0 && (
          <ul aria-label="Account activity" className="divide-y rounded-md border">
            {entries.map((entry) => (
              <li
                key={entry.id}
                className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 px-3 py-2 text-sm"
              >
                <span>{ACTION_LABELS[entry.action] ?? entry.action}</span>
                <time dateTime={entry.created_at} className="text-muted-foreground">
                  {new Date(entry.created_at).toLocaleString()}
                </time>
              </li>
            ))}
          </ul>
        )}
        {loading && <p className="text-sm text-muted-foreground">Loading…</p>}
        {hasMore && !loading && (
          <Button variant="outline" onClick={() => void load(entries.length)}>
            Show older activity
          </Button>
        )}
      </CardContent>
    </Card>
  )
}
