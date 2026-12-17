import * as React from 'react'
import { useNavigate } from '@tanstack/react-router'
import { toast } from 'sonner'
import { Trash2 } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { authService } from '@/services/api'
import { ApiError } from '@/services/api/apiClient'
import { logger } from '@/lib/logger'

/** Settings > Security: deletes the account after the password is re-entered. */
export function DeleteAccount() {
  const navigate = useNavigate()
  const [open, setOpen] = React.useState(false)
  const [password, setPassword] = React.useState('')
  const [error, setError] = React.useState<string | null>(null)
  const [deleting, setDeleting] = React.useState(false)

  const onOpenChange = (next: boolean) => {
    if (deleting) return
    setOpen(next)
    if (!next) {
      setPassword('')
      setError(null)
    }
  }

  const handleDelete = async (event: React.FormEvent) => {
    event.preventDefault()
    setDeleting(true)
    setError(null)
    try {
      await authService.deleteAccount(password)
      toast.success('Account deleted')
      navigate({ to: '/login' })
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setError('That password is wrong. Your account was not deleted.')
      } else {
        logger.error('Account deletion failed:', err)
        setError('Your account was not deleted. Try again.')
      }
      setDeleting(false)
    }
  }

  return (
    <Card className="border-destructive/50">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Trash2 className="h-5 w-5" />
          Delete account
        </CardTitle>
        <CardDescription>
          Deletes your account, notes, folders, tags, templates and activity log on the server. This
          can&apos;t be undone. Download a backup first if you want to keep your notes.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <AlertDialog open={open} onOpenChange={onOpenChange}>
          <AlertDialogTrigger asChild>
            <Button variant="destructive">Delete account</Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <form onSubmit={handleDelete} className="space-y-4">
              <AlertDialogHeader>
                <AlertDialogTitle>Delete your account?</AlertDialogTitle>
                <AlertDialogDescription>
                  Everything you stored in LeafLock is deleted for good. Enter your password to
                  confirm.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <div className="space-y-2">
                <Label htmlFor="delete-account-password">Password</Label>
                <Input
                  id="delete-account-password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? 'delete-account-error' : undefined}
                  required
                />
                {error && (
                  <p id="delete-account-error" role="alert" className="text-sm text-destructive">
                    {error}
                  </p>
                )}
              </div>
              <AlertDialogFooter>
                <AlertDialogCancel type="button" disabled={deleting}>
                  Cancel
                </AlertDialogCancel>
                <Button type="submit" variant="destructive" disabled={deleting || !password}>
                  {deleting ? 'Deleting…' : 'Delete account'}
                </Button>
              </AlertDialogFooter>
            </form>
          </AlertDialogContent>
        </AlertDialog>
      </CardContent>
    </Card>
  )
}
