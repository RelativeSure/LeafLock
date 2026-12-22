import React, { useEffect, useState } from 'react'
import { Loader2, Lock } from 'lucide-react'
import { format } from 'date-fns'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { DecryptionError, decryptSharedNote } from '@/lib/encryption-utils'
import { ApiError, socialService } from '@/services/api'
import { SharedNoteContent } from './shared-note-content'

interface SharedNote {
  title: string
  content: string
  updatedAt: string
}

type State =
  | { status: 'loading' }
  | { status: 'password'; error?: string }
  | { status: 'failed'; message: string }
  | { status: 'open'; note: SharedNote }

const INCOMPLETE = 'This link is incomplete. Ask for the whole link, including the part after #.'

async function openSharedNote(token: string, secret: string, password?: string): Promise<State> {
  try {
    const raw = await socialService.getSharedNote(token, password)
    const plain = await decryptSharedNote(
      {
        title: raw.title_encrypted,
        content: raw.content_encrypted,
        keyEncrypted: raw.key_encrypted,
      },
      secret
    )
    return { status: 'open', note: { ...plain, updatedAt: raw.updated_at } }
  } catch (error) {
    if (error instanceof DecryptionError) return { status: 'failed', message: INCOMPLETE }
    if (error instanceof ApiError) {
      if (error.status === 401) {
        return { status: 'password', error: password ? 'Incorrect password' : undefined }
      }
      if (error.status === 404) {
        return { status: 'failed', message: 'There is no note at this link.' }
      }
      if (error.status === 429) {
        return { status: 'failed', message: 'Too many attempts. Wait a few minutes, then reload.' }
      }
      if (error.status === 403) return { status: 'failed', message: `${error.message}.` }
    }
    return { status: 'failed', message: 'Could not load the note. Reload to try again.' }
  }
}

interface SharedNotePageProps {
  token: string
  /** From the URL after #. It never leaves the browser. */
  secret: string
}

/** The public page behind a share link: fetches the note and decrypts it here (#837). */
export const SharedNotePage: React.FC<SharedNotePageProps> = ({ token, secret }) => {
  const [loaded, setState] = useState<State>({ status: 'loading' })
  const [password, setPassword] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)
  // Don't ask the server, which would count as a use, for a note that can't be read
  const state: State = secret ? loaded : { status: 'failed', message: INCOMPLETE }

  useEffect(() => {
    if (!secret) return
    let cancelled = false
    void openSharedNote(token, secret).then((next) => {
      if (!cancelled) setState(next)
    })
    return () => {
      cancelled = true
    }
  }, [token, secret])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!password) return
    setIsSubmitting(true)
    setState(await openSharedNote(token, secret, password))
    setIsSubmitting(false)
  }

  if (state.status === 'open') {
    const { title, content, updatedAt } = state.note
    return (
      <main className="mx-auto min-h-screen w-full max-w-3xl px-4 py-8 sm:px-6 sm:py-12">
        <p className="mb-6 flex items-center gap-2 text-sm text-muted-foreground">
          <Lock className="h-4 w-4 shrink-0" aria-hidden="true" />
          Shared with you, read-only. Decrypted in your browser.
        </p>
        <h1 className="break-words text-2xl font-bold sm:text-3xl">{title || 'Untitled'}</h1>
        <p className="mb-6 mt-1 text-sm text-muted-foreground">
          Last changed {format(new Date(updatedAt), 'MMM d, yyyy HH:mm')}
        </p>
        <SharedNoteContent content={content} />
      </main>
    )
  }

  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      {state.status === 'loading' && (
        <div role="status" aria-label="Opening the note">
          <Loader2 className="h-8 w-8 animate-spin text-primary" aria-hidden="true" />
        </div>
      )}
      {state.status === 'failed' && (
        <Card className="w-full max-w-md">
          <CardHeader>
            <CardTitle>
              <h1>Can't open this note</h1>
            </CardTitle>
            <CardDescription>{state.message}</CardDescription>
          </CardHeader>
        </Card>
      )}
      {state.status === 'password' && (
        <Card className="w-full max-w-md">
          <CardHeader>
            <CardTitle>
              <h1>This note has a password</h1>
            </CardTitle>
            <CardDescription>Ask the person who sent you the link for it.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleSubmit} className="space-y-4">
              {state.error && (
                <Alert variant="destructive">
                  <AlertDescription>{state.error}</AlertDescription>
                </Alert>
              )}
              <div className="space-y-2">
                <Label htmlFor="share-password">Password</Label>
                <Input
                  id="share-password"
                  type="password"
                  autoComplete="off"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
              <Button type="submit" className="w-full" disabled={!password || isSubmitting}>
                {isSubmitting ? 'Opening…' : 'Open note'}
              </Button>
            </form>
          </CardContent>
        </Card>
      )}
    </main>
  )
}
