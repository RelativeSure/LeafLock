import { useState, type FormEvent } from 'react'
import type { Editor } from '@tiptap/react'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

// Web, mail and phone links only: no javascript: or data: URLs in notes
const ALLOWED = /^(https?:|mailto:|tel:)/i

/** "example.com" becomes "https://example.com"; returns null for anything not allowed. */
export function normalizeUrl(raw: string): string | null {
  const url = raw.trim()
  if (!url) return null
  if (ALLOWED.test(url)) return url
  // Something with a scheme we don't allow
  if (/^[a-z][a-z0-9+.-]*:/i.test(url) && !/^[^:/]+:\d/.test(url)) return null
  return `https://${url}`
}

interface LinkDialogProps {
  editor: Editor
  open: boolean
  onOpenChange: (open: boolean) => void
}

/** Add, change or remove a link on the selected text. Replaces window.prompt (#815). */
export function LinkDialog({ editor, open, onOpenChange }: LinkDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        {/* Mounted per opening, so the field starts from the current link */}
        {open && <LinkForm editor={editor} onDone={() => onOpenChange(false)} />}
      </DialogContent>
    </Dialog>
  )
}

function LinkForm({ editor, onDone }: { editor: Editor; onDone: () => void }) {
  const existing = editor.getAttributes('link').href as string | undefined
  const [value, setValue] = useState(existing ?? '')
  const [error, setError] = useState<string | null>(null)

  const save = (e: FormEvent) => {
    e.preventDefault()
    const href = normalizeUrl(value)
    if (!href) {
      setError('Use a web address (https://…), an email (mailto:…) or a phone number (tel:…).')
      return
    }
    editor.chain().focus().extendMarkRange('link').setLink({ href }).run()
    onDone()
  }

  const remove = () => {
    editor.chain().focus().extendMarkRange('link').unsetLink().run()
    onDone()
  }

  return (
    <form onSubmit={save}>
      <DialogHeader>
        <DialogTitle>{existing ? 'Edit link' : 'Add link'}</DialogTitle>
        <DialogDescription>Links to other notes use [[ in the editor.</DialogDescription>
      </DialogHeader>
      <div className="grid gap-2 py-4">
        <Label htmlFor="link-url">Address</Label>
        <Input
          id="link-url"
          type="text"
          inputMode="url"
          autoComplete="url"
          placeholder="https://example.com"
          value={value}
          onChange={(e) => {
            setValue(e.target.value)
            setError(null)
          }}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? 'link-url-error' : undefined}
          autoFocus
        />
        {error && (
          <p id="link-url-error" role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
      </div>
      <DialogFooter className="gap-2">
        {existing && (
          <Button type="button" variant="outline" onClick={remove}>
            Remove link
          </Button>
        )}
        <Button type="submit">Save</Button>
      </DialogFooter>
    </form>
  )
}
