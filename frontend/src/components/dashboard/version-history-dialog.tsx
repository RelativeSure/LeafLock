import { useCallback, useEffect, useMemo, useState } from 'react'
import { diffWords } from 'diff'
import { format, formatDistanceToNow } from 'date-fns'
import { History, RotateCcw, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useNotesStore } from '@/stores/notesStore'
import { useEncryption } from '@/lib/encryption-context'
import { logger } from '@/lib/logger'
import type { NoteVersion } from '@/services/api'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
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

const RETENTION_OPTIONS = [10, 20, 50]
const CURRENT = 'current'

interface Plain {
  title: string
  text: string
}

interface VersionHistoryDialogProps {
  noteId: string
  open: boolean
  onOpenChange: (open: boolean) => void
  /** The note as the editor shows it now (plaintext), for comparing. */
  current: { title: string; content: string }
  /** Saves pending edits. Without this, autosave could replace the restored text. */
  beforeRestore: () => Promise<void>
}

/** Rich-text HTML to readable text: block elements become line breaks. */
export function htmlToText(html: string): string {
  if (!html) return ''
  const doc = new DOMParser().parseFromString(
    html.replace(/<\/(p|h[1-6]|li|blockquote|pre)>/gi, '$&\n').replace(/<br\s*\/?>/gi, '\n'),
    'text/html'
  )
  return (doc.body.textContent ?? '').replace(/\n{3,}/g, '\n\n').trim()
}

function Diff({ from, to }: { from: string; to: string }) {
  const parts = diffWords(from, to)
  if (parts.every((p) => !p.added && !p.removed)) {
    return <p className="text-sm text-muted-foreground">No differences.</p>
  }
  return (
    <p className="whitespace-pre-wrap text-sm leading-relaxed">
      {parts.map((part, i) =>
        part.added ? (
          <ins
            key={i}
            className="rounded bg-green-500/15 text-green-700 no-underline dark:text-green-300"
          >
            {part.value}
          </ins>
        ) : part.removed ? (
          <del key={i} className="rounded bg-red-500/15 text-red-700 dark:text-red-300">
            {part.value}
          </del>
        ) : (
          <span key={i}>{part.value}</span>
        )
      )}
    </p>
  )
}

export function VersionHistoryDialog({
  noteId,
  open,
  onOpenChange,
  current,
  beforeRestore,
}: VersionHistoryDialogProps) {
  const {
    getNoteVersionHistory,
    getNoteVersion,
    restoreNoteVersion,
    deleteNoteVersion,
    updateRetentionPolicy,
  } = useNotesStore()
  const { decryptNote } = useEncryption()

  const [versions, setVersions] = useState<NoteVersion[]>([])
  const [retention, setRetention] = useState(20)
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState<number | null>(null)
  const [compareWith, setCompareWith] = useState<string>(CURRENT)
  const [plain, setPlain] = useState<Record<number, Plain>>({})
  const [confirm, setConfirm] = useState<'restore' | 'delete' | null>(null)

  const currentPlain = useMemo<Plain>(
    () => ({ title: current.title, text: htmlToText(current.content) }),
    [current.title, current.content]
  )

  // Sets state only once the request answers, so it can run in an effect
  const load = useCallback(
    () =>
      getNoteVersionHistory(noteId).then(
        (history) => {
          const sorted = [...history.versions].sort((a, b) => b.versionNumber - a.versionNumber)
          setVersions(sorted)
          setRetention(history.retentionPolicy)
          setSelected((prev) =>
            prev !== null && sorted.some((v) => v.versionNumber === prev)
              ? prev
              : (sorted[0]?.versionNumber ?? null)
          )
          setLoading(false)
        },
        (error) => {
          logger.error('Failed to load version history:', error)
          toast.error('Failed to load version history')
          setLoading(false)
        }
      ),
    [getNoteVersionHistory, noteId]
  )

  // Each time the dialog opens, start from a clean slate. Adjusting state
  // while rendering, not in an effect, avoids a render with the old state.
  const [wasOpen, setWasOpen] = useState(false)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) {
      setPlain({})
      setCompareWith(CURRENT)
      setLoading(true)
    }
  }

  useEffect(() => {
    if (open) void load()
  }, [open, load])

  // Fetch and decrypt a version once
  const ensurePlain = useCallback(
    (versionNumber: number) => {
      if (plain[versionNumber]) return
      void getNoteVersion(noteId, versionNumber)
        .then(decryptNote)
        .then(({ title, content }) => ({ title, text: htmlToText(content) }))
        .then(
          (text) => setPlain((prev) => ({ ...prev, [versionNumber]: text })),
          (error) => {
            logger.error('Failed to open version:', error)
            toast.error('Could not decrypt this version')
          }
        )
    },
    [plain, getNoteVersion, noteId, decryptNote]
  )

  useEffect(() => {
    if (selected !== null) ensurePlain(selected)
  }, [selected, ensurePlain])

  useEffect(() => {
    if (compareWith !== CURRENT) ensurePlain(Number(compareWith))
  }, [compareWith, ensurePlain])

  const selectedVersion = versions.find((v) => v.versionNumber === selected) ?? null
  const selectedPlain = selected !== null ? plain[selected] : undefined
  const otherPlain = compareWith === CURRENT ? currentPlain : plain[Number(compareWith)]

  const handleRetention = async (value: string) => {
    const policy = Number(value)
    try {
      await updateRetentionPolicy(noteId, policy)
      setRetention(policy)
      toast.success(`Keeping the last ${policy} versions`)
      await load()
    } catch {
      toast.error('Failed to change how many versions are kept')
    }
  }

  const handleRestore = async () => {
    if (!selectedVersion) return
    try {
      await beforeRestore()
      await restoreNoteVersion(noteId, selectedVersion.versionNumber)
      toast.success('Version restored', {
        description: 'The note as it was before is kept in the history.',
      })
      onOpenChange(false)
    } catch {
      toast.error('Failed to restore this version')
    }
  }

  const handleDelete = async () => {
    if (!selectedVersion) return
    try {
      await deleteNoteVersion(noteId, selectedVersion.id)
      toast.success('Version deleted')
      setSelected(null)
      await load()
    } catch {
      toast.error('Failed to delete this version')
    }
  }

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="flex max-h-[90vh] w-[calc(100vw-2rem)] max-w-4xl flex-col gap-4">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <History className="h-5 w-5" aria-hidden />
              Version history
            </DialogTitle>
            <DialogDescription>
              LeafLock keeps the note as it was when you start editing, and at most one version
              every 5 minutes after that. Versions stay encrypted; they are decrypted here.
            </DialogDescription>
          </DialogHeader>

          <div className="flex flex-wrap items-center gap-2">
            <Label htmlFor="version-retention">Keep the last</Label>
            <Select value={String(retention)} onValueChange={handleRetention}>
              <SelectTrigger id="version-retention" className="w-24" aria-label="Versions to keep">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {RETENTION_OPTIONS.map((n) => (
                  <SelectItem key={n} value={String(n)}>
                    {n}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <span className="text-sm text-muted-foreground">versions</span>
          </div>

          {loading && versions.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">Loading versions…</p>
          ) : versions.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">
              No versions yet. One is kept the next time you edit this note.
            </p>
          ) : (
            <div className="grid min-h-0 flex-1 gap-4 md:grid-cols-[14rem_1fr]">
              <ScrollArea className="max-h-48 rounded-md border md:max-h-[60vh]">
                <ol className="p-1" aria-label="Versions, newest first">
                  {versions.map((v) => (
                    <li key={v.id}>
                      <Button
                        variant={v.versionNumber === selected ? 'secondary' : 'ghost'}
                        className="h-auto min-h-11 w-full flex-col items-start gap-0 px-3 py-2 text-left"
                        aria-pressed={v.versionNumber === selected}
                        onClick={() => setSelected(v.versionNumber)}
                      >
                        <span className="text-sm font-medium">
                          {format(new Date(v.createdAt), 'MMM d, yyyy HH:mm')}
                        </span>
                        <span className="text-xs font-normal text-muted-foreground">
                          {formatDistanceToNow(new Date(v.createdAt), { addSuffix: true })}
                        </span>
                      </Button>
                    </li>
                  ))}
                </ol>
              </ScrollArea>

              <div className="flex min-h-0 flex-col gap-3">
                {selectedVersion && (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="font-medium">
                        {selectedPlain?.title || 'Untitled'}
                        <span className="ml-2 text-sm font-normal text-muted-foreground">
                          {format(new Date(selectedVersion.createdAt), 'MMM d, HH:mm')}
                        </span>
                      </h3>
                      <div className="flex gap-2">
                        <Button size="sm" onClick={() => setConfirm('restore')}>
                          <RotateCcw className="mr-2 h-4 w-4" aria-hidden />
                          Restore
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => setConfirm('delete')}
                          aria-label="Delete this version"
                        >
                          <Trash2 className="h-4 w-4" aria-hidden />
                        </Button>
                      </div>
                    </div>

                    <Tabs defaultValue="changes" className="flex min-h-0 flex-1 flex-col">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <TabsList>
                          <TabsTrigger value="changes">Changes</TabsTrigger>
                          <TabsTrigger value="preview">Preview</TabsTrigger>
                        </TabsList>
                        <div className="flex items-center gap-2">
                          <Label htmlFor="version-compare" className="text-sm">
                            Compare with
                          </Label>
                          <Select value={compareWith} onValueChange={setCompareWith}>
                            <SelectTrigger id="version-compare" className="w-48">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value={CURRENT}>The note now</SelectItem>
                              {versions
                                .filter((v) => v.versionNumber !== selected)
                                .map((v) => (
                                  <SelectItem key={v.id} value={String(v.versionNumber)}>
                                    {format(new Date(v.createdAt), 'MMM d, HH:mm')}
                                  </SelectItem>
                                ))}
                            </SelectContent>
                          </Select>
                        </div>
                      </div>

                      <ScrollArea className="mt-2 max-h-[45vh] rounded-md border p-3">
                        <TabsContent value="changes" className="mt-0 space-y-3">
                          {selectedPlain && otherPlain ? (
                            <>
                              <p className="text-xs text-muted-foreground">
                                <del className="rounded bg-red-500/15 px-1 text-red-700 dark:text-red-300">
                                  Red
                                </del>{' '}
                                is only in this version,{' '}
                                <ins className="rounded bg-green-500/15 px-1 text-green-700 no-underline dark:text-green-300">
                                  green
                                </ins>{' '}
                                only in{' '}
                                {compareWith === CURRENT ? 'the note now' : 'the other version'}.
                              </p>
                              <div>
                                <p className="mb-1 text-xs font-medium uppercase text-muted-foreground">
                                  Title
                                </p>
                                <Diff from={selectedPlain.title} to={otherPlain.title} />
                              </div>
                              <div>
                                <p className="mb-1 text-xs font-medium uppercase text-muted-foreground">
                                  Content
                                </p>
                                <Diff from={selectedPlain.text} to={otherPlain.text} />
                              </div>
                            </>
                          ) : (
                            <p className="text-sm text-muted-foreground">Decrypting…</p>
                          )}
                        </TabsContent>
                        <TabsContent value="preview" className="mt-0">
                          {selectedPlain ? (
                            <p className="whitespace-pre-wrap text-sm leading-relaxed">
                              {selectedPlain.text || 'This version is empty.'}
                            </p>
                          ) : (
                            <p className="text-sm text-muted-foreground">Decrypting…</p>
                          )}
                        </TabsContent>
                      </ScrollArea>
                    </Tabs>
                  </>
                )}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirm !== null} onOpenChange={(o) => !o && setConfirm(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {confirm === 'restore' ? 'Restore this version?' : 'Delete this version?'}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {confirm === 'restore'
                ? 'The note goes back to this version. The note as it is now is kept in the history, so you can undo this.'
                : 'This version is removed from the history for good. The note itself does not change.'}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className={
                confirm === 'delete'
                  ? 'bg-destructive text-white hover:bg-destructive/90'
                  : undefined
              }
              onClick={() => (confirm === 'restore' ? handleRestore() : handleDelete())}
            >
              {confirm === 'restore' ? 'Restore' : 'Delete'}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
