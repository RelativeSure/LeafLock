import { useMemo } from 'react'
import { Link2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useNotesStore } from '@/stores/notesStore'
import { backlinksTo, previewText } from '@/lib/note-links'

/** "Linked from": the notes whose text has a [[link]] to this one. */
export function NoteBacklinks({ noteId }: { noteId: string }) {
  const notes = useNoteIndexStore((s) => s.notes)
  const backlinks = useMemo(() => backlinksTo(noteId, notes), [noteId, notes])

  return (
    <section aria-labelledby="backlinks-heading" className="mt-6 border-t border-border pt-4">
      <h2
        id="backlinks-heading"
        className="mb-2 flex items-center gap-2 text-sm font-medium text-muted-foreground"
      >
        <Link2 className="h-4 w-4" />
        Linked from {backlinks.length > 0 && `(${backlinks.length})`}
      </h2>
      {backlinks.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          No notes link here yet. Type [[ in another note to link to this one.
        </p>
      ) : (
        <ul className="space-y-1">
          {backlinks.map((note) => (
            <li key={note.id}>
              <Button
                variant="ghost"
                className="h-auto min-h-11 w-full flex-col items-start gap-0.5 px-2 py-1.5 text-left"
                onClick={() => useNotesStore.getState().selectNote(note.id)}
              >
                <span className="w-full truncate text-sm font-medium">
                  {note.title || 'Untitled'}
                </span>
                <span className="w-full truncate text-xs font-normal text-muted-foreground">
                  {previewText(note.content, 90)}
                </span>
              </Button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
