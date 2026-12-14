import { FileText } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import type { IndexedNote } from '@/lib/note-links'

export interface NoteLinkListProps {
  items: IndexedNote[]
  query: string
  /** Index of the highlighted row; arrow keys move it (handled by the extension). */
  active: number
  onHover: (index: number) => void
  command: (note: IndexedNote) => void
}

/** The [[ autocomplete popup. Keyboard focus stays in the editor. */
export function NoteLinkList({ items, query, active, onHover, command }: NoteLinkListProps) {
  return (
    <div
      className="z-50 w-72 max-w-[calc(100vw-2rem)] rounded-md border bg-popover p-1 text-popover-foreground shadow-md"
      role="listbox"
      aria-label="Link to note"
    >
      {items.length === 0 ? (
        <p className="px-2 py-1.5 text-sm text-muted-foreground">
          {query ? `No note called “${query}”` : 'No other notes yet'}
        </p>
      ) : (
        items.map((note, i) => (
          <Button
            key={note.id}
            type="button"
            variant="ghost"
            role="option"
            aria-selected={i === active}
            className={cn(
              'h-9 w-full justify-start gap-2 px-2 font-normal',
              i === active && 'bg-accent text-accent-foreground'
            )}
            // Keep the editor focused so the suggestion stays open
            onMouseDown={(e) => e.preventDefault()}
            onMouseEnter={() => onHover(i)}
            onClick={() => command(note)}
          >
            <FileText className="h-4 w-4 shrink-0 text-muted-foreground" />
            <span className="truncate">{note.title || 'Untitled'}</span>
          </Button>
        ))
      )}
    </div>
  )
}
