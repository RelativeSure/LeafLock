import { NodeViewWrapper, type ReactNodeViewProps } from '@tiptap/react'
import { HoverCard, HoverCardContent, HoverCardTrigger } from '@/components/ui/hover-card'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useNotesStore } from '@/stores/notesStore'
import { previewText } from '@/lib/note-links'
import { cn } from '@/lib/utils'

/**
 * A [[link]] inside the editor. Shows the target's current title (so renames
 * carry through), a preview on hover, and opens the note on click. A link to a
 * note that's gone keeps the title it was saved with and is struck through.
 */
export function NoteLinkView({ node }: ReactNodeViewProps) {
  const id = String(node.attrs.id ?? '').toLowerCase()
  const savedTitle = String(node.attrs.title ?? '')
  const target = useNoteIndexStore((s) => s.byId[id])
  const title = target ? target.title || 'Untitled' : savedTitle || 'Missing note'

  const open = (e: React.MouseEvent | React.KeyboardEvent) => {
    e.preventDefault()
    if (target) useNotesStore.getState().selectNote(target.id)
  }

  return (
    <NodeViewWrapper as="span" className="inline">
      <HoverCard openDelay={300} closeDelay={100}>
        <HoverCardTrigger asChild>
          <a
            href={`#note-${id}`}
            data-note-link={id}
            contentEditable={false}
            className={cn(
              'note-link cursor-pointer rounded-sm px-0.5 font-medium text-primary underline decoration-dotted underline-offset-2',
              !target && 'text-muted-foreground line-through'
            )}
            title={target ? undefined : 'This note no longer exists'}
            onClick={open}
            onKeyDown={(e) => e.key === 'Enter' && open(e)}
          >
            {title}
          </a>
        </HoverCardTrigger>
        {target && (
          <HoverCardContent className="w-72" side="top">
            <p className="truncate text-sm font-semibold">{title}</p>
            <p className="mt-1 line-clamp-4 text-xs text-muted-foreground">
              {previewText(target.content) || 'Empty note'}
            </p>
          </HoverCardContent>
        )}
      </HoverCard>
    </NodeViewWrapper>
  )
}
