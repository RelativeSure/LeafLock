import { useMemo, useState } from 'react'
import { Network } from 'lucide-react'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useNotesStore } from '@/stores/notesStore'
import { buildLinkGraph } from '@/lib/note-links'
import { layoutGraph } from '@/lib/note-graph-layout'
import { cn } from '@/lib/utils'

const WIDTH = 800
const HEIGHT = 560

interface NoteGraphDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

/** Notes as dots, [[links]] as lines. Click or press Enter on a note to open it. */
export function NoteGraphDialog({ open, onOpenChange }: NoteGraphDialogProps) {
  const notes = useNoteIndexStore((s) => s.notes)
  const currentId = useNotesStore((s) => s.selectedNote?.id?.toLowerCase())
  const [linkedOnly, setLinkedOnly] = useState(true)

  const full = useMemo(() => buildLinkGraph(notes), [notes])
  const graph = useMemo(() => {
    if (!linkedOnly) return full
    const nodes = full.nodes.filter((n) => n.degree > 0 || n.id === currentId)
    return { nodes, edges: full.edges }
  }, [full, linkedOnly, currentId])
  const positions = useMemo(() => (open ? layoutGraph(graph, WIDTH, HEIGHT) : []), [graph, open])
  const at = useMemo(() => new Map(positions.map((p) => [p.id, p])), [positions])

  const openNote = (id: string) => {
    const note = notes.find((n) => n.id.toLowerCase() === id)
    if (!note) return
    useNotesStore.getState().selectNote(note.id)
    onOpenChange(false)
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] flex-col sm:max-w-4xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Network className="h-5 w-5" />
            Note graph
          </DialogTitle>
          <DialogDescription>
            {full.edges.length === 0
              ? 'No links yet. Type [[ in a note to link it to another.'
              : `${full.nodes.length} notes, ${full.edges.length} links. Built in this browser from your decrypted notes.`}
          </DialogDescription>
        </DialogHeader>

        <div className="flex items-center gap-2">
          <Checkbox
            id="graph-linked-only"
            checked={linkedOnly}
            onCheckedChange={(v) => setLinkedOnly(v === true)}
          />
          <Label htmlFor="graph-linked-only" className="font-normal">
            Only notes with links
          </Label>
        </div>

        <div className="min-h-0 flex-1 overflow-auto rounded-md border bg-muted/20">
          <svg
            viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
            className="h-auto w-full"
            role="group"
            aria-label="Note graph"
          >
            <g className="stroke-muted-foreground/40" strokeWidth={1.5}>
              {graph.edges.map((e, i) => {
                const a = at.get(e.source)
                const b = at.get(e.target)
                if (!a || !b) return null
                return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} />
              })}
            </g>
            {graph.nodes.map((node) => {
              const p = at.get(node.id)
              if (!p) return null
              const current = node.id === currentId
              const r = 6 + Math.min(node.degree, 8)
              const label = node.title.length > 24 ? `${node.title.slice(0, 23)}…` : node.title
              return (
                <g
                  key={node.id}
                  role="button"
                  tabIndex={0}
                  aria-label={`Open ${node.title}`}
                  className="cursor-pointer outline-none [&:focus-visible>.dot]:stroke-ring [&:focus-visible>.dot]:stroke-[3]"
                  onClick={() => openNote(node.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault()
                      openNote(node.id)
                    }
                  }}
                >
                  {/* Invisible 44px hit area, so the dot is easy to tap */}
                  <circle cx={p.x} cy={p.y} r={22} className="fill-transparent" />
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={r}
                    className={cn(
                      'dot',
                      current ? 'fill-primary' : 'fill-muted-foreground',
                      'stroke-background'
                    )}
                    strokeWidth={2}
                  />
                  <text
                    x={p.x}
                    y={p.y + r + 14}
                    textAnchor="middle"
                    className={cn('fill-foreground text-[12px]', current && 'font-semibold')}
                  >
                    {label}
                  </text>
                </g>
              )
            })}
          </svg>
        </div>
      </DialogContent>
    </Dialog>
  )
}
