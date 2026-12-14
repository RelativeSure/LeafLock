/**
 * Note links ([[Note Title]]) live inside the encrypted note content as
 * <a data-note-link="<note id>">Title</a>. The server never sees which notes
 * link to which: backlinks and the graph are worked out here, from notes the
 * browser has already decrypted.
 */

export const NOTE_LINK_ATTR = 'data-note-link'

/** A decrypted note as the link helpers need it. */
export interface IndexedNote {
  id: string
  title: string
  content: string
}

const LINK_RE = /data-note-link="([0-9a-fA-F-]{36})"/g

/** IDs of the notes this HTML links to, in order, without duplicates. */
export function linkedNoteIds(html: string): string[] {
  const ids: string[] = []
  for (const match of html.matchAll(LINK_RE)) {
    const id = match[1].toLowerCase()
    if (!ids.includes(id)) ids.push(id)
  }
  return ids
}

/** Notes that link to `noteId`, not counting the note itself. */
export function backlinksTo(noteId: string, notes: IndexedNote[]): IndexedNote[] {
  const target = noteId.toLowerCase()
  return notes.filter((n) => n.id !== noteId && linkedNoteIds(n.content).includes(target))
}

export interface LinkGraph {
  nodes: { id: string; title: string; degree: number }[]
  edges: { source: string; target: string }[]
}

/** Every note as a node, and an edge for each link between two known notes. */
export function buildLinkGraph(notes: IndexedNote[]): LinkGraph {
  const known = new Set(notes.map((n) => n.id.toLowerCase()))
  const degree = new Map<string, number>()
  const edges: LinkGraph['edges'] = []
  for (const note of notes) {
    const source = note.id.toLowerCase()
    for (const target of linkedNoteIds(note.content)) {
      if (target === source || !known.has(target)) continue
      edges.push({ source, target })
      degree.set(source, (degree.get(source) ?? 0) + 1)
      degree.set(target, (degree.get(target) ?? 0) + 1)
    }
  }
  return {
    nodes: notes.map((n) => ({
      id: n.id.toLowerCase(),
      title: n.title || 'Untitled',
      degree: degree.get(n.id.toLowerCase()) ?? 0,
    })),
    edges,
  }
}

/** Plain-text start of a note's HTML, for hover previews. */
export function previewText(html: string, max = 160): string {
  const text = html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim()
  return text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text
}

/** Notes whose title matches the text typed after [[, best matches first. */
export function matchNotes(notes: IndexedNote[], query: string, limit = 8): IndexedNote[] {
  const q = query.trim().toLowerCase()
  const scored = notes
    .map((n) => {
      const title = (n.title || 'Untitled').toLowerCase()
      const score = !q ? 1 : title.startsWith(q) ? 3 : title.includes(q) ? 2 : 0
      return { n, score }
    })
    .filter((s) => s.score > 0)
  scored.sort((a, b) => b.score - a.score || a.n.title.localeCompare(b.n.title))
  return scored.slice(0, limit).map((s) => s.n)
}
