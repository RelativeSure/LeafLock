import { describe, it, expect } from 'vitest'
import {
  backlinksTo,
  buildLinkGraph,
  linkedNoteIds,
  matchNotes,
  previewText,
  type IndexedNote,
} from '../note-links'
import { layoutGraph } from '../note-graph-layout'

const A = '11111111-1111-4111-8111-111111111111'
const B = '22222222-2222-4222-8222-222222222222'
const C = '33333333-3333-4333-8333-333333333333'
const link = (id: string, title = 'x') =>
  `<a data-note-link="${id}" data-title="${title}">${title}</a>`

const notes: IndexedNote[] = [
  { id: A, title: 'Alpha', content: `<p>see ${link(B)} and ${link(B)} and ${link(C)}</p>` },
  { id: B, title: 'Beta', content: `<p>back to ${link(A)}</p>` },
  { id: C, title: 'Gamma', content: '<p>no links</p>' },
]

describe('note links', () => {
  it('finds linked ids once each, in order', () => {
    expect(linkedNoteIds(notes[0].content)).toEqual([B, C])
    expect(linkedNoteIds('<p>[[not a link]]</p>')).toEqual([])
  })

  it('lists backlinks and never the note itself', () => {
    expect(backlinksTo(B, notes).map((n) => n.title)).toEqual(['Alpha'])
    expect(backlinksTo(C, notes).map((n) => n.title)).toEqual(['Alpha'])
    const self = [{ id: A, title: 'Self', content: link(A) }]
    expect(backlinksTo(A, self)).toEqual([])
  })

  it('builds a graph of known notes only', () => {
    const missing = '44444444-4444-4444-8444-444444444444'
    const graph = buildLinkGraph([
      ...notes,
      { id: missing.replace('4444', '5555'), title: '', content: link(missing) },
    ])
    expect(graph.edges).toEqual([
      { source: A, target: B },
      { source: A, target: C },
      { source: B, target: A },
    ])
    expect(graph.nodes.find((n) => n.id === A)?.degree).toBe(3)
    expect(graph.nodes[graph.nodes.length - 1].title).toBe('Untitled')
  })

  it('matches titles, prefix first', () => {
    const list = [
      { id: '1', title: 'Project plan', content: '' },
      { id: '2', title: 'My project', content: '' },
      { id: '3', title: 'Groceries', content: '' },
    ]
    expect(matchNotes(list, 'proj').map((n) => n.id)).toEqual(['1', '2'])
    expect(matchNotes(list, '')).toHaveLength(3)
    expect(matchNotes(list, 'zzz')).toEqual([])
  })

  it('makes short plain-text previews', () => {
    expect(previewText('<h1>Hi</h1><p>a &amp; b</p>')).toBe('Hi a & b')
    expect(previewText(`<p>${'word '.repeat(50)}</p>`, 20)).toHaveLength(20)
  })

  it('lays the graph out inside the box, the same way every time', () => {
    const graph = buildLinkGraph(notes)
    const first = layoutGraph(graph, 800, 560)
    expect(first).toHaveLength(3)
    for (const p of first) {
      expect(p.x).toBeGreaterThanOrEqual(0)
      expect(p.x).toBeLessThanOrEqual(800)
      expect(p.y).toBeGreaterThanOrEqual(0)
      expect(p.y).toBeLessThanOrEqual(560)
    }
    expect(layoutGraph(graph, 800, 560)).toEqual(first)
    expect(layoutGraph({ nodes: [], edges: [] }, 800, 560)).toEqual([])
  })
})
