import { generateHTML, generateJSON, getSchema } from '@tiptap/react'
import { prosemirrorJSONToYXmlFragment, yXmlFragmentToProsemirrorJSON } from '@tiptap/y-tiptap'
import * as Y from 'yjs'
import { liveNoteFormatting } from '@/components/dashboard/note-formatting'
import { NoteLink } from '@/components/dashboard/note-link/note-link-extension'

/**
 * A note as a Yjs document. The body is an XML fragment. The title is a text
 * inside a map, so that it can be edited together and also replaced as a whole.
 */

export const CONTENT_FIELD = 'content'
const NOTE_FIELD = 'note'

export interface NoteText {
  title: string
  content: string
}

const extensions = [...liveNoteFormatting, NoteLink]
let schema: ReturnType<typeof getSchema> | null = null

const titleText = (doc: Y.Doc) => doc.getMap<Y.Text | undefined>(NOTE_FIELD).get('title')

export function readTitle(doc: Y.Doc): string {
  return titleText(doc)?.toString() ?? ''
}

export function onTitleChange(doc: Y.Doc, listener: (title: string) => void) {
  doc.getMap(NOTE_FIELD).observeDeep(() => listener(readTitle(doc)))
}

/** When two people do this at the same time, one title wins. writeTitle() would keep both. */
export function replaceTitle(doc: Y.Doc, title: string) {
  doc.getMap(NOTE_FIELD).set('title', new Y.Text(title))
}

/** The title and the body as HTML, as the note is saved. */
export function readText(doc: Y.Doc): NoteText {
  const json = yXmlFragmentToProsemirrorJSON(doc.getXmlFragment(CONTENT_FIELD))
  return { title: readTitle(doc), content: generateHTML(json, extensions) }
}

/** How many characters two texts share at the start and, after that, at the end. */
function sharedEnds(a: string, b: string) {
  const shorter = Math.min(a.length, b.length)
  let start = 0
  while (start < shorter && a[start] === b[start]) start++
  let end = 0
  while (end < shorter - start && a.at(-1 - end) === b.at(-1 - end)) end++
  return { start, end }
}

/** Where a text cursor belongs after someone else changed the text around it. */
export function moveCursor(position: number, before: string, after: string): number {
  const { start, end } = sharedEnds(before, after)
  if (position <= start) return position
  if (position < before.length - end) return after.length - end
  return position + after.length - before.length
}

/** Changes only the part that differs, so that two people can edit the title together. */
export function writeTitle(doc: Y.Doc, title: string) {
  const current = readTitle(doc)
  if (title === current) return
  const { start, end } = sharedEnds(current, title)
  const text = titleText(doc)
  if (!text) {
    replaceTitle(doc, title)
    return
  }
  doc.transact(() => {
    text.delete(start, current.length - start - end)
    text.insert(start, title.slice(start, title.length - end))
  })
}

/** Makes the document hold this text. Parts that stay the same are left alone. */
export function writeText(doc: Y.Doc, { title, content }: NoteText) {
  schema ??= getSchema(extensions)
  const json = generateJSON(content, extensions)
  const fragment = doc.getXmlFragment(CONTENT_FIELD)
  doc.transact(() => {
    writeTitle(doc, title)
    prosemirrorJSONToYXmlFragment(schema!, json, fragment)
  })
}

/** Compares two bodies after the editor's own clean-up of the HTML. */
export function isSameText(a: NoteText, b: NoteText): boolean {
  const clean = (html: string) => generateHTML(generateJSON(html, extensions), extensions)
  return a.title.trim() === b.title.trim() && clean(a.content) === clean(b.content)
}
