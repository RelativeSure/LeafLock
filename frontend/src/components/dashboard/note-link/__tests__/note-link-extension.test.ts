import { describe, it, expect } from 'vitest'
import { generateHTML, generateJSON } from '@tiptap/react'
import StarterKit from '@tiptap/starter-kit'
import Link from '@tiptap/extension-link'
import { NoteLink } from '../note-link-extension'

const extensions = [StarterKit.configure({ link: false }), Link, NoteLink]
const ID = '11111111-1111-4111-8111-111111111111'

describe('NoteLink extension', () => {
  it('reads a saved link as a note link, not a plain link', () => {
    const json = generateJSON(
      `<p>see <a data-note-link="${ID}" data-title="Plan" href="#note-${ID}" class="note-link">Plan</a></p>`,
      extensions
    )
    const inline = json.content[0].content
    expect(inline[1]).toEqual({ type: 'noteLink', attrs: { id: ID, title: 'Plan' } })
    expect(JSON.stringify(json)).not.toContain('"link"')
  })

  it('saves and reloads the same HTML', () => {
    const html = generateHTML(
      {
        type: 'doc',
        content: [
          {
            type: 'paragraph',
            content: [{ type: 'noteLink', attrs: { id: ID, title: 'Plan' } }],
          },
        ],
      },
      extensions
    )
    expect(html).toContain(`data-note-link="${ID}"`)
    expect(html).toContain('>Plan</a>')
    expect(generateHTML(generateJSON(html, extensions), extensions)).toBe(html)
  })
})
