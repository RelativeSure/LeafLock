import { mergeAttributes, Node, ReactNodeViewRenderer, ReactRenderer } from '@tiptap/react'
import Suggestion from '@tiptap/suggestion'
import { NOTE_LINK_ATTR, matchNotes, type IndexedNote } from '@/lib/note-links'
import { useNoteIndexStore } from '@/stores/noteIndexStore'
import { useNotesStore } from '@/stores/notesStore'
import { NoteLinkView } from './note-link-view'
import { NoteLinkList, type NoteLinkListProps } from './note-link-list'

/**
 * `[[` opens a list of the user's notes; picking one inserts a link node that
 * is saved inside the encrypted note HTML as
 * <a data-note-link="<id>" data-title="<title>">Title</a>.
 */
export const NoteLink = Node.create({
  name: 'noteLink',
  // Ahead of StarterKit, so Enter/arrows reach the [[ list before the keymap
  priority: 1000,
  group: 'inline',
  inline: true,
  atom: true,
  selectable: true,

  addAttributes() {
    return {
      id: {
        default: null,
        parseHTML: (el) => el.getAttribute(NOTE_LINK_ATTR),
        renderHTML: (attrs) => ({ [NOTE_LINK_ATTR]: attrs.id }),
      },
      title: {
        default: '',
        parseHTML: (el) => el.getAttribute('data-title') ?? el.textContent ?? '',
        renderHTML: (attrs) => ({ 'data-title': attrs.title }),
      },
    }
  },

  parseHTML() {
    // Above the Link mark, which would otherwise take any <a href>
    return [{ tag: `a[${NOTE_LINK_ATTR}]`, priority: 1000 }]
  },

  renderHTML({ node, HTMLAttributes }) {
    return [
      'a',
      mergeAttributes(HTMLAttributes, { href: `#note-${node.attrs.id}`, class: 'note-link' }),
      node.attrs.title || 'Untitled',
    ]
  },

  renderText({ node }) {
    return `[[${node.attrs.title || 'Untitled'}]]`
  },

  addNodeView() {
    return ReactNodeViewRenderer(NoteLinkView, { as: 'span' })
  },

  addProseMirrorPlugins() {
    return [
      Suggestion<IndexedNote, IndexedNote>({
        editor: this.editor,
        char: '[[',
        allowSpaces: true,
        items: ({ query }) => {
          // The note being edited isn't offered as a link to itself
          const current = useNotesStore.getState().selectedNote?.id?.toLowerCase()
          const notes = useNoteIndexStore
            .getState()
            .notes.filter((n) => n.id.toLowerCase() !== current)
          return matchNotes(notes, query)
        },
        command: ({ editor, range, props: note }) => {
          // Swallow a "]]" typed right after the query
          const end = Math.min(range.to + 2, editor.state.doc.content.size)
          const after = editor.state.doc.textBetween(range.to, end, '\n')
          const to = after === ']]' ? end : range.to
          editor
            .chain()
            .focus()
            .insertContentAt({ from: range.from, to }, [
              { type: this.name, attrs: { id: note.id, title: note.title } },
              { type: 'text', text: ' ' },
            ])
            .run()
        },
        render: () => {
          let component: ReactRenderer<unknown, NoteLinkListProps> | null = null
          let unmount: (() => void) | null = null
          let items: IndexedNote[] = []
          let active = 0
          let command: (note: IndexedNote) => void = () => undefined
          let query = ''

          const props = (): NoteLinkListProps => ({
            items,
            query,
            active,
            command,
            onHover: (i) => {
              active = i
              component?.updateProps(props())
            },
          })

          return {
            onStart: (p) => {
              items = p.items
              query = p.query
              command = p.command
              active = 0
              component = new ReactRenderer(NoteLinkList, { props: props(), editor: p.editor })
              unmount = p.mount(component.element as HTMLElement)
            },
            onUpdate: (p) => {
              if (p.items !== items) active = 0
              items = p.items
              query = p.query
              command = p.command
              component?.updateProps(props())
            },
            onKeyDown: ({ event }) => {
              if (!items.length) return false
              if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                const step = event.key === 'ArrowDown' ? 1 : -1
                active = (active + step + items.length) % items.length
                component?.updateProps(props())
                return true
              }
              if (event.key === 'Enter' || event.key === 'Tab') {
                command(items[active])
                return true
              }
              return false
            },
            onExit: () => {
              unmount?.()
              component?.destroy()
              unmount = null
              component = null
            },
          }
        },
      }),
    ]
  },
})
