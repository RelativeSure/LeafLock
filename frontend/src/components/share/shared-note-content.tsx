import { EditorContent, Node, useEditor } from '@tiptap/react'
import { noteFormatting } from '@/components/dashboard/note-formatting'
import { NOTE_LINK_ATTR } from '@/lib/note-links'

/** A link to another of the owner's notes: only its title, since the reader can't open it. */
const NoteLinkText = Node.create({
  name: 'noteLink',
  group: 'inline',
  inline: true,
  atom: true,
  addAttributes: () => ({
    title: {
      default: '',
      parseHTML: (el: HTMLElement) => el.getAttribute('data-title') ?? el.textContent ?? '',
    },
  }),
  parseHTML: () => [{ tag: `a[${NOTE_LINK_ATTR}]`, priority: 1000 }],
  renderHTML: ({ node }) => ['span', {}, node.attrs.title || 'Untitled'],
})

/**
 * Shows someone else's note read-only. The HTML goes through the editor's
 * schema, never innerHTML, so scripts and unknown elements don't reach the page.
 */
export function SharedNoteContent({ content }: { content: string }) {
  const editor = useEditor({
    extensions: [...noteFormatting, NoteLinkText],
    content,
    editable: false,
    editorProps: {
      attributes: {
        // Not a text field: TipTap's default role is textbox
        role: 'document',
        'aria-label': 'Note body',
        class: 'prose prose-sm dark:prose-invert max-w-none text-base leading-relaxed',
      },
    },
  })
  return <EditorContent editor={editor} />
}
