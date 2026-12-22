import StarterKit from '@tiptap/starter-kit'
import Link from '@tiptap/extension-link'
import Highlight from '@tiptap/extension-highlight'
import Typography from '@tiptap/extension-typography'
import TaskList from '@tiptap/extension-task-list'
import TaskItem from '@tiptap/extension-task-item'

/**
 * What a note can contain, besides links to other notes. The editor and the
 * shared-note page use the same list; HTML outside it is dropped.
 */
export const noteFormatting = [
  // StarterKit 3 bundles Link; it's configured below instead.
  StarterKit.configure({ link: false }),
  Link.configure({
    openOnClick: false,
    HTMLAttributes: {
      class: 'text-primary underline cursor-pointer',
    },
  }),
  Highlight.configure({
    multicolor: true,
  }),
  Typography,
  TaskList,
  TaskItem.configure({
    nested: true,
  }),
]
