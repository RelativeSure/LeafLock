'use client'

import { useEditor, useEditorState, EditorContent, type Editor } from '@tiptap/react'
import Placeholder from '@tiptap/extension-placeholder'
import Collaboration from '@tiptap/extension-collaboration'
import CollaborationCaret from '@tiptap/extension-collaboration-caret'
import type { Awareness } from 'y-protocols/awareness'
import type { Doc } from 'yjs'
import { Button } from '@/components/ui/button'
import { Separator } from '@/components/ui/separator'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { CONTENT_FIELD } from '@/live/live-document'
import { liveNoteFormatting, noteFormatting } from './note-formatting'
import { LinkDialog } from './link-dialog'
import {
  Bold,
  Italic,
  Strikethrough,
  Code,
  Heading1,
  Heading2,
  Heading3,
  List,
  ListOrdered,
  Quote,
  Undo,
  Redo,
  Link2,
  Highlighter,
  CheckSquare,
  CodeIcon,
} from 'lucide-react'
import { Fragment, useEffect, useState, type ComponentType } from 'react'
import { NoteLink } from './note-link/note-link-extension'

const mod =
  typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘' : 'Ctrl+'

/** The name is drawn by CSS (index.css), so it isn't part of the note's text. */
function renderCaret({ name, color }: Record<string, string>) {
  const caret = document.createElement('span')
  caret.className = 'live-caret'
  caret.dataset.name = name.split('@')[0]
  caret.style.setProperty('--caret-color', color)
  return caret
}

interface Tool {
  label: string
  shortcut?: string
  icon: ComponentType<{ className?: string }>
  run: (editor: Editor) => void
  /** Toggles report their state with aria-pressed */
  active?: (editor: Editor) => boolean
}

// Groups, separated in the toolbar. Shortcuts are TipTap's defaults.
const TOOLS: Tool[][] = [
  [
    {
      label: 'Bold',
      shortcut: `${mod}B`,
      icon: Bold,
      run: (e) => e.chain().focus().toggleBold().run(),
      active: (e) => e.isActive('bold'),
    },
    {
      label: 'Italic',
      shortcut: `${mod}I`,
      icon: Italic,
      run: (e) => e.chain().focus().toggleItalic().run(),
      active: (e) => e.isActive('italic'),
    },
    {
      label: 'Strikethrough',
      shortcut: `${mod}Shift+S`,
      icon: Strikethrough,
      run: (e) => e.chain().focus().toggleStrike().run(),
      active: (e) => e.isActive('strike'),
    },
    {
      label: 'Inline code',
      shortcut: `${mod}E`,
      icon: Code,
      run: (e) => e.chain().focus().toggleCode().run(),
      active: (e) => e.isActive('code'),
    },
    {
      label: 'Highlight',
      shortcut: `${mod}Shift+H`,
      icon: Highlighter,
      run: (e) => e.chain().focus().toggleHighlight().run(),
      active: (e) => e.isActive('highlight'),
    },
  ],
  [
    {
      label: 'Heading 1',
      shortcut: `${mod}Alt+1`,
      icon: Heading1,
      run: (e) => e.chain().focus().toggleHeading({ level: 1 }).run(),
      active: (e) => e.isActive('heading', { level: 1 }),
    },
    {
      label: 'Heading 2',
      shortcut: `${mod}Alt+2`,
      icon: Heading2,
      run: (e) => e.chain().focus().toggleHeading({ level: 2 }).run(),
      active: (e) => e.isActive('heading', { level: 2 }),
    },
    {
      label: 'Heading 3',
      shortcut: `${mod}Alt+3`,
      icon: Heading3,
      run: (e) => e.chain().focus().toggleHeading({ level: 3 }).run(),
      active: (e) => e.isActive('heading', { level: 3 }),
    },
  ],
  [
    {
      label: 'Bullet list',
      shortcut: `${mod}Shift+8`,
      icon: List,
      run: (e) => e.chain().focus().toggleBulletList().run(),
      active: (e) => e.isActive('bulletList'),
    },
    {
      label: 'Numbered list',
      shortcut: `${mod}Shift+7`,
      icon: ListOrdered,
      run: (e) => e.chain().focus().toggleOrderedList().run(),
      active: (e) => e.isActive('orderedList'),
    },
    {
      label: 'Task list',
      shortcut: `${mod}Shift+9`,
      icon: CheckSquare,
      run: (e) => e.chain().focus().toggleTaskList().run(),
      active: (e) => e.isActive('taskList'),
    },
  ],
  [
    {
      label: 'Quote',
      shortcut: `${mod}Shift+B`,
      icon: Quote,
      run: (e) => e.chain().focus().toggleBlockquote().run(),
      active: (e) => e.isActive('blockquote'),
    },
    {
      label: 'Code block',
      shortcut: `${mod}Alt+C`,
      icon: CodeIcon,
      run: (e) => e.chain().focus().toggleCodeBlock().run(),
      active: (e) => e.isActive('codeBlock'),
    },
  ],
]

function ToolButton({
  label,
  shortcut,
  icon: Icon,
  pressed,
  disabled,
  onClick,
}: {
  label: string
  shortcut?: string
  icon: ComponentType<{ className?: string }>
  pressed?: boolean
  disabled?: boolean
  onClick: () => void
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label={label}
          aria-pressed={pressed}
          aria-keyshortcuts={shortcut?.replace('⌘', 'Meta+')}
          onClick={onClick}
          disabled={disabled}
          className={`size-8 shrink-0 pointer-coarse:size-11 ${pressed ? 'bg-accent' : ''}`}
        >
          <Icon className="h-4 w-4" />
        </Button>
      </TooltipTrigger>
      <TooltipContent side="bottom">
        {label}
        {shortcut && <span className="ml-2 opacity-70">{shortcut}</span>}
      </TooltipContent>
    </Tooltip>
  )
}

interface RichTextEditorProps {
  content: string
  onChange: (content: string) => void
  placeholder?: string
  disabled?: boolean
  /** Shows the text without the toolbar, and takes no input. */
  readOnly?: boolean
  /** The text to edit together with others, instead of `content`. Needs its own `key`. */
  liveDoc?: Doc | null
  /** Where the others' cursors are. Belongs to `liveDoc`. */
  liveCursors?: Awareness | null
}

export function RichTextEditor({
  content,
  onChange,
  placeholder,
  disabled,
  readOnly = false,
  liveDoc,
  liveCursors,
}: RichTextEditorProps) {
  const editable = !disabled && !readOnly
  const editor = useEditor({
    extensions: [
      ...(liveDoc
        ? [
            ...liveNoteFormatting,
            Collaboration.configure({ document: liveDoc, field: CONTENT_FIELD }),
            ...(liveCursors
              ? [
                  CollaborationCaret.configure({
                    provider: { awareness: liveCursors },
                    render: renderCaret,
                  }),
                ]
              : []),
          ]
        : noteFormatting),
      Placeholder.configure({
        placeholder: placeholder || 'Start writing...',
      }),
      NoteLink,
    ],
    content: liveDoc ? undefined : content,
    editorProps: {
      attributes: {
        'aria-label': 'Note body',
        class:
          'prose prose-sm dark:prose-invert max-w-none focus:outline-none min-h-[400px] px-0 py-4 text-base leading-relaxed',
      },
    },
    onUpdate: ({ editor }) => {
      onChange(editor.getHTML())
    },
    editable,
  })

  // useEditor doesn't re-render on selection changes, so read the active marks here
  const active = useEditorState({
    editor,
    selector: ({ editor: e }) =>
      e && !e.isDestroyed
        ? Object.fromEntries(TOOLS.flat().map((t) => [t.label, t.active?.(e) ?? false]))
        : {},
  })
  const history = useEditorState({
    editor,
    selector: ({ editor: e }) =>
      e && !e.isDestroyed ? { undo: e.can().undo(), redo: e.can().redo() } : null,
  })
  const [linkOpen, setLinkOpen] = useState(false)

  useEffect(() => {
    // A destroyed editor has a null schema, so getHTML() would throw.
    if (editor && !liveDoc && !editor.isDestroyed && content !== editor.getHTML()) {
      // Disable emitUpdate to prevent triggering onChange during programmatic updates
      // This prevents spurious auto-saves when syncing editor with external content
      editor.commands.setContent(content, { emitUpdate: false })
    }
  }, [content, editor, liveDoc])

  // useEditor reads `editable` only when it creates the editor
  useEffect(() => {
    if (editor && !editor.isDestroyed && editor.isEditable !== editable) {
      editor.setEditable(editable, false)
    }
  }, [editable, editor])

  if (!editor) {
    return null
  }

  return (
    <div className="rounded-lg overflow-hidden h-full flex flex-col bg-background">
      <div
        role="toolbar"
        aria-label="Formatting"
        hidden={readOnly}
        className="border-b border-border bg-muted/30 p-1 sm:p-2 flex items-center gap-1 overflow-x-auto flex-shrink-0"
      >
        {TOOLS.map((group, i) => (
          <Fragment key={i}>
            {i > 0 && <Separator orientation="vertical" className="h-6 mx-1" />}
            {group.map((tool) => (
              <ToolButton
                key={tool.label}
                label={tool.label}
                shortcut={tool.shortcut}
                icon={tool.icon}
                pressed={tool.active ? Boolean(active?.[tool.label]) : undefined}
                onClick={() => tool.run(editor)}
                disabled={disabled}
              />
            ))}
            {i === TOOLS.length - 1 && (
              <ToolButton
                label="Link"
                icon={Link2}
                pressed={editor.isActive('link')}
                onClick={() => setLinkOpen(true)}
                disabled={disabled}
              />
            )}
          </Fragment>
        ))}

        <Separator orientation="vertical" className="h-6 mx-1" />

        <ToolButton
          label="Undo"
          shortcut={`${mod}Z`}
          icon={Undo}
          onClick={() => editor.chain().focus().undo().run()}
          disabled={!history?.undo || disabled}
        />
        <ToolButton
          label="Redo"
          shortcut={`${mod}Shift+Z`}
          icon={Redo}
          onClick={() => editor.chain().focus().redo().run()}
          disabled={!history?.redo || disabled}
        />
      </div>

      <LinkDialog editor={editor} open={linkOpen} onOpenChange={setLinkOpen} />

      {/* Editor - Responsive */}
      <div className="flex-1 overflow-auto">
        <EditorContent editor={editor} className="px-2 sm:px-6 py-4 min-h-[200px]" />
      </div>
    </div>
  )
}
