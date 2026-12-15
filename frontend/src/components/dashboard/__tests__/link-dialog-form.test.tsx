import { fireEvent, render, screen } from '@testing-library/react'
import type { Editor } from '@tiptap/react'
import { describe, expect, it, vi } from 'vitest'
import { LinkDialog } from '../link-dialog'

// Records the commands the dialog chains on the editor
function fakeEditor(href?: string) {
  const calls: string[] = []
  const chain = {
    focus: () => chain,
    extendMarkRange: () => chain,
    setLink: ({ href: h }: { href: string }) => {
      calls.push(`setLink ${h}`)
      return chain
    },
    unsetLink: () => {
      calls.push('unsetLink')
      return chain
    },
    run: () => true,
  }
  const editor = {
    getAttributes: () => (href ? { href } : {}),
    chain: () => chain,
  } as unknown as Editor
  return { editor, calls }
}

describe('LinkDialog', () => {
  it('adds a link, adding https:// to a bare address', () => {
    const { editor, calls } = fakeEditor()
    const onOpenChange = vi.fn()
    render(<LinkDialog editor={editor} open onOpenChange={onOpenChange} />)

    expect(screen.getByRole('dialog', { name: 'Add link' })).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Address'), { target: { value: 'example.com' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))

    expect(calls).toEqual(['setLink https://example.com'])
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('refuses a script URL and says why', () => {
    const { editor, calls } = fakeEditor()
    const onOpenChange = vi.fn()
    render(<LinkDialog editor={editor} open onOpenChange={onOpenChange} />)

    fireEvent.change(screen.getByLabelText('Address'), {
      target: { value: 'javascript:alert(1)' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))

    expect(screen.getByRole('alert')).toHaveTextContent('web address')
    expect(screen.getByLabelText('Address')).toHaveAttribute('aria-invalid', 'true')
    expect(calls).toEqual([])
    expect(onOpenChange).not.toHaveBeenCalled()
  })

  it('edits or removes an existing link', () => {
    const { editor, calls } = fakeEditor('https://old.example')
    render(<LinkDialog editor={editor} open onOpenChange={vi.fn()} />)

    expect(screen.getByRole('dialog', { name: 'Edit link' })).toBeInTheDocument()
    expect(screen.getByLabelText('Address')).toHaveValue('https://old.example')
    fireEvent.click(screen.getByRole('button', { name: 'Remove link' }))

    expect(calls).toEqual(['unsetLink'])
  })

  it('renders nothing while closed', () => {
    const { editor } = fakeEditor()
    render(<LinkDialog editor={editor} open={false} onOpenChange={vi.fn()} />)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })
})
